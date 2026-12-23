//! Application state and background work.
//!
//! The UI thread never scans, never deletes and never touches the scan
//! history. All three run on worker threads that report back over a channel;
//! the frame loop polls the channel and the scan's shared counters.
//! Cancellation uses the same [`CancelToken`] the CLI wires to Ctrl+C.

use eframe::egui;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

use bloatrail::analysis::Classifier;
use bloatrail::analysis::CleanupSafety;
use bloatrail::cleanup::executor::{
    deduct_withheld, withhold_excluded, ExecutionOptions, ExecutionReport, Executor, Failure,
};
use bloatrail::cleanup::planner::{CleanupGroup, CleanupPlan, TargetKind};
use bloatrail::config::{self, Overrides, Settings};
use bloatrail::history::{self, Growth, Snapshot};
use bloatrail::pattern::ExcludeSet;
use bloatrail::platform::KnownPaths;
use bloatrail::scanner::progress::Counters;
use bloatrail::scanner::tree::{DirTree, NodeId};
use bloatrail::scanner::{self, CancelToken, ScanOptions, ScanResult};

use crate::largest::{drop_removed_files, Removed};
use crate::launch::{self, Action};

/// Rows in the Largest view's directory list.
const LARGEST_DIRECTORIES: usize = 60;

/// Which main view is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Category breakdown and the directory tree.
    Overview,
    /// The cleanup plan: review, select, remove to the Recycle Bin.
    Cleanup,
    /// Largest files and directories.
    Largest,
    /// Every recorded scan of the folder, what grew, and the volume's trend.
    Growth,
}

/// Ranked list shown in the Largest view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargestMode {
    /// Individual files.
    Files,
    /// Whole directories.
    Directories,
}

/// A completed scan plus everything derived from it.
pub struct Bundle {
    /// The scan itself.
    pub scan: ScanResult,
    /// The cleanup proposal built from it.
    pub plan: CleanupPlan,
    /// `plan` without the refused folders: what the recoverable figures are
    /// read from. The list still offers them, so a removal can say why they
    /// stayed.
    pub counted: CleanupPlan,
    /// The folders a removal would refuse, as found when the scan finished.
    refused: Vec<Failure>,
    /// The rows of the Largest view's directory list, ranked once here because
    /// ranking sorts every directory and the view is redrawn on every repaint.
    pub largest_directories: Vec<(NodeId, u64)>,
    /// What removals since the scan have taken, for re-ranking that list.
    pub removed: Removed,
    /// Well-known locations, used to abbreviate paths for display.
    pub known: KnownPaths,
    /// The recorded series for this folder, ending with this scan unless it
    /// was stopped early. `None` when nothing has been recorded at all.
    pub growth: Option<Growth>,
    /// The configuration the scan ran under. Removals reuse it, so they
    /// honour the same exclusions and hidden-directory policy as the scan.
    pub settings: Settings,
}

/// Messages from worker threads.
enum Msg {
    ScanFinished(Box<Result<Bundle, String>>),
    CleanFinished(Box<ExecutionReport>),
    WorkerDied(&'static str),
    LaunchFailed(String),
}

/// Sends [`Msg::WorkerDied`] if a worker unwinds before its normal send.
///
/// Release builds abort on panic, so this matters for debug builds, where a
/// panicking worker would otherwise leave the app in Scanning or cleaning
/// forever with no way out.
struct DeathNotice {
    tx: Sender<Msg>,
    repaint: egui::Context,
    what: &'static str,
    armed: bool,
}

impl DeathNotice {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for DeathNotice {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.tx.send(Msg::WorkerDied(self.what));
            self.repaint.request_repaint();
        }
    }
}

/// Live handles into a scan in progress.
struct ScanJob {
    counters: Arc<Counters>,
    cancel: CancelToken,
    /// The results that were showing before this scan, restored if it fails.
    previous: Option<Arc<Bundle>>,
}

/// What the app is currently doing.
///
/// Results live behind an `Arc` so the frame loop can hold the data and mutate
/// unrelated app state (selection, expansion) in the same pass.
enum Phase {
    Idle,
    Scanning(ScanJob),
    Ready(Arc<Bundle>),
}

/// The desktop application.
pub struct App {
    /// Contents of the folder field.
    pub path_text: String,
    /// Active main view.
    pub view: View,
    /// Files or directories in the Largest view.
    pub largest_mode: LargestMode,
    /// Tree node whose details are showing.
    pub selected_node: Option<NodeId>,
    /// Tree nodes the user has expanded.
    pub expanded: HashSet<NodeId>,
    /// Indices into `plan.groups` the user has ticked.
    pub selected_groups: HashSet<usize>,
    /// Whether the removal confirmation is open.
    pub confirm_open: bool,
    /// Set for one frame after the confirmation opens, to focus Cancel.
    pub confirm_just_opened: bool,
    /// Result of the last preview or removal.
    pub last_report: Option<ExecutionReport>,
    /// Whether a removal is running.
    pub cleaning: bool,
    /// Stops the running removal or preview between items.
    removal_cancel: CancelToken,
    /// The most recent error, shown in the status bar.
    pub error: Option<String>,
    /// The user asked to close while a removal was running; close when done.
    pub close_after_clean: bool,
    /// Scripted self-screenshot driver; `None` in normal runs.
    #[cfg(feature = "screenshots")]
    pub shot: Option<crate::shot::ShotDriver>,

    phase: Phase,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    scan_elapsed: std::time::Instant,
}

impl App {
    /// Build the app and apply the visual style.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_style(&cc.egui_ctx);

        let (tx, rx) = std::sync::mpsc::channel();
        let start_path = dirs::home_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        App {
            path_text: start_path,
            view: View::Overview,
            largest_mode: LargestMode::Files,
            selected_node: None,
            expanded: HashSet::new(),
            selected_groups: HashSet::new(),
            confirm_open: false,
            confirm_just_opened: false,
            last_report: None,
            cleaning: false,
            removal_cancel: CancelToken::new(),
            error: None,
            close_after_clean: false,
            #[cfg(feature = "screenshots")]
            shot: crate::shot::ShotDriver::from_env(),
            phase: Phase::Idle,
            tx,
            rx,
            scan_elapsed: std::time::Instant::now(),
        }
    }

    /// Whether a scan is running.
    pub fn is_scanning(&self) -> bool {
        matches!(self.phase, Phase::Scanning(_))
    }

    /// The finished results, if any.
    pub fn bundle(&self) -> Option<Arc<Bundle>> {
        match &self.phase {
            Phase::Ready(bundle) => Some(Arc::clone(bundle)),
            _ => None,
        }
    }

    /// Live counters while scanning.
    pub fn progress(&self) -> Option<bloatrail::scanner::progress::Snapshot> {
        match &self.phase {
            Phase::Scanning(job) => Some(job.counters.snapshot()),
            _ => None,
        }
    }

    /// Seconds the current scan has been running.
    pub fn scan_seconds(&self) -> f64 {
        self.scan_elapsed.elapsed().as_secs_f64()
    }

    /// Start scanning the folder in the path field.
    pub fn start_scan(&mut self, ctx: &egui::Context) {
        // A scan must not race a removal over the same tree: it would measure
        // a half-deleted state and build a plan pointing at trashed targets.
        if self.is_scanning() || self.cleaning {
            return;
        }
        let trimmed = self.path_text.trim();
        if trimmed.is_empty() {
            self.error = Some("Pick a folder first.".to_string());
            return;
        }
        // Validate before discarding anything: a typo in the path field must
        // not cost the user their current results.
        let root = PathBuf::from(trimmed);
        if !root.is_dir() {
            self.error = Some(format!("`{trimmed}` is not a folder that exists."));
            return;
        }
        // Read on every scan, so an edit to config.toml applies without a
        // restart. A malformed file stops the scan, as it stops the CLI:
        // scanning without its exclusions could offer what it protects.
        let settings = match config::load(None, &Overrides::default()) {
            Ok(settings) => settings,
            Err(error) => {
                self.error = Some(error.to_string());
                return;
            }
        };

        self.error = None;
        self.selected_node = None;
        self.expanded.clear();
        self.selected_groups.clear();
        self.last_report = None;
        self.scan_elapsed = std::time::Instant::now();

        let counters = Arc::new(Counters::default());
        let cancel = CancelToken::new();
        let previous = self.bundle();
        let job = ScanJob {
            counters: Arc::clone(&counters),
            cancel: cancel.clone(),
            previous,
        };

        let tx = self.tx.clone();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let notice = DeathNotice {
                tx: tx.clone(),
                repaint: repaint.clone(),
                what: "scan",
                armed: true,
            };
            let options = ScanOptions {
                cancel,
                ..settings.scan_options(root)
            };
            let classifier = Classifier::with_default_detectors();
            let known = KnownPaths::discover();
            let result = scanner::scan_with_progress(&options, &classifier, &known, counters)
                .map(|scan| {
                    let plan = CleanupPlan::from_scan_with(&scan, settings.stale_days)
                        .without_excluded(&options.excludes);
                    let refused = withhold_excluded(plan.groups.clone(), &options.excludes).1;
                    let counted = counted_plan(&plan, &scan.tree, &refused);
                    let mut growth = record_history(&scan, settings.stale_days);
                    // A stopped scan's series ends with an earlier record.
                    if !scan.cancelled {
                        follow_plan(growth.as_mut(), &counted);
                    }
                    let largest_directories = scan.largest_directories(LARGEST_DIRECTORIES);
                    Bundle {
                        scan,
                        plan,
                        counted,
                        refused,
                        largest_directories,
                        removed: Removed::default(),
                        known,
                        growth,
                        settings,
                    }
                })
                .map_err(|error| error.to_string());
            notice.disarm();
            let _ = tx.send(Msg::ScanFinished(Box::new(result)));
            repaint.request_repaint();
        });

        self.phase = Phase::Scanning(job);
    }

    /// Ask the running scan to stop; partial results arrive normally.
    pub fn cancel_scan(&mut self) {
        if let Phase::Scanning(job) = &self.phase {
            job.cancel.cancel();
        }
    }

    /// Ask the running removal to stop before its next item.
    pub fn cancel_cleanup(&mut self) {
        self.removal_cancel.cancel();
    }

    /// Whether the running removal has been asked to stop.
    pub fn stop_requested(&self) -> bool {
        self.removal_cancel.is_cancelled()
    }

    /// Groups currently ticked, in plan order.
    pub fn selection<'a>(&self, plan: &'a CleanupPlan) -> Vec<&'a CleanupGroup> {
        plan.groups
            .iter()
            .enumerate()
            .filter(|(index, group)| self.selected_groups.contains(index) && group.is_selectable())
            .map(|(_, group)| group)
            .collect()
    }

    /// Total bytes and locations in the current selection.
    pub fn selection_totals(&self, plan: &CleanupPlan) -> (u64, usize) {
        let selection = self.selection(plan);
        (
            selection.iter().map(|g| g.bytes).sum(),
            selection.iter().map(|g| g.location_count()).sum(),
        )
    }

    /// The folders the plan offers whole that were not ticked but lie inside a
    /// ticked age-limited location, whose sweep would otherwise enter them.
    fn unticked_folders_inside_sweeps(&self, plan: &CleanupPlan) -> Vec<CleanupGroup> {
        let swept: Vec<&Path> = self
            .selection(plan)
            .into_iter()
            .flat_map(|group| &group.targets)
            .filter(|target| matches!(target.kind, TargetKind::AgedFiles { .. }))
            .map(|target| target.path.as_path())
            .collect();
        let mut groups = plan.groups.clone();
        for (index, group) in groups.iter_mut().enumerate() {
            let ticked = self.selected_groups.contains(&index);
            group.targets.retain(|target| {
                !ticked
                    && target.kind == TargetKind::Directory
                    && swept.iter().any(|root| target.path.starts_with(root))
            });
        }
        groups
    }

    /// Run the executor over the current selection.
    ///
    /// The GUI never deletes permanently: everything goes to the platform
    /// trash, where it can be restored.
    pub fn run_cleanup(&mut self, ctx: &egui::Context, dry_run: bool) {
        let Phase::Ready(bundle) = &self.phase else {
            return;
        };
        if self.cleaning {
            return;
        }

        let bundle = Arc::clone(bundle);
        let root = bundle.plan.root.clone();
        let excludes = ExcludeSet::new(&bundle.settings.exclude);
        let include_hidden = bundle.settings.include_hidden;
        let groups: Vec<CleanupGroup> = self.selection(&bundle.plan).into_iter().cloned().collect();
        if groups.is_empty() {
            return;
        }
        let nested = self.unticked_folders_inside_sweeps(&bundle.plan);
        let limit = groups
            .iter()
            .map(|group| group.safety)
            .max()
            .unwrap_or(CleanupSafety::Safe)
            .min(CleanupSafety::Review);

        self.cleaning = true;
        // A token stays set once used, so each run gets its own.
        self.removal_cancel = CancelToken::new();
        let cancel = self.removal_cancel.clone();
        let tx = self.tx.clone();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let notice = DeathNotice {
                tx: tx.clone(),
                repaint: repaint.clone(),
                what: "removal",
                armed: true,
            };
            let classifier = Classifier::with_default_detectors();
            let known = KnownPaths::discover();
            let (groups, mut refused) = withhold_excluded(groups, &excludes);
            refused.extend(withhold_excluded(nested, &excludes).1);
            let executor = Executor::new(
                &root,
                &known,
                &classifier,
                ExecutionOptions {
                    dry_run,
                    permanent: false,
                    limit,
                    // The scan's own exclusions and hidden-directory policy.
                    // An age-limited sweep re-walks its folder, and without
                    // these it would delete storage the scan never counted
                    // or showed.
                    excludes,
                    include_hidden,
                },
            )
            .sparing(refused.iter().map(|held| held.path.clone()))
            .cancelled_by(cancel);
            let mut report = executor.run(groups.iter());
            report.failures.extend(refused);
            notice.disarm();
            let _ = tx.send(Msg::CleanFinished(Box::new(report)));
            repaint.request_repaint();
        });
    }

    /// Open `path`, or show it in the file manager. A failure is reported in
    /// the status bar.
    pub fn launch(&mut self, ctx: &egui::Context, action: Action, path: &Path) {
        let verb = match action {
            Action::Open => "open",
            Action::Reveal => "show",
        };
        let failure = format!("could not {verb} `{}`", path.display());
        self.error = None;
        match launch::command(action, path).and_then(|mut command| command.spawn()) {
            Ok(mut child) => {
                let tx = self.tx.clone();
                let repaint = ctx.clone();
                // Waiting also reaps the process. Explorer exits with 1 when it
                // succeeds, so its status says nothing.
                std::thread::spawn(move || match child.wait() {
                    Ok(status) if !cfg!(windows) && !status.success() => {
                        let _ = tx.send(Msg::LaunchFailed(format!("{failure}: {status}")));
                        repaint.request_repaint();
                    }
                    _ => {}
                });
            }
            Err(error) => self.error = Some(format!("{failure}: {error}")),
        }
        // The status bar is drawn before the view that was clicked.
        ctx.request_repaint();
    }

    /// Drain worker messages. Called once per frame.
    pub fn poll(&mut self) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                Msg::ScanFinished(result) => match *result {
                    Ok(bundle) => {
                        // Expand the first level so the tree is not a wall of
                        // closed rows.
                        self.expanded.insert(bundle.scan.tree.root());
                        self.phase = Phase::Ready(Arc::new(bundle));
                        self.view = View::Overview;
                    }
                    Err(message) => {
                        self.error = Some(message);
                        // A failed scan restores the results it interrupted;
                        // losing them to a typo would be pure punishment.
                        let previous = match std::mem::replace(&mut self.phase, Phase::Idle) {
                            Phase::Scanning(job) => job.previous,
                            other => {
                                self.phase = other;
                                None
                            }
                        };
                        if let Some(bundle) = previous {
                            self.phase = Phase::Ready(bundle);
                        }
                    }
                },
                Msg::CleanFinished(report) => {
                    self.cleaning = false;
                    let was_real = !report.dry_run;
                    if was_real {
                        // The disk changed; the old selection no longer
                        // describes it, and the plan must stop offering what
                        // is already in the trash.
                        self.selected_groups.clear();
                        if !report.removed.is_empty() {
                            self.drop_removed(&report);
                            self.update_largest(&report);
                        }
                    }
                    self.last_report = Some(*report);
                }
                Msg::LaunchFailed(message) => self.error = Some(message),
                Msg::WorkerDied(what) => {
                    self.error = Some(format!("the {what} worker stopped unexpectedly"));
                    self.cleaning = false;
                    // Leave a Ready phase alone (a dead cleanup worker does not
                    // invalidate the results); a dead scan restores what it
                    // interrupted.
                    let phase = std::mem::replace(&mut self.phase, Phase::Idle);
                    self.phase = match phase {
                        Phase::Scanning(job) => match job.previous {
                            Some(bundle) => Phase::Ready(bundle),
                            None => Phase::Idle,
                        },
                        other => other,
                    };
                }
            }
        }
    }

    /// Take what a real removal moved to the trash out of the Largest view.
    fn update_largest(&mut self, report: &ExecutionReport) {
        let Phase::Ready(bundle) = &mut self.phase else {
            return;
        };
        // `poll` runs at the top of the frame, before the views take their
        // handle, and the removal worker holds none, so this is the only one.
        if let Some(bundle) = Arc::get_mut(bundle) {
            drop_removed_files(&mut bundle.scan.largest_files, &report.removed);
            bundle.removed.record(&bundle.scan.tree, &report.removed);
            bundle.largest_directories = bundle
                .removed
                .largest_directories(&bundle.scan.tree, LARGEST_DIRECTORIES);
        }
    }

    /// Take what a real removal moved to the trash out of the showing plan.
    fn drop_removed(&mut self, report: &ExecutionReport) {
        let Phase::Ready(bundle) = &mut self.phase else {
            return;
        };
        // `poll` runs at the top of the frame, before the views take their
        // handle, and the removal worker holds none, so this is the only one.
        if let Some(bundle) = Arc::get_mut(bundle) {
            let Bundle {
                scan,
                plan,
                counted,
                refused,
                growth,
                ..
            } = bundle;
            let stale_bytes = |path: &std::path::Path| {
                scan.tree
                    .find(path)
                    .map_or(0, |id| scan.tree.node(id).total.stale_bytes)
            };
            drop_removed_targets(plan, report, stale_bytes);
            *counted = counted_plan(plan, &scan.tree, refused);
            // A stopped scan was not recorded, so the Growth view shows the
            // last recorded scan's figure, which stays as it was recorded.
            if !scan.cancelled {
                follow_plan(growth.as_mut(), counted);
            }
        }
    }
}

/// `plan` without the `refused` folders, totalled as `bloatrail clean` totals
/// it.
fn counted_plan(plan: &CleanupPlan, tree: &DirTree, refused: &[Failure]) -> CleanupPlan {
    let mut counted = plan.clone();
    // A folder that a removal has since taken is already out of the figures.
    let listed: Vec<Failure> = refused
        .iter()
        .filter(|held| {
            let mut targets = plan.groups.iter().flat_map(|group| &group.targets);
            targets.any(|target| target.path == held.path)
        })
        .cloned()
        .collect();
    for group in &mut counted.groups {
        group
            .targets
            .retain(|target| !listed.iter().any(|held| held.path == target.path));
        group.bytes = group.targets.iter().map(|target| target.bytes).sum();
    }
    counted.groups.retain(|group| !group.targets.is_empty());
    deduct_withheld(&mut counted, tree, &listed);
    counted
}

/// Keep the Growth view's recoverable figure for this scan in step with the
/// one the Cleanup view shows.
///
/// The series ends with this scan, and the Growth view calls its figure what
/// is recoverable "of what is here today", next to a button that opens the
/// Cleanup view, so both must agree. The recorded history is left as it is.
fn follow_plan(growth: Option<&mut Growth>, plan: &CleanupPlan) {
    if let Some(growth) = growth {
        growth.reclaimable_now = Some(plan.recoverable().0);
    }
}

/// What a removal took from beneath one age-limited target.
#[derive(Default)]
struct Swept {
    /// Old-file bytes that are gone, as the target counts them.
    bytes: u64,
    /// Files removed one by one.
    files: u64,
    /// Whether this target's own sweep removed anything, as opposed to a
    /// nested target's.
    own_sweep: bool,
    /// Whether anything beneath it failed to go.
    failed: bool,
}

/// Remove from `plan` everything `report` says was removed.
///
/// A whole-directory target goes once its path was removed; when a sweep
/// around it removed files from inside it instead, it loses their bytes and
/// goes once none of its files are left. An age-limited
/// target counts the old files of its whole subtree, so it loses the bytes of
/// every file removed beneath it and, for a directory target nested inside it,
/// that directory's old-file bytes as the scan measured them (`stale_bytes`).
/// It stays listed whenever something beneath it failed to go; otherwise it
/// goes once nothing old is left or once its own sweep ran to the end. Groups are
/// re-totalled from what remains and dropped once this removal emptied them.
fn drop_removed_targets(
    plan: &mut CleanupPlan,
    report: &ExecutionReport,
    stale_bytes: impl Fn(&std::path::Path) -> u64,
) {
    let removed: HashSet<&Path> = report.removed.iter().map(|r| r.path.as_path()).collect();
    let directory_targets: HashSet<&Path> = plan
        .groups
        .iter()
        .flat_map(|group| &group.targets)
        .filter(|target| target.kind == TargetKind::Directory)
        .map(|target| target.path.as_path())
        .collect();
    let aged_roots: Vec<PathBuf> = plan
        .groups
        .iter()
        .flat_map(|group| &group.targets)
        .filter(|target| matches!(target.kind, TargetKind::AgedFiles { .. }))
        .map(|target| target.path.clone())
        .collect();
    let removed_dirs: Vec<&Path> = removed
        .iter()
        .copied()
        .filter(|path| directory_targets.contains(path))
        .collect();
    let beneath = |path: &Path, root: &Path| path != root && path.starts_with(root);

    let mut swept: std::collections::HashMap<&Path, Swept> = Default::default();
    for root in &aged_roots {
        let root = root.as_path();
        let mut entry = Swept::default();
        for dir in removed_dirs.iter().filter(|dir| beneath(dir, root)) {
            entry.bytes = entry.bytes.saturating_add(stale_bytes(dir));
        }
        for removal in &report.removed {
            let path = removal.path.as_path();
            // A directory target's removal is counted above, and files swept
            // inside one that later went are already in its figure.
            if directory_targets.contains(path)
                || !beneath(path, root)
                || removed_dirs.iter().any(|dir| beneath(path, dir))
            {
                continue;
            }
            entry.bytes = entry.bytes.saturating_add(removal.bytes);
            entry.files += 1;
            if !aged_roots
                .iter()
                .any(|other| beneath(other, root) && beneath(path, other))
            {
                entry.own_sweep = true;
            }
        }
        // A failure at a nested directory target's own path belongs to that
        // target, which stays listed in its own group.
        entry.failed = report.failures.iter().any(|failure| {
            let path = failure.path.as_path();
            beneath(path, root) && !directory_targets.contains(path)
        });
        if entry.bytes > 0 || entry.files > 0 || entry.failed {
            swept.insert(root, entry);
        }
    }

    let mut emptied = vec![false; plan.groups.len()];
    for (group, emptied) in plan.groups.iter_mut().zip(&mut emptied) {
        let before = group.targets.len();
        let mut changed = false;
        group.targets.retain_mut(|target| match target.kind {
            TargetKind::Directory => {
                let path = target.path.as_path();
                if removed.contains(path) {
                    return false;
                }
                // A sweep of an age-limited target around it can take its
                // old files one by one while the directory itself stays.
                let (bytes, files) = report
                    .removed
                    .iter()
                    .filter(|removal| beneath(&removal.path, path))
                    .fold((0u64, 0u64), |(bytes, files), removal| {
                        (bytes.saturating_add(removal.bytes), files + 1)
                    });
                if files == 0 {
                    return true;
                }
                changed = true;
                target.bytes = target.bytes.saturating_sub(bytes);
                target.files = target.files.saturating_sub(files);
                target.files > 0
                    || report
                        .failures
                        .iter()
                        .any(|failure| beneath(&failure.path, path))
            }
            TargetKind::AgedFiles { .. } => {
                let Some(entry) = swept.get(target.path.as_path()) else {
                    return true;
                };
                changed = true;
                target.bytes = target.bytes.saturating_sub(entry.bytes);
                target.files = target.files.saturating_sub(entry.files);
                entry.failed || (target.bytes > 0 && (!entry.own_sweep || report.cancelled))
            }
            TargetKind::External => true,
        });
        if changed || group.targets.len() != before {
            group.bytes = group.targets.iter().map(|target| target.bytes).sum();
        }
        *emptied = before > 0 && group.targets.is_empty();
    }
    let mut emptied = emptied.into_iter();
    plan.groups.retain(|_| !emptied.next().unwrap_or(false));
}

/// Record a finished scan and read back the series it joins.
///
/// Runs on the scan worker, so the history files are read and written off the
/// UI thread. The scan ran with options built from the configuration the same
/// way the CLI builds them, so its coverage matches the CLI's and both extend
/// one growth window. The snapshot is built by the same library function the
/// CLI records through, with the configured `stale_days` the scan ran with,
/// and [`history::save`] applies the same retention. Recording is
/// best-effort, as in `bloatrail scan`: a read-only data directory costs the
/// history, never the scan.
///
/// A scan stopped early is not recorded — its partial totals would read as
/// shrinkage against the last full scan — so the series is then the record as
/// it stood. Otherwise the series ends with this scan whether or not the save
/// succeeded, the way `bloatrail growth` ends with its fresh scan.
fn record_history(scan: &ScanResult, stale_days: u32) -> Option<Growth> {
    let mut snapshots = history::load_all(&scan.root).unwrap_or_default();
    if !scan.cancelled {
        let snapshot = Snapshot::capture(scan, stale_days);
        let _ = history::save(&snapshot);
        snapshots.push(snapshot);
    }
    history::growth(&snapshots)
}

/// One place for every style decision.
///
/// Deliberate constraints: no gradients, no icon fonts, no rounded cards. The
/// look aims at a working desktop tool — hairline separators, 2px corners,
/// monospace numerals — rather than a marketing page.
fn configure_style(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 5.0);
        style.spacing.menu_margin = egui::Margin::same(8);
        style.spacing.scroll = egui::style::ScrollStyle::solid();

        let corners = egui::CornerRadius::same(2);
        style.visuals.widgets.noninteractive.corner_radius = corners;
        style.visuals.widgets.inactive.corner_radius = corners;
        style.visuals.widgets.hovered.corner_radius = corners;
        style.visuals.widgets.active.corner_radius = corners;
        style.visuals.widgets.open.corner_radius = corners;
        style.visuals.window_corner_radius = egui::CornerRadius::same(4);
        style.visuals.menu_corner_radius = egui::CornerRadius::same(2);

        // Focus states must be visible for keyboard use.
        style.visuals.selection.stroke.width = 1.0;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloatrail::analysis::domain::{Category, Confidence, Detection};
    use bloatrail::cleanup::executor::{Removal, RemovalMethod};
    use bloatrail::cleanup::planner::CleanupTarget;

    fn target(path: &str, bytes: u64, kind: TargetKind) -> CleanupTarget {
        CleanupTarget {
            path: PathBuf::from(path),
            bytes,
            files: 4,
            kind,
            confidence: Confidence::High,
            detection: Detection::new(
                Category::BuildArtifact,
                Confidence::High,
                CleanupSafety::Safe,
                "test",
            ),
        }
    }

    fn group(index: usize, targets: Vec<CleanupTarget>) -> CleanupGroup {
        CleanupGroup {
            index: Some(index),
            title: format!("group {index}"),
            safety: CleanupSafety::Safe,
            category: Category::BuildArtifact,
            technology: None,
            evidence: Vec::new(),
            regenerated_by: None,
            bytes: targets.iter().map(|t| t.bytes).sum(),
            targets,
            external: false,
        }
    }

    fn plan(groups: Vec<CleanupGroup>) -> CleanupPlan {
        CleanupPlan {
            root: PathBuf::from("/r"),
            groups,
            protected: Vec::new(),
            sparse_files: 0,
        }
    }

    fn removal(path: &str, bytes: u64) -> Removal {
        Removal {
            path: PathBuf::from(path),
            bytes,
            method: RemovalMethod::Trash,
        }
    }

    fn failure(path: &str) -> Failure {
        Failure {
            path: PathBuf::from(path),
            reason: "locked".to_string(),
            refused: false,
        }
    }

    #[test]
    fn removed_directories_and_emptied_groups_disappear() {
        let mut plan = plan(vec![
            group(1, vec![target("/r/a/target", 100, TargetKind::Directory)]),
            group(
                2,
                vec![
                    target("/r/b/node_modules", 50, TargetKind::Directory),
                    target("/r/c/node_modules", 30, TargetKind::Directory),
                ],
            ),
        ]);
        let report = ExecutionReport {
            removed: vec![
                removal("/r/a/target", 100),
                removal("/r/b/node_modules", 50),
            ],
            failures: vec![failure("/r/c/node_modules")],
            bytes_freed: 150,
            dry_run: false,
            cancelled: false,
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].title, "group 2");
        assert_eq!(plan.groups[0].targets.len(), 1);
        assert_eq!(
            plan.groups[0].targets[0].path,
            PathBuf::from("/r/c/node_modules")
        );
        assert_eq!(plan.groups[0].bytes, 30);
        assert_eq!(plan.recoverable().0, 30);
    }

    #[test]
    fn aged_targets_shrink_and_go_once_fully_swept() {
        let days = TargetKind::AgedFiles { days: 90 };
        let mut plan = plan(vec![
            group(1, vec![target("/r/Downloads", 100, days)]),
            group(2, vec![target("/r/tmp", 40, days)]),
        ]);
        let report = ExecutionReport {
            removed: vec![
                removal("/r/Downloads/a.zip", 60),
                removal("/r/tmp/x.log", 25),
                removal("/r/tmp/y.log", 15),
            ],
            failures: vec![failure("/r/Downloads/b.zip")],
            bytes_freed: 100,
            dry_run: false,
            cancelled: false,
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].targets[0].bytes, 40);
        assert_eq!(plan.groups[0].targets[0].files, 3);
        assert_eq!(plan.groups[0].bytes, 40);
    }

    #[test]
    fn nothing_removed_leaves_the_plan_alone() {
        let mut plan = plan(vec![group(
            1,
            vec![target("/r/a/target", 100, TargetKind::Directory)],
        )]);
        let report = ExecutionReport {
            failures: vec![failure("/r/a/target")],
            dry_run: false,
            ..ExecutionReport::default()
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].bytes, 100);
    }

    #[test]
    fn a_nested_directory_takes_its_old_files_off_the_surrounding_target() {
        let mut plan = plan(vec![
            group(
                1,
                vec![target("/r/proj/target", 500, TargetKind::Directory)],
            ),
            group(
                2,
                vec![target("/r", 300, TargetKind::AgedFiles { days: 90 })],
            ),
        ]);
        let report = ExecutionReport {
            removed: vec![removal("/r/proj/target", 500)],
            bytes_freed: 500,
            dry_run: false,
            ..ExecutionReport::default()
        };
        let stale = |path: &std::path::Path| {
            if path == std::path::Path::new("/r/proj/target") {
                120
            } else {
                0
            }
        };
        drop_removed_targets(&mut plan, &report, stale);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].targets[0].path, PathBuf::from("/r"));
        assert_eq!(plan.groups[0].bytes, 180);
        assert_eq!(plan.recoverable().0, 180);
    }

    #[test]
    fn an_aged_target_with_a_failure_stays_listed_even_when_its_bytes_run_out() {
        let mut plan = plan(vec![group(
            1,
            vec![target(
                "/r/Downloads",
                100,
                TargetKind::AgedFiles { days: 90 },
            )],
        )]);
        // Files that aged past the threshold after the scan push the removed
        // bytes over the planned figure, yet one file failed to move.
        let report = ExecutionReport {
            removed: vec![
                removal("/r/Downloads/a.zip", 70),
                removal("/r/Downloads/b.zip", 50),
            ],
            failures: vec![failure("/r/Downloads/c.zip")],
            bytes_freed: 120,
            dry_run: false,
            cancelled: false,
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(
            plan.groups[0].targets[0].path,
            PathBuf::from("/r/Downloads")
        );
        assert!(plan.groups[0].is_selectable());
    }

    #[test]
    fn sweeping_only_the_outer_location_shrinks_a_directory_inside_it() {
        let mut plan = plan(vec![
            group(
                1,
                vec![target("/r/Temp", 70, TargetKind::AgedFiles { days: 90 })],
            ),
            group(
                2,
                vec![target("/r/Temp/app/__pycache__", 50, TargetKind::Directory)],
            ),
        ]);
        // Only the Temp group was ticked; its sweep also took an old file
        // from inside the separately offered `__pycache__`.
        let report = ExecutionReport {
            removed: vec![
                removal("/r/Temp/old.log", 50),
                removal("/r/Temp/app/__pycache__/m.pyc", 20),
            ],
            bytes_freed: 70,
            dry_run: false,
            ..ExecutionReport::default()
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        let pycache = &plan.groups[0].targets[0];
        assert_eq!(pycache.path, PathBuf::from("/r/Temp/app/__pycache__"));
        assert_eq!(pycache.bytes, 30);
        assert_eq!(pycache.files, 3);
        assert_eq!(plan.groups[0].bytes, 30);
        assert_eq!(plan.recoverable().0, 30);
    }

    #[test]
    fn a_directory_whose_files_were_all_swept_goes() {
        let mut plan = plan(vec![
            group(
                1,
                vec![target("/r/Temp", 40, TargetKind::AgedFiles { days: 90 })],
            ),
            group(2, vec![target("/r/Temp/cache", 40, TargetKind::Directory)]),
        ]);
        let report = ExecutionReport {
            removed: (0..4)
                .map(|n| removal(&format!("/r/Temp/cache/{n}.bin"), 10))
                .collect(),
            bytes_freed: 40,
            dry_run: false,
            ..ExecutionReport::default()
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert!(plan.groups.is_empty());
        assert_eq!(plan.recoverable().0, 0);
    }

    #[test]
    fn a_stopped_sweep_leaves_its_location_listed() {
        let mut plan = plan(vec![group(
            1,
            vec![target(
                "/r/Downloads",
                100,
                TargetKind::AgedFiles { days: 90 },
            )],
        )]);
        let report = ExecutionReport {
            removed: vec![removal("/r/Downloads/a.zip", 60)],
            bytes_freed: 60,
            cancelled: true,
            ..ExecutionReport::default()
        };
        drop_removed_targets(&mut plan, &report, |_| 0);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].bytes, 40);
    }

    /// An app showing a finished scan of `root` that ran under `exclude`.
    fn app_showing(root: &Path, exclude: &str) -> App {
        let settings = Settings {
            exclude: vec![exclude.to_string()],
            ..Settings::default()
        };
        let options = settings.scan_options(root.to_path_buf());
        let known = KnownPaths::discover();
        let classifier = Classifier::with_default_detectors();
        let scan = scanner::scan(&options, &classifier, &known).unwrap();
        let plan = CleanupPlan::from_scan_with(&scan, settings.stale_days)
            .without_excluded(&options.excludes);
        let refused = withhold_excluded(plan.groups.clone(), &options.excludes).1;
        let counted = counted_plan(&plan, &scan.tree, &refused);
        let bundle = Bundle {
            scan,
            plan,
            counted,
            refused,
            largest_directories: Vec::new(),
            removed: Removed::default(),
            known,
            growth: None,
            settings,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        App {
            path_text: String::new(),
            view: View::Cleanup,
            largest_mode: LargestMode::Files,
            selected_node: None,
            expanded: HashSet::new(),
            selected_groups: HashSet::new(),
            confirm_open: false,
            confirm_just_opened: false,
            last_report: None,
            cleaning: false,
            removal_cancel: CancelToken::new(),
            error: None,
            close_after_clean: false,
            #[cfg(feature = "screenshots")]
            shot: None,
            phase: Phase::Ready(Arc::new(bundle)),
            tx,
            rx,
            scan_elapsed: std::time::Instant::now(),
        }
    }

    #[test]
    fn an_age_limited_sweep_leaves_a_refused_folder_whole() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("tmp/__pycache__");
        std::fs::create_dir_all(&cache).unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(400 * 86_400);
        for name in ["loose.dat", "__pycache__/m.pyc", "__pycache__/notes.keepme"] {
            let file = std::fs::File::create(temp.path().join("tmp").join(name)).unwrap();
            std::io::Write::write_all(&mut &file, &[0u8; 1000]).unwrap();
            file.set_modified(then).unwrap();
        }

        // With the refused folder ticked beside the sweep, and without it.
        for both in [true, false] {
            let mut app = app_showing(temp.path(), "*.keepme");
            let bundle = app.bundle().unwrap();
            assert_eq!(bundle.plan.groups.len(), 2, "{:?}", bundle.plan.groups);
            app.selected_groups = (0..2)
                .filter(|&index| both || bundle.plan.groups[index].targets[0].path.ends_with("tmp"))
                .collect();
            drop(bundle);

            // A preview walks exactly as a removal does, and removes nothing.
            app.run_cleanup(&egui::Context::default(), true);
            let Ok(Msg::CleanFinished(report)) =
                app.rx.recv_timeout(std::time::Duration::from_secs(60))
            else {
                panic!("the removal worker sent no report");
            };

            let removed: Vec<_> = report.removed.iter().map(|r| &r.path).collect();
            assert_eq!(removed.len(), 1, "both ticked: {both}, {removed:?}");
            assert!(removed[0].ends_with("loose.dat"), "{removed:?}");
            assert_eq!(report.refused_count(), 1, "{:?}", report.failures);
            assert!(report.failures[0].path.ends_with("__pycache__"));
            assert!(report.failures[0].reason.contains("notes.keepme"));
        }
    }

    #[test]
    fn a_refused_folder_is_left_out_of_the_recoverable_total() {
        let temp = tempfile::tempdir().unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(400 * 86_400);
        // `tmp` is age-limited and counts the refused folder inside it too.
        for name in [
            "tmp/loose.dat",
            "tmp/__pycache__/m.pyc",
            "tmp/__pycache__/notes.keepme",
            "ok/__pycache__/m.pyc",
        ] {
            let path = temp.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = std::fs::File::create(path).unwrap();
            std::io::Write::write_all(&mut &file, &[0u8; 1000]).unwrap();
            file.set_modified(then).unwrap();
        }

        let mut app = app_showing(temp.path(), "*.keepme");
        let bundle = app.bundle().unwrap();
        // The accepted folder and the loose file; the refused folder stays
        // listed but is counted neither as itself nor as part of `tmp`.
        assert_eq!(bundle.counted.recoverable().0, 2000);
        assert_eq!(bundle.plan.recoverable().0, 4000);

        // What `bloatrail clean` reports for the same scan.
        let excludes = ExcludeSet::new(&bundle.settings.exclude);
        let mut cli = bundle.plan.clone();
        let (groups, withheld) = withhold_excluded(std::mem::take(&mut cli.groups), &excludes);
        cli.groups = groups;
        deduct_withheld(&mut cli, &bundle.scan.tree, &withheld);
        assert_eq!(withheld.len(), 1);
        assert_eq!(bundle.counted.recoverable(), cli.recoverable());
        assert_eq!(
            bundle.counted.automatically_safe(),
            cli.automatically_safe()
        );
        // The scan resolves its root, so on macOS and on a runner with a short
        // temp path the folder it lists is spelled differently from `temp`.
        let accepted = bundle.plan.root.join("ok").join("__pycache__");
        drop(bundle);

        // Removing the accepted folder leaves only the loose file to count.
        app.drop_removed(&ExecutionReport {
            removed: vec![Removal {
                path: accepted,
                bytes: 1000,
                method: RemovalMethod::Trash,
            }],
            bytes_freed: 1000,
            ..ExecutionReport::default()
        });
        assert_eq!(app.bundle().unwrap().counted.recoverable().0, 1000);
    }

    /// Draw one frame of the whole app without opening a window. Returns each
    /// piece of text drawn and the middle of where it was drawn.
    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let mut host = eframe::Frame::_new_kittest();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 640.0),
            )),
            events,
            ..egui::RawInput::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            let ctx = ui.ctx().clone();
            eframe::App::logic(app, &ctx, &mut host);
            eframe::App::ui(app, ui, &mut host);
        });
        // Nothing paints here, so the font texture is discarded on purpose.
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((
                    text.galley.text().to_string(),
                    text.visual_bounding_rect().center(),
                )),
                _ => None,
            })
            .collect()
    }

    fn shows(texts: &[(String, egui::Pos2)], wanted: &str) -> bool {
        texts.iter().any(|(text, _)| text == wanted)
    }

    /// Press and release the mouse over the one button labelled `label`.
    fn click(app: &mut App, ctx: &egui::Context, label: &str) {
        let texts = frame(app, ctx, Vec::new());
        let found: Vec<_> = texts.iter().filter(|(text, _)| text == label).collect();
        assert_eq!(found.len(), 1, "`{label}` in {texts:?}");
        let pos = found[0].1;
        frame(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let button = egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(app, ctx, vec![button]);
        }
    }

    #[test]
    fn clicking_cancel_stops_a_removal_and_the_report_says_so() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("ok/__pycache__/m.pyc");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, [0u8; 1000]).unwrap();

        let ctx = egui::Context::default();
        configure_style(&ctx);
        let mut app = app_showing(temp.path(), "*.keepme");
        assert!(!shows(&frame(&mut app, &ctx, Vec::new()), "Cancel"));

        // The preview runs from its button to the report on screen.
        click(&mut app, &ctx, "Select safe");
        assert_eq!(app.selected_groups.len(), 1);
        click(&mut app, &ctx, "Preview");
        let started = std::time::Instant::now();
        while app.last_report.is_none() {
            assert!(started.elapsed().as_secs() < 60, "no report arrived");
            std::thread::sleep(std::time::Duration::from_millis(5));
            app.poll();
        }
        let texts = frame(&mut app, &ctx, Vec::new());
        assert!(shows(&texts, "Preview: nothing was changed"), "{texts:?}");

        // A removal this small ends before a click could land, so the running
        // state is set by hand and the executor starts after the click.
        app.last_report = None;
        app.cleaning = true;
        app.removal_cancel = CancelToken::new();
        assert!(shows(&frame(&mut app, &ctx, Vec::new()), "Working…"));
        click(&mut app, &ctx, "Cancel");
        assert!(app.stop_requested());
        assert!(shows(&frame(&mut app, &ctx, Vec::new()), "Stopping…"));

        let bundle = app.bundle().unwrap();
        let known = KnownPaths::discover();
        let classifier = Classifier::with_default_detectors();
        let options = ExecutionOptions {
            dry_run: false,
            permanent: false,
            limit: CleanupSafety::Review,
            excludes: ExcludeSet::new(&bundle.settings.exclude),
            include_hidden: bundle.settings.include_hidden,
        };
        let report = Executor::new(&bundle.plan.root, &known, &classifier, options)
            .cancelled_by(app.removal_cancel.clone())
            .run(bundle.plan.groups.iter());
        app.tx
            .send(Msg::CleanFinished(Box::new(report)))
            .unwrap_or_else(|_| panic!("the app dropped its channel"));

        let texts = frame(&mut app, &ctx, Vec::new());
        assert!(!app.cleaning);
        assert!(
            shows(&texts, "Stopped on request: the rest was left in place."),
            "{texts:?}"
        );
        assert!(!shows(&texts, "Cancel"), "{texts:?}");
        assert!(file.exists());
    }

    fn growth(reclaimable_now: u64) -> Growth {
        Growth {
            points: Vec::new(),
            span: 0,
            categories: Vec::new(),
            directories: Vec::new(),
            net: 0,
            volume: None,
            reclaimable_now: Some(reclaimable_now),
            coverage_changed_at: None,
            earlier_scans: 0,
            recorded_free_space: 0,
        }
    }

    #[test]
    fn the_growth_figure_follows_the_trimmed_plan() {
        let mut plan = plan(vec![
            group(1, vec![target("/r/a/target", 100, TargetKind::Directory)]),
            group(
                2,
                vec![target("/r/b/node_modules", 30, TargetKind::Directory)],
            ),
        ]);
        let mut growth = growth(plan.recoverable().0);
        let report = ExecutionReport {
            removed: vec![removal("/r/a/target", 100)],
            bytes_freed: 100,
            dry_run: false,
            ..ExecutionReport::default()
        };
        drop_removed_targets(&mut plan, &report, |_| 0);
        follow_plan(Some(&mut growth), &plan);

        assert_eq!(growth.reclaimable_now, Some(30));
        assert_eq!(growth.reclaimable_now, Some(plan.recoverable().0));
    }
}
