//! Application state and background work.
//!
//! The UI thread never scans, never deletes and never touches the scan
//! history. All three run on worker threads that report back over a channel;
//! the frame loop polls the channel and the scan's shared counters.
//! Cancellation uses the same [`CancelToken`] the CLI wires to Ctrl+C.

use eframe::egui;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

use bloatrail::analysis::Classifier;
use bloatrail::analysis::CleanupSafety;
use bloatrail::cleanup::executor::{ExecutionOptions, ExecutionReport, Executor};
use bloatrail::cleanup::planner::{CleanupGroup, CleanupPlan};
use bloatrail::history::{self, Growth, Snapshot};
use bloatrail::pattern::ExcludeSet;
use bloatrail::platform::KnownPaths;
use bloatrail::scanner::progress::Counters;
use bloatrail::scanner::tree::NodeId;
use bloatrail::scanner::{self, CancelToken, ScanOptions, ScanResult};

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
    /// Well-known locations, used to abbreviate paths for display.
    pub known: KnownPaths,
    /// The recorded series for this folder, ending with this scan unless it
    /// was stopped early. `None` when nothing has been recorded at all.
    pub growth: Option<Growth>,
}

/// Messages from worker threads.
enum Msg {
    ScanFinished(Box<Result<Bundle, String>>),
    CleanFinished(Box<ExecutionReport>),
    WorkerDied(&'static str),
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
                ..ScanOptions::new(root)
            };
            let classifier = Classifier::with_default_detectors();
            let known = KnownPaths::discover();
            let result = scanner::scan_with_progress(&options, &classifier, &known, counters)
                .map(|scan| {
                    let plan = CleanupPlan::from_scan(&scan);
                    let growth = record_history(&scan);
                    Bundle {
                        scan,
                        plan,
                        known,
                        growth,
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
        let groups: Vec<CleanupGroup> = self.selection(&bundle.plan).into_iter().cloned().collect();
        if groups.is_empty() {
            return;
        }
        let limit = groups
            .iter()
            .map(|group| group.safety)
            .max()
            .unwrap_or(CleanupSafety::Safe)
            .min(CleanupSafety::Review);

        self.cleaning = true;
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
            let executor = Executor::new(
                &root,
                &known,
                &classifier,
                ExecutionOptions {
                    dry_run,
                    permanent: false,
                    limit,
                    excludes: ExcludeSet::default(),
                    // The app scans with `ScanOptions::new`, which does not
                    // traverse hidden directories, and offers no toggle for
                    // it. An age-limited sweep must use the same policy or it
                    // would delete storage the scan never counted or showed.
                    include_hidden: false,
                },
            );
            let report = executor.run(groups.iter());
            notice.disarm();
            let _ = tx.send(Msg::CleanFinished(Box::new(report)));
            repaint.request_repaint();
        });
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
                        }
                    }
                    self.last_report = Some(*report);
                }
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

    /// Take what a real removal moved to the trash out of the showing plan.
    fn drop_removed(&mut self, report: &ExecutionReport) {
        let Phase::Ready(bundle) = &mut self.phase else {
            return;
        };
        // `poll` runs at the top of the frame, before the views take their
        // handle, and the removal worker holds none, so this is the only one.
        if let Some(bundle) = Arc::get_mut(bundle) {
            drop_removed_targets(&mut bundle.plan, report);
        }
    }
}

/// Remove from `plan` everything `report` says was removed.
///
/// A whole-directory target goes once its path was removed. An age-limited
/// target loses the bytes of the files removed beneath it, and goes when that
/// leaves nothing or when its sweep removed files and reported no failure.
/// Groups are re-totalled from what remains and dropped once empty. Paths
/// that failed are absent from `report.removed`, so they stay listed.
fn drop_removed_targets(plan: &mut CleanupPlan, report: &ExecutionReport) {
    use bloatrail::cleanup::planner::TargetKind;
    use std::path::Path;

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

    // Bytes and files removed beneath each age-limited target, attributing
    // every file to the deepest such target that contains it.
    let mut swept: std::collections::HashMap<PathBuf, (u64, u64)> = Default::default();
    for removal in &report.removed {
        if directory_targets.contains(removal.path.as_path()) {
            continue;
        }
        let owner = aged_roots
            .iter()
            .filter(|root| removal.path.starts_with(root) && removal.path != **root)
            .max_by_key(|root| root.components().count());
        if let Some(owner) = owner {
            let entry = swept.entry(owner.clone()).or_default();
            entry.0 = entry.0.saturating_add(removal.bytes);
            entry.1 += 1;
        }
    }

    let mut emptied = vec![false; plan.groups.len()];
    for (group, emptied) in plan.groups.iter_mut().zip(&mut emptied) {
        let before = group.targets.len();
        let mut changed = false;
        group.targets.retain_mut(|target| match target.kind {
            TargetKind::Directory => !removed.contains(target.path.as_path()),
            TargetKind::AgedFiles { .. } => {
                let Some(&(bytes, files)) = swept.get(&target.path) else {
                    return true;
                };
                changed = true;
                target.bytes = target.bytes.saturating_sub(bytes);
                target.files = target.files.saturating_sub(files);
                let failed_here = report
                    .failures
                    .iter()
                    .any(|failure| failure.path.starts_with(&target.path));
                target.bytes > 0 && failed_here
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

#[cfg(test)]
mod tests {
    use super::*;
    use bloatrail::analysis::domain::{Category, Confidence, Detection};
    use bloatrail::cleanup::executor::{Failure, Removal, RemovalMethod};
    use bloatrail::cleanup::planner::{CleanupTarget, TargetKind};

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
            removed: vec![removal("/r/a/target", 100), removal("/r/b/node_modules", 50)],
            failures: vec![failure("/r/c/node_modules")],
            bytes_freed: 150,
            dry_run: false,
        };
        drop_removed_targets(&mut plan, &report);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].title, "group 2");
        assert_eq!(plan.groups[0].targets.len(), 1);
        assert_eq!(plan.groups[0].targets[0].path, PathBuf::from("/r/c/node_modules"));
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
        };
        drop_removed_targets(&mut plan, &report);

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
        drop_removed_targets(&mut plan, &report);

        assert_eq!(plan.groups.len(), 1);
        assert_eq!(plan.groups[0].bytes, 100);
    }
}

/// Record a finished scan and read back the series it joins.
///
/// Runs on the scan worker, so the history files are read and written off the
/// UI thread. The snapshot is built by the same library function the CLI
/// records through, with the default stale-days threshold the app's scans
/// run with. Recording is best-effort, as in `bloatrail scan`: a read-only
/// data directory costs the history, never the scan.
///
/// A scan stopped early is not recorded — its partial totals would read as
/// shrinkage against the last full scan — so the series is then the record as
/// it stood. Otherwise the series ends with this scan whether or not the save
/// succeeded, the way `bloatrail growth` ends with its fresh scan.
fn record_history(scan: &ScanResult) -> Option<Growth> {
    let mut snapshots = history::load_all(&scan.root).unwrap_or_default();
    if !scan.cancelled {
        let snapshot = Snapshot::capture(scan, scanner::DEFAULT_STALE_DAYS);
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
