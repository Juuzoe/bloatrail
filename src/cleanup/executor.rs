//! Executing an approved cleanup selection.
//!
//! The executor is structured so that a dry run is not a *policy* but a
//! *structure*: every mutating call sits in one of two private methods,
//! `remove` and `remove_batch`, which both return before it when
//! [`ExecutionOptions::dry_run`] is set, and the integration tests assert that
//! every file survives a dry run of a plan that would otherwise delete them.
//!
//! Removal defaults to the platform trash. Permanent deletion exists but has to
//! be asked for by name.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::analysis::domain::CleanupSafety;
use crate::analysis::{sensitive, Classifier};
use crate::cleanup::planner::{CleanupGroup, CleanupPlan, CleanupTarget, TargetKind};
use crate::cleanup::safety::{read_markers, SafetyGuard};
use crate::error::{Error, Result};
use crate::pattern::{ExcludeSet, Obstacle};
use crate::platform::KnownPaths;
use crate::scanner::tree::DirTree;
use crate::scanner::CancelToken;

/// Files an age-limited sweep moves to the trash in one call.
///
/// Each call has a fixed cost, on Windows a large one. A request to stop waits
/// for the call in progress, so this also bounds how long that takes.
const TRASH_BATCH: usize = 100;

/// How a removal was performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalMethod {
    /// Moved to the platform trash / recycle bin.
    Trash,
    /// Deleted irreversibly.
    Permanent,
    /// Nothing happened; this was a dry run.
    Simulated,
}

impl RemovalMethod {
    /// Human-readable description.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            RemovalMethod::Trash => "moved to trash",
            RemovalMethod::Permanent => "deleted",
            RemovalMethod::Simulated => "would be removed",
        }
    }
}

/// One completed (or simulated) removal.
#[derive(Debug, Clone)]
pub struct Removal {
    /// What was removed.
    pub path: PathBuf,
    /// How many bytes it accounted for.
    pub bytes: u64,
    /// How it was removed.
    pub method: RemovalMethod,
}

/// One removal that did not happen.
#[derive(Debug, Clone)]
pub struct Failure {
    /// What was not removed.
    pub path: PathBuf,
    /// Why not.
    pub reason: String,
    /// `true` when Bloatrail declined on safety grounds rather than failing.
    pub refused: bool,
}

/// The outcome of an execution.
#[derive(Debug, Clone, Default)]
pub struct ExecutionReport {
    /// Successful (or simulated) removals.
    pub removed: Vec<Removal>,
    /// Everything that was skipped, with a reason.
    pub failures: Vec<Failure>,
    /// Bytes accounted for by `removed`.
    pub bytes_freed: u64,
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// Whether the run was stopped on request with items still to go.
    pub cancelled: bool,
}

impl ExecutionReport {
    /// Number of locations refused by the safety layer.
    #[must_use]
    pub fn refused_count(&self) -> usize {
        self.failures.iter().filter(|f| f.refused).count()
    }

    /// Number of locations that failed for other reasons.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.failures.iter().filter(|f| !f.refused).count()
    }
}

/// Execution settings.
#[derive(Debug, Clone, Default)]
pub struct ExecutionOptions {
    /// When set, absolutely nothing is modified.
    pub dry_run: bool,
    /// Delete permanently instead of moving to the trash.
    pub permanent: bool,
    /// The most permissive classification this run may act on.
    pub limit: CleanupSafety,
    /// The same exclusions the scan used.
    ///
    /// Age-limited removal re-walks a directory rather than replaying a stored
    /// file list, so without these it could delete files the scan was told to
    /// ignore — and which therefore never appeared in the preview.
    pub excludes: ExcludeSet,
    /// The same hidden-directory policy the scan used.
    ///
    /// For exactly the reason above. The walk that produced the preview skips
    /// dot-directories unless asked not to, so their bytes are in nobody's
    /// total and on nobody's screen; a sweep that descends into them anyway
    /// deletes storage the user was never shown.
    pub include_hidden: bool,
}

impl ExecutionOptions {
    /// A dry run that would act on nothing more permissive than `Safe`.
    #[must_use]
    pub fn dry_run() -> Self {
        ExecutionOptions {
            dry_run: true,
            permanent: false,
            limit: CleanupSafety::Safe,
            excludes: ExcludeSet::default(),
            include_hidden: false,
        }
    }
}

/// Performs removals under the supervision of a [`SafetyGuard`].
pub struct Executor<'a> {
    guard: SafetyGuard<'a>,
    options: ExecutionOptions,
    spared: HashSet<PathBuf>,
    cancel: CancelToken,
}

impl<'a> Executor<'a> {
    /// Build an executor for one run.
    #[must_use]
    pub fn new(
        root: &'a Path,
        known: &'a KnownPaths,
        classifier: &'a Classifier,
        options: ExecutionOptions,
    ) -> Self {
        Executor {
            guard: SafetyGuard::new(root, known, classifier, options.limit),
            options,
            spared: HashSet::new(),
            cancel: CancelToken::new(),
        }
    }

    /// Stop between items once `cancel` is set.
    ///
    /// What was removed by then stays in the report, and
    /// [`ExecutionReport::cancelled`] says that the run was cut short.
    #[must_use]
    pub fn cancelled_by(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Keep age-limited sweeps out of these directories.
    ///
    /// Meant for the folders [`withhold_excluded`] refused: a sweep of an
    /// age-limited location around one would otherwise remove its old files
    /// one by one.
    #[must_use]
    pub fn sparing(mut self, directories: impl IntoIterator<Item = PathBuf>) -> Self {
        self.spared.extend(directories);
        self
    }

    /// Execute every target in `groups`.
    #[must_use]
    pub fn run<'g>(&self, groups: impl IntoIterator<Item = &'g CleanupGroup>) -> ExecutionReport {
        let mut report = ExecutionReport {
            dry_run: self.options.dry_run,
            ..ExecutionReport::default()
        };

        'groups: for group in groups {
            if !group.is_selectable() {
                report.failures.push(Failure {
                    path: PathBuf::from(&group.title),
                    reason: "this group cannot be removed by Bloatrail".to_string(),
                    refused: true,
                });
                continue;
            }
            for target in &group.targets {
                if self.cancel.is_cancelled() {
                    report.cancelled = true;
                    break 'groups;
                }
                match self.execute_target(target) {
                    Ok(sweep) => {
                        report.cancelled |= sweep.stopped;
                        for removal in sweep.removed {
                            report.bytes_freed = report.bytes_freed.saturating_add(removal.bytes);
                            report.removed.push(removal);
                        }
                        report.failures.extend(sweep.preserved);
                    }
                    Err(error) => report.failures.push(Failure {
                        path: target.path.clone(),
                        reason: error.to_string(),
                        refused: matches!(error, Error::RefusedDeletion { .. }),
                    }),
                }
            }
        }

        report
    }

    fn execute_target(&self, target: &CleanupTarget) -> Result<AgedSweep> {
        self.guard.verify(target)?;

        match target.kind {
            TargetKind::Directory => {
                let removal = self.remove(&target.path, target.bytes)?;
                Ok(AgedSweep {
                    removed: vec![removal],
                    preserved: Vec::new(),
                    stopped: false,
                })
            }
            TargetKind::AgedFiles { days } => self.remove_aged_files(&target.path, days),
            TargetKind::External => Err(Error::refused(
                &target.path,
                "this storage is managed by an external tool",
            )),
        }
    }

    /// Remove one path.
    ///
    /// Apart from the trash call in [`Executor::remove_batch`], every mutating
    /// call in Bloatrail funnels through this function, and the dry-run check
    /// is its first statement.
    fn remove(&self, path: &Path, bytes: u64) -> Result<Removal> {
        if self.options.dry_run {
            return Ok(Removal {
                path: path.to_path_buf(),
                bytes,
                method: RemovalMethod::Simulated,
            });
        }

        if self.options.permanent {
            // The guard verified this path some time ago. Look again, without
            // following anything, at the last possible moment: a directory
            // swapped for a link or junction in between must not lead
            // `remove_dir_all` into whatever the link points at.
            let meta = std::fs::symlink_metadata(path).map_err(|error| Error::io(path, error))?;
            if meta.file_type().is_symlink() || crate::platform::is_reparse_point(&meta) {
                return Err(Error::refused(
                    path,
                    "it became a link or junction after it was verified",
                ));
            }
            let result = if meta.is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            };
            result.map_err(|error| Error::io(path, error))?;
            return Ok(Removal {
                path: path.to_path_buf(),
                bytes,
                method: RemovalMethod::Permanent,
            });
        }

        trash::delete(path).map_err(|error| Error::Trash {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        Ok(Removal {
            path: path.to_path_buf(),
            bytes,
            method: RemovalMethod::Trash,
        })
    }

    /// Remove several files, moving them to the trash in one call. Each file
    /// comes back with its own outcome.
    fn remove_batch(&self, files: Vec<(PathBuf, u64)>) -> Vec<(PathBuf, Result<Removal>)> {
        // A dry run and a permanent deletion gain nothing from batching, and
        // `remove` already does both properly.
        if self.options.dry_run || self.options.permanent || files.len() < 2 {
            return files
                .into_iter()
                .map(|(path, bytes)| {
                    let outcome = self.remove(&path, bytes);
                    (path, outcome)
                })
                .collect();
        }

        trash_together(
            files,
            |paths| trash::delete_all(paths).map_err(|error| error.to_string()),
            |path| trash::delete(path).map_err(|error| error.to_string()),
        )
    }

    /// Remove files older than `days` beneath `dir`, leaving the directory
    /// structure intact.
    ///
    /// Directories are never removed here: an empty `Downloads/receipts/` is
    /// harmless, whereas removing it could break something that expects it.
    ///
    /// This is the one target kind whose removals are not the path the
    /// [`SafetyGuard`] verified — the guard clears the container, and then
    /// this walks it live. Everything the walk meets is therefore re-checked
    /// on its own account, and whatever it leaves behind, other than files
    /// newer than the threshold, is reported rather than passed over in
    /// silence.
    fn remove_aged_files(&self, dir: &Path, days: u32) -> Result<AgedSweep> {
        let cutoff = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(u64::from(days) * 86_400))
            .ok_or_else(|| Error::refused(dir, "the age threshold is out of range"))?;

        let mut sweep = AgedSweep::default();
        // Each folder waiting its turn, with its own markers and its parent's.
        let above = [
            read_markers(dir),
            dir.parent().map(read_markers).unwrap_or_default(),
        ];
        let mut stack = vec![(dir.to_path_buf(), above)];
        // Old files waiting to be removed together.
        let mut pending: Vec<(PathBuf, u64)> = Vec::new();

        while let Some((current, above)) = stack.pop() {
            let entries = match std::fs::read_dir(&current) {
                Ok(entries) => entries,
                Err(error) => {
                    sweep.unread(current, &error);
                    continue;
                }
            };
            for entry in entries {
                if self.cancel.is_cancelled() {
                    sweep.stopped = true;
                    return Ok(sweep);
                }
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        sweep.unread(current.clone(), &error);
                        break;
                    }
                };
                let (file_type, meta) = match (entry.file_type(), entry.metadata()) {
                    (Ok(file_type), Ok(meta)) => (file_type, meta),
                    (Err(error), _) | (_, Err(error)) => {
                        sweep.unread(entry.path(), &error);
                        continue;
                    }
                };
                // Whether this entry is old enough to have been removed.
                let due = meta.modified().map(|modified| modified < cutoff);
                let is_due = !matches!(due, Ok(false));

                // Never follow a link or a junction: its target may be anywhere.
                if file_type.is_symlink() || crate::platform::is_reparse_point(&meta) {
                    if is_due {
                        sweep.keep(entry.path(), "links and junctions are never touched");
                    }
                    continue;
                }

                let raw_name = entry.file_name();
                let name = raw_name.to_string_lossy();

                // Already reported by whoever asked for it to be spared.
                if file_type.is_dir() && self.spared.contains(&entry.path()) {
                    continue;
                }

                // The scan never saw excluded paths, so they never appeared in
                // the preview and must not be removed here either.
                if self.options.excludes.excludes(&entry.path(), &name) {
                    if file_type.is_dir() || is_due {
                        sweep.keep(entry.path(), "it is excluded in the configuration");
                    }
                    continue;
                }

                if file_type.is_dir() {
                    // The scan's own traversal policy. Bytes it declined to
                    // walk are in no total the user was shown, so deleting
                    // them here would act beyond the preview.
                    if !self.options.include_hidden && is_hidden(&name) {
                        sweep.keep(
                            entry.path(),
                            "it is hidden, and hidden folders are not included in this run",
                        );
                        continue;
                    }
                    match self
                        .guard
                        .refuse_descent_below(&entry.path(), &name, above)
                    {
                        Ok(markers) => stack.push((entry.path(), [markers, above[0]])),
                        Err(reason) => sweep.keep(entry.path(), &reason),
                    }
                    continue;
                }

                match due {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        sweep.unread(entry.path(), &error);
                        continue;
                    }
                }
                if !file_type.is_file() {
                    sweep.keep(entry.path(), "it is not a regular file");
                    continue;
                }
                if let Some(kind) = sensitive::classify(&name) {
                    sweep.keep(entry.path(), &format!("it {}", kind.describe()));
                    continue;
                }

                pending.push((entry.path(), meta.len()));
                if pending.len() >= TRASH_BATCH {
                    sweep.record(self.remove_batch(std::mem::take(&mut pending)));
                }
            }
        }

        // A request to stop also covers what has not been handed over yet.
        if !pending.is_empty() && self.cancel.is_cancelled() {
            sweep.stopped = true;
        } else {
            sweep.record(self.remove_batch(pending));
        }

        Ok(sweep)
    }
}

/// Take out every target whose removal would reach an excluded path.
///
/// That is a target that is excluded itself, lies beneath an excluded
/// directory, or is a directory removed whole with an excluded entry inside
/// it, or with a folder inside it that cannot be read and so may hold one.
/// Each one comes back as a refusal naming the reason; groups left with no
/// targets are dropped. Age-limited targets are only checked for the first
/// two, because [`Executor`] already skips excluded entries while sweeping.
#[must_use]
pub fn withhold_excluded(
    groups: Vec<CleanupGroup>,
    excludes: &ExcludeSet,
) -> (Vec<CleanupGroup>, Vec<Failure>) {
    if excludes.is_empty() {
        return (groups, Vec::new());
    }
    let mut refused = Vec::new();
    let mut kept = Vec::with_capacity(groups.len());
    for mut group in groups {
        group.targets.retain(|target| {
            let reason = if excludes.covers(&target.path) {
                Some("it is excluded in the configuration".to_string())
            } else if target.kind == TargetKind::Directory {
                excludes
                    .obstacle_within(&target.path)
                    .map(|obstacle| match obstacle {
                        Obstacle::Excluded(inside) => format!(
                            "it contains `{}`, which is excluded in the configuration",
                            inside.display()
                        ),
                        Obstacle::Unreadable(inside) => format!(
                            "`{}` cannot be read, so it may hold files excluded in the \
                             configuration",
                            inside.display()
                        ),
                    })
            } else {
                None
            };
            match reason {
                Some(reason) => {
                    refused.push(Failure {
                        path: target.path.clone(),
                        reason,
                        refused: true,
                    });
                    false
                }
                None => true,
            }
        });
        if !group.targets.is_empty() {
            group.bytes = group.targets.iter().map(|target| target.bytes).sum();
            kept.push(group);
        }
    }
    (kept, refused)
}

/// Finish taking `withheld` folders out of the figures of `plan`, once
/// [`withhold_excluded`] has taken their targets out of its groups.
///
/// An age-limited location counted around such a folder loses the folder's old
/// bytes, since its sweep leaves the folder alone. Emptied targets and groups
/// are dropped, and the rest are re-totalled and renumbered. `tree` is the scan
/// the plan was built from.
pub fn deduct_withheld(plan: &mut CleanupPlan, tree: &DirTree, withheld: &[Failure]) {
    if withheld.is_empty() {
        return;
    }

    for folder in withheld {
        let Some(id) = tree.find(&folder.path) else {
            continue;
        };
        let total = &tree.node(id).total;
        // How often the plan's sparse-file count included this folder.
        let mut counted = 1;
        for target in plan.groups.iter_mut().flat_map(|group| &mut group.targets) {
            if matches!(target.kind, TargetKind::AgedFiles { .. })
                && folder.path.starts_with(&target.path)
            {
                target.bytes = target.bytes.saturating_sub(total.stale_bytes);
                counted += 1;
            }
        }
        plan.sparse_files = plan
            .sparse_files
            .saturating_sub(total.sparse_files.saturating_mul(counted));
    }
    for group in &mut plan.groups {
        group.targets.retain(|target| target.bytes > 0);
        group.bytes = group.targets.iter().map(|target| target.bytes).sum();
    }
    plan.groups.retain(|group| !group.targets.is_empty());
    plan.renumber();
}

/// What an age-limited sweep did, and what it deliberately did not do.
#[derive(Debug, Default)]
struct AgedSweep {
    removed: Vec<Removal>,
    preserved: Vec<Failure>,
    stopped: bool,
}

impl AgedSweep {
    /// Report something the sweep chose to leave in place.
    fn keep(&mut self, path: PathBuf, reason: &str) {
        self.preserved.push(Failure {
            path,
            reason: format!("left untouched: {reason}"),
            refused: true,
        });
    }

    /// Report something the sweep could not look at.
    fn unread(&mut self, path: PathBuf, error: &std::io::Error) {
        self.preserved.push(Failure {
            path,
            reason: format!("it could not be read: {error}"),
            refused: false,
        });
    }

    fn record(&mut self, outcomes: Vec<(PathBuf, Result<Removal>)>) {
        for (path, outcome) in outcomes {
            match outcome {
                Ok(removal) => self.removed.push(removal),
                // One locked file must not abort the rest of the cleanup, but
                // a sweep that silently deleted nothing must not look like a
                // sweep that had nothing to delete.
                Err(error) => self.preserved.push(Failure {
                    path,
                    reason: error.to_string(),
                    refused: false,
                }),
            }
        }
    }
}

/// Move `files` to the trash with one `delete_all`, then account for each.
///
/// A failed batch says neither which file stopped it nor how far it got, so
/// each file is looked at: one that has gone was moved, and one still there is
/// moved on its own, which yields its own reason if it fails again.
fn trash_together(
    files: Vec<(PathBuf, u64)>,
    delete_all: impl FnOnce(&[&Path]) -> std::result::Result<(), String>,
    delete: impl Fn(&Path) -> std::result::Result<(), String>,
) -> Vec<(PathBuf, Result<Removal>)> {
    let gone = |path: &Path| {
        matches!(std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    };
    // A file that vanished since it was listed is left out of the batch, where
    // it would later be taken for one the batch had moved.
    let vanished: Vec<bool> = files.iter().map(|(path, _)| gone(path)).collect();
    let batch: Vec<&Path> = files
        .iter()
        .zip(&vanished)
        .filter(|(_, vanished)| !**vanished)
        .map(|((path, _), _)| path.as_path())
        .collect();
    let all_moved = batch.is_empty() || delete_all(&batch).is_ok();

    files
        .into_iter()
        .zip(vanished)
        .map(|((path, bytes), vanished)| {
            let moved = if vanished {
                Err("it no longer exists".to_string())
            } else if all_moved || gone(&path) {
                Ok(())
            } else {
                delete(&path)
            };
            let outcome = match moved {
                Ok(()) => Ok(Removal {
                    path: path.clone(),
                    bytes,
                    method: RemovalMethod::Trash,
                }),
                Err(message) => Err(Error::Trash {
                    path: path.clone(),
                    message,
                }),
            };
            (path, outcome)
        })
        .collect()
}

/// Whether a directory name is hidden, matching the scanner's rule.
fn is_hidden(name: &str) -> bool {
    name.starts_with('.') && name != "." && name != ".."
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::domain::{Category, Confidence, Detection};
    use crate::cleanup::planner::CleanupGroup;

    fn cargo_project(root: &Path) -> PathBuf {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[package]\nname=\"x\"\n").unwrap();
        std::fs::write(root.join("src/main.rs"), b"fn main() {}").unwrap();
        let target = root.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(target.join("debug/artifact.bin"), vec![0u8; 2048]).unwrap();
        target
    }

    fn group_for(target_path: PathBuf) -> CleanupGroup {
        let detection = Detection::new(
            Category::BuildArtifact,
            Confidence::High,
            CleanupSafety::Safe,
            "Rust build artifacts",
        );
        CleanupGroup {
            index: Some(1),
            title: "Rust build artifacts".to_string(),
            safety: CleanupSafety::Safe,
            category: Category::BuildArtifact,
            technology: None,
            evidence: Vec::new(),
            regenerated_by: Some("cargo build".to_string()),
            targets: vec![CleanupTarget {
                path: target_path,
                bytes: 2048,
                files: 1,
                kind: TargetKind::Directory,
                confidence: Confidence::High,
                detection,
            }],
            bytes: 2048,
            external: false,
        }
    }

    #[test]
    fn excluded_paths_survive_removal_of_the_folder_holding_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        std::fs::create_dir_all(target.join("debug/keep")).unwrap();
        std::fs::write(target.join("debug/keep/notes.txt"), b"mine").unwrap();
        let other = root.join("other");
        let other_target = cargo_project(&other);

        let excludes = ExcludeSet::new(["keep"]);
        let (groups, refused) = withhold_excluded(
            vec![group_for(target.clone()), group_for(other_target.clone())],
            &excludes,
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].targets[0].path, other_target);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].path, target);
        assert!(refused[0].refused);
        assert!(refused[0].reason.contains("keep"), "{}", refused[0].reason);

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            root,
            &known,
            &classifier,
            ExecutionOptions {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Safe,
                excludes,
                include_hidden: false,
            },
        );
        let report = executor.run(groups.iter());
        assert_eq!(report.removed.len(), 1);
        assert!(!other_target.exists(), "the unrelated folder is removed");
        assert!(target.join("debug/keep/notes.txt").exists());
    }

    #[test]
    fn a_target_that_is_itself_excluded_is_withheld() {
        let temp = tempfile::tempdir().unwrap();
        let target = cargo_project(temp.path());
        let (groups, refused) = withhold_excluded(
            vec![group_for(target.clone())],
            &ExcludeSet::new(["target"]),
        );
        assert!(groups.is_empty());
        assert_eq!(refused[0].path, target);

        let (groups, refused) = withhold_excluded(vec![group_for(target)], &ExcludeSet::default());
        assert_eq!(groups.len(), 1);
        assert!(refused.is_empty());
    }

    #[test]
    fn dry_run_deletes_absolutely_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        let group = group_for(target.clone());

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            root,
            &known,
            &classifier,
            ExecutionOptions {
                dry_run: true,
                permanent: false,
                limit: CleanupSafety::Safe,
                excludes: ExcludeSet::default(),
                include_hidden: false,
            },
        );

        let report = executor.run([&group]);
        assert!(report.dry_run);
        assert_eq!(report.removed.len(), 1);
        assert_eq!(report.removed[0].method, RemovalMethod::Simulated);
        assert_eq!(report.bytes_freed, 2048);

        assert!(target.exists(), "a dry run must not remove the directory");
        assert!(target.join("debug/artifact.bin").exists());
        assert!(root.join("src/main.rs").exists());
    }

    #[test]
    fn permanent_removal_deletes_only_the_target() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        let group = group_for(target.clone());

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            root,
            &known,
            &classifier,
            ExecutionOptions {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Safe,
                excludes: ExcludeSet::default(),
                include_hidden: false,
            },
        );

        let report = executor.run([&group]);
        assert!(
            report.failures.is_empty(),
            "unexpected failures: {:?}",
            report.failures
        );
        assert_eq!(report.removed[0].method, RemovalMethod::Permanent);
        assert!(!target.exists(), "the target should be gone");
        assert!(root.join("src/main.rs").exists(), "source must survive");
        assert!(root.join("Cargo.toml").exists());
    }

    #[test]
    fn a_target_that_no_longer_looks_like_build_output_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        let group = group_for(target.clone());

        // Someone removed the manifest: `target/` is now just a directory.
        std::fs::remove_file(root.join("Cargo.toml")).unwrap();

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            root,
            &known,
            &classifier,
            ExecutionOptions {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Safe,
                excludes: ExcludeSet::default(),
                include_hidden: false,
            },
        );

        let report = executor.run([&group]);
        assert!(report.removed.is_empty());
        assert_eq!(report.refused_count(), 1);
        assert!(
            target.exists(),
            "a re-verification failure must preserve the target"
        );
    }

    fn permanent_executor<'a>(
        root: &'a Path,
        known: &'a KnownPaths,
        classifier: &'a Classifier,
    ) -> Executor<'a> {
        Executor::new(
            root,
            known,
            classifier,
            ExecutionOptions {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Safe,
                excludes: ExcludeSet::default(),
                include_hidden: false,
            },
        )
    }

    /// Replace the directory at `link` with a link to `target`.
    #[cfg(windows)]
    fn link_dir(target: &Path, link: &Path) {
        // A junction needs no privilege, unlike a directory symlink.
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "could not create a junction");
    }

    #[cfg(unix)]
    fn link_dir(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn a_link_swapped_in_after_verification_is_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        let group = group_for(target.clone());

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = permanent_executor(root, &known, &classifier);
        executor.guard.verify(&group.targets[0]).unwrap();

        // Between verification and removal, the directory is swapped for a
        // link to somewhere the user cares about.
        let precious = temp.path().join("precious");
        std::fs::create_dir_all(&precious).unwrap();
        std::fs::write(precious.join("keep.txt"), b"keep").unwrap();
        std::fs::remove_dir_all(&target).unwrap();
        link_dir(&precious, &target);

        let error = executor.remove(&target, 2048).unwrap_err();
        assert!(
            matches!(error, Error::RefusedDeletion { .. }),
            "unexpected error: {error}"
        );
        assert!(
            precious.join("keep.txt").exists(),
            "the link's target must be left intact"
        );
        assert!(
            std::fs::symlink_metadata(&target).is_ok(),
            "the refused link itself is left in place"
        );
    }

    #[test]
    fn a_target_that_vanished_after_verification_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = permanent_executor(root, &known, &classifier);
        std::fs::remove_dir_all(&target).unwrap();

        let error = executor.remove(&target, 2048).unwrap_err();
        assert!(
            matches!(error, Error::Io { .. }),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_cancelled_run_stops_before_the_next_item() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let first = cargo_project(&root.join("first"));
        let second = cargo_project(&root.join("second"));
        let groups = [group_for(first.clone()), group_for(second.clone())];

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let cancel = CancelToken::new();
        let executor = permanent_executor(root, &known, &classifier).cancelled_by(cancel.clone());

        // The request arrives once the first folder is done, as the run
        // reaches for the next one.
        let mut handed_out = 0;
        let report = executor.run(groups.iter().inspect(|_| {
            handed_out += 1;
            if handed_out == 2 {
                cancel.cancel();
            }
        }));

        assert!(report.cancelled);
        assert_eq!(report.removed.len(), 1);
        assert!(!first.exists());
        assert!(second.join("debug/artifact.bin").exists());
        assert!(report.failures.is_empty(), "{:?}", report.failures);
    }

    #[test]
    fn a_cancelled_age_limited_sweep_removes_no_more_files() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("old.log");
        std::fs::write(&file, b"x").unwrap();

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let cancel = CancelToken::new();
        cancel.cancel();
        let executor =
            permanent_executor(temp.path(), &known, &classifier).cancelled_by(cancel.clone());

        // An age of zero days makes every file old enough.
        let sweep = executor.remove_aged_files(temp.path(), 0).unwrap();

        assert!(sweep.stopped);
        assert!(sweep.removed.is_empty());
        assert!(file.exists());
    }

    /// Stands in for the trash: deletes outright, and fails for `locked`.
    fn discard(path: &Path) -> std::result::Result<(), String> {
        if path.ends_with("locked") {
            return Err("in use".to_string());
        }
        std::fs::remove_file(path).map_err(|error| error.to_string())
    }

    #[test]
    fn a_failed_batch_still_reports_each_file() {
        let temp = tempfile::tempdir().unwrap();
        let files: Vec<(PathBuf, u64)> = ["first", "locked", "last", "vanished"]
            .iter()
            .map(|name| (temp.path().join(name), 1))
            .collect();
        for (path, _) in &files[..3] {
            std::fs::write(path, b"x").unwrap();
        }

        let outcomes = trash_together(
            files.clone(),
            // Like the real call, it stops part way with one error for all.
            |batch| batch.iter().try_for_each(|path| discard(path)),
            discard,
        );

        let ok: Vec<bool> = outcomes.iter().map(|(_, o)| o.is_ok()).collect();
        assert_eq!(ok, [true, false, true, false]);
        for ((path, _), (planned, _)) in outcomes.iter().zip(&files) {
            assert_eq!(path, planned, "outcomes keep the files' order");
        }
        let reason = |n: usize| outcomes[n].1.as_ref().unwrap_err().to_string();
        assert!(reason(1).contains("in use"), "{}", reason(1));
        assert!(reason(3).contains("no longer exists"), "{}", reason(3));
        assert!(files[1].0.exists());
    }

    #[test]
    fn a_batch_that_succeeds_is_not_retried() {
        let temp = tempfile::tempdir().unwrap();
        let files: Vec<(PathBuf, u64)> = ["a", "b"]
            .iter()
            .map(|name| (temp.path().join(name), 2))
            .collect();
        for (path, _) in &files {
            std::fs::write(path, b"xx").unwrap();
        }

        let outcomes = trash_together(files, |_| Ok(()), |_| Err("not reached".to_string()));

        assert!(outcomes.iter().all(|(_, outcome)| outcome.is_ok()));
    }

    #[test]
    fn a_dry_run_batch_moves_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let files: Vec<(PathBuf, u64)> = ["a", "b"]
            .iter()
            .map(|name| (temp.path().join(name), 1))
            .collect();
        for (path, _) in &files {
            std::fs::write(path, b"x").unwrap();
        }

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            temp.path(),
            &known,
            &classifier,
            ExecutionOptions::dry_run(),
        );
        let outcomes = executor.remove_batch(files.clone());

        assert_eq!(outcomes.len(), 2);
        assert!(files.iter().all(|(path, _)| path.exists()));
    }

    #[test]
    fn an_age_limited_sweep_removes_every_old_file_across_batches() {
        let temp = tempfile::tempdir().unwrap();
        let count = TRASH_BATCH * 2 + 5;
        for n in 0..count {
            std::fs::write(temp.path().join(format!("{n}.log")), b"x").unwrap();
        }

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = permanent_executor(temp.path(), &known, &classifier);
        let sweep = executor.remove_aged_files(temp.path(), 0).unwrap();

        assert_eq!(sweep.removed.len(), count);
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn unselectable_groups_are_never_executed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let target = cargo_project(root);
        let mut group = group_for(target.clone());
        group.index = None;

        let known = KnownPaths::empty();
        let classifier = Classifier::with_default_detectors();
        let executor = Executor::new(
            root,
            &known,
            &classifier,
            ExecutionOptions {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Review,
                excludes: ExcludeSet::default(),
                include_hidden: false,
            },
        );

        let report = executor.run([&group]);
        assert!(report.removed.is_empty());
        assert!(target.exists());
    }
}
