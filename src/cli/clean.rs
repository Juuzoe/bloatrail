//! `bloatrail clean` — review, select, confirm, remove.
//!
//! The order of operations is the whole point of this command:
//!
//! ```text
//! detect → explain → classify → preview → select → confirm → remove
//! ```
//!
//! Nothing is removed without an explicit selection *and* an explicit
//! confirmation, the confirmation defaults to no, and when stdin is not a
//! terminal the command downgrades itself to a dry run rather than guessing.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::Args;

use crate::analysis::CleanupSafety;
use crate::cleanup::executor::{
    withhold_excluded, ExecutionOptions, ExecutionReport, Executor, Failure,
};
use crate::cleanup::planner::{CleanupGroup, CleanupPlan, TargetKind};
use crate::cli::Context;
use crate::output::{json, terminal};
use crate::pattern::ExcludeSet;
use crate::scanner::tree::DirTree;

/// Arguments for `bloatrail clean`.
#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Directory to clean. Defaults to the current directory.
    pub path: Option<PathBuf>,

    /// Show what would be removed and stop. Nothing is modified.
    #[arg(long)]
    pub dry_run: bool,

    /// Select every group Bloatrail is willing to remove.
    #[arg(long, conflicts_with_all = ["safe", "select"])]
    pub all: bool,

    /// Select only groups classified SAFE.
    #[arg(long, conflicts_with_all = ["all", "select"])]
    pub safe: bool,

    /// Select groups by number, e.g. `1,3` or `1-4`.
    #[arg(long, value_name = "SPEC", conflicts_with_all = ["all", "safe"])]
    pub select: Option<String>,

    /// Skip the confirmation prompt. Requires an explicit selection.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Delete irreversibly instead of moving to the trash.
    #[arg(long)]
    pub permanent: bool,
}

/// Run the command.
///
/// # Errors
///
/// Fails if the path cannot be scanned, a selection cannot be parsed, or the
/// output cannot be written. Individual removal failures are reported in the
/// execution summary rather than aborting the run.
pub fn run(context: &Context, args: &CleanArgs) -> Result<()> {
    // Reject a malformed `--select` before spending a whole scan on it.
    if let Some(spec) = &args.select {
        parse_selection(spec)
            .map_err(|message| anyhow::anyhow!("invalid --select value: {message}"))?;
    }

    let root = context.resolve(args.path.as_ref())?;
    let scan = context.scan(root)?;
    // A scan cut short by Ctrl+C holds only part of the tree, so a plan built
    // from it would be partial and could be removed on `--yes`.
    if scan.cancelled {
        bail!("the scan was interrupted, so nothing was planned or removed");
    }
    // The plan's age-limited figures must use the same threshold the scan used
    // to accumulate them, or the preview and the deletion disagree.
    // It is trimmed to the exclusions once, here, so the preview, the JSON
    // document and a real run all start from what may be removed.
    let excludes = ExcludeSet::new(&context.settings.exclude);
    let mut plan =
        CleanupPlan::from_scan_with(&scan, context.settings.stale_days).without_excluded(&excludes);
    let withheld = withhold(&mut plan, &scan.tree, &excludes);

    let interactive = std::io::stdin().is_terminal() && !context.json;

    // Anything that is not an explicit, confirmed instruction ends up here.
    let preview_only = args.dry_run
        || plan.is_empty()
        || (!interactive && !args.yes)
        || (args.yes && !args.all && !args.safe && args.select.is_none());

    if context.json {
        return run_json(context, &plan, &withheld, args, preview_only);
    }

    let mut out = terminal::header(&context.theme);
    out.push_str(&terminal::cleanup_report(
        &plan,
        &context.theme,
        &context.known,
    ));
    if !withheld.is_empty() {
        out.push_str(&terminal::withheld_report(
            &withheld,
            &context.theme,
            &context.known,
        ));
    }
    context.emit(&out)?;

    if plan.is_empty() {
        return context.emit(&format!(
            "\n{}\n",
            context.theme.dim("Nothing here can be removed safely.")
        ));
    }

    if preview_only {
        return preview(context, &plan, &withheld, args, interactive);
    }

    // Ctrl+C during the scan asked for a stop, so there is nothing to ask about.
    if context.cancel.is_cancelled() {
        return context.emit(&format!(
            "\n{}\n",
            context.theme.dim("Stopped. Nothing was removed.")
        ));
    }

    let selected = match resolve_selection(context, &plan, args, interactive)? {
        Some(selected) if !selected.is_empty() => selected,
        _ => return context.emit(&format!("\n{}\n", context.theme.dim("Nothing selected."))),
    };

    let summary = terminal::confirmation_summary(&selected, &context.theme);
    context.emit(&summary)?;

    if !args.yes && !confirm(context)? {
        return context.emit(&format!("\n{}\n", context.theme.dim("Cancelled.")));
    }

    let limit = selected
        .iter()
        .map(|group| group.safety)
        .max()
        .unwrap_or(CleanupSafety::Safe);

    let report = execute(
        context,
        &plan,
        &selected,
        &withheld,
        ExecutionMode {
            dry_run: false,
            permanent: args.permanent,
            limit,
        },
    );
    context.emit(&terminal::execution_report(
        &report,
        &context.theme,
        &context.known,
    ))
}

/// Take out of the plan every folder that holds an excluded entry, and its
/// bytes out of any age-limited location counted around it.
fn withhold(plan: &mut CleanupPlan, tree: &DirTree, excludes: &ExcludeSet) -> Vec<Failure> {
    let (groups, withheld) = withhold_excluded(std::mem::take(&mut plan.groups), excludes);
    plan.groups = groups;
    if withheld.is_empty() {
        return withheld;
    }

    for folder in &withheld {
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
    withheld
}

/// What kind of run [`execute`] is making.
struct ExecutionMode {
    dry_run: bool,
    permanent: bool,
    limit: CleanupSafety,
}

/// Run the executor over `selected`.
///
/// Folders are withheld again here, at the moment of removal as the desktop app
/// does it, so an excluded file that appeared after the scan (while the prompt
/// was waiting, say) still holds its folder back.
fn execute(
    context: &Context,
    plan: &CleanupPlan,
    selected: &[&CleanupGroup],
    withheld: &[Failure],
    mode: ExecutionMode,
) -> ExecutionReport {
    let excludes = ExcludeSet::new(&context.settings.exclude);
    let selected = selected.iter().map(|&group| group.clone()).collect();
    let (groups, late) = withhold_excluded(selected, &excludes);
    let spared = withheld.iter().chain(&late).map(|held| held.path.clone());

    let mut executor = Executor::new(
        &plan.root,
        &context.known,
        &context.classifier,
        ExecutionOptions {
            dry_run: mode.dry_run,
            permanent: mode.permanent,
            limit: mode.limit,
            excludes,
            include_hidden: context.settings.include_hidden,
        },
    )
    .sparing(spared);
    // A dry run changes nothing and still previews an interrupted scan.
    if !mode.dry_run {
        executor = executor.cancelled_by(context.cancel.clone());
    }
    let mut report = executor.run(groups.iter());
    report.failures.extend(late);
    report
}

/// Show what a run would do without doing it.
fn preview(
    context: &Context,
    plan: &CleanupPlan,
    withheld: &[Failure],
    args: &CleanArgs,
    interactive: bool,
) -> Result<()> {
    let selected = default_selection(plan, args)?;
    if selected.is_empty() {
        return Ok(());
    }

    let report = execute(
        context,
        plan,
        &selected,
        withheld,
        ExecutionMode {
            dry_run: true,
            permanent: false,
            limit: CleanupSafety::Review,
        },
    );
    context.emit(&terminal::execution_report(
        &report,
        &context.theme,
        &context.known,
    ))?;

    if !args.dry_run && !interactive {
        context.emit(&format!(
            "\n{}\n",
            context.theme.review(
                "stdin is not a terminal, so this was a dry run. Pass --yes with --all, --safe \
                 or --select to remove anything."
            )
        ))?;
    }
    Ok(())
}

fn run_json(
    context: &Context,
    plan: &CleanupPlan,
    withheld: &[Failure],
    args: &CleanArgs,
    preview_only: bool,
) -> Result<()> {
    let selected = default_selection(plan, args)?;
    let dry_run = preview_only;

    let limit = selected
        .iter()
        .map(|group| group.safety)
        .max()
        .unwrap_or(CleanupSafety::Safe);
    let mut report = execute(
        context,
        plan,
        &selected,
        withheld,
        ExecutionMode {
            dry_run,
            permanent: args.permanent,
            limit,
        },
    );
    // The folders left out of `groups` are reported with the refusals.
    report.failures.extend_from_slice(withheld);
    let document = json::clean_document(plan, dry_run, Some(&report));
    context.emit(&json::to_string(&document)?)
}

/// The selection implied by the flags alone, with no prompting.
///
/// # Errors
///
/// A `--select` value that cannot be parsed is an error, never a fallback.
/// Quietly substituting "everything safe" for a typo would mean deleting
/// something the user did not ask for.
fn default_selection<'a>(plan: &'a CleanupPlan, args: &CleanArgs) -> Result<Vec<&'a CleanupGroup>> {
    if args.all {
        return Ok(plan.selectable().collect());
    }
    if let Some(spec) = &args.select {
        let selection = parse_selection(spec)
            .map_err(|message| anyhow::anyhow!("invalid --select value: {message}"))?;
        return Ok(apply(plan, &selection));
    }
    // `--safe`, and the default preview, both mean "only what is unambiguous".
    Ok(plan
        .selectable()
        .filter(|group| group.safety == CleanupSafety::Safe)
        .collect())
}

/// Resolve the selection, prompting when the flags did not decide it.
fn resolve_selection<'a>(
    context: &Context,
    plan: &'a CleanupPlan,
    args: &CleanArgs,
    interactive: bool,
) -> Result<Option<Vec<&'a CleanupGroup>>> {
    if args.all || args.safe || args.select.is_some() {
        return Ok(Some(default_selection(plan, args)?));
    }
    if !interactive {
        bail!("no selection was given and stdin is not a terminal");
    }

    context.emit(&format!(
        "\n{}\n{}\n",
        context.theme.heading("Select:"),
        context
            .theme
            .dim("  all · safe · none · numbers such as `1,3` or `1-4`")
    ))?;
    print!("> ");
    std::io::stdout().flush().ok();

    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        return Ok(None);
    }

    match parse_selection(&line) {
        Ok(selection) => Ok(Some(apply(plan, &selection))),
        Err(message) => {
            context.emit(&format!("\n{}\n", context.theme.review(&message)))?;
            Ok(None)
        }
    }
}

fn apply<'a>(plan: &'a CleanupPlan, selection: &Selection) -> Vec<&'a CleanupGroup> {
    match selection {
        Selection::None => Vec::new(),
        Selection::All => plan.selectable().collect(),
        Selection::Safe => plan
            .selectable()
            .filter(|group| group.safety == CleanupSafety::Safe)
            .collect(),
        Selection::Indexes(indexes) => indexes
            .iter()
            .filter_map(|index| plan.group_by_index(*index))
            .collect(),
    }
}

/// A parsed selection expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every selectable group.
    All,
    /// Only groups classified SAFE.
    Safe,
    /// Nothing.
    None,
    /// Specific group numbers.
    Indexes(Vec<usize>),
}

/// Highest group number a selection may mention.
///
/// A plan groups by classification, so a real one has a few dozen groups at
/// most; this ceiling exists purely so that a mistyped range is rejected
/// rather than expanded.
const MAX_GROUP_INDEX: usize = 4_096;

/// Parse a selection expression such as `all`, `1,3` or `1-4`.
///
/// # Errors
///
/// Returns a human-readable message for anything it cannot interpret. An
/// unparseable selection always means "select nothing", never "select
/// everything".
pub fn parse_selection(input: &str) -> std::result::Result<Selection, String> {
    let text = input.trim().to_ascii_lowercase();
    match text.as_str() {
        "" | "none" | "n" | "q" | "quit" => return Ok(Selection::None),
        "all" | "a" | "*" => return Ok(Selection::All),
        "safe" | "s" => return Ok(Selection::Safe),
        _ => {}
    }

    let mut indexes = Vec::new();
    for part in text.split([',', ' ']).filter(|p| !p.is_empty()) {
        if let Some((start, end)) = part.split_once('-') {
            let start: usize = start
                .trim()
                .parse()
                .map_err(|_| format!("`{part}` is not a valid range"))?;
            let end: usize = end
                .trim()
                .parse()
                .map_err(|_| format!("`{part}` is not a valid range"))?;
            if start == 0 || end < start {
                return Err(format!("`{part}` is not a valid range"));
            }
            // Bound before expanding. `--select 1-99999999999` is a typo, but
            // materialising it would allocate hundreds of gigabytes and take
            // the process down before anyone could read an error message.
            if end > MAX_GROUP_INDEX {
                return Err(format!(
                    "`{part}` covers group {end}, and a cleanup plan never has \
                     more than {MAX_GROUP_INDEX} groups"
                ));
            }
            indexes.extend(start..=end);
        } else {
            let index: usize = part
                .parse()
                .map_err(|_| format!("`{part}` is not a group number"))?;
            if index == 0 {
                return Err("group numbers start at 1".to_string());
            }
            if index > MAX_GROUP_INDEX {
                return Err(format!("there is no group {index}"));
            }
            indexes.push(index);
        }
    }

    if indexes.is_empty() {
        return Err(format!("could not understand `{}`", input.trim()));
    }
    indexes.sort_unstable();
    indexes.dedup();
    Ok(Selection::Indexes(indexes))
}

/// Ask for confirmation. Anything other than an explicit yes means no.
fn confirm(context: &Context) -> Result<bool> {
    context.emit(&format!("\n{} ", context.theme.heading("Continue? [y/N]")))?;
    std::io::stdout().flush().ok();

    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        return Ok(false);
    }
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn a_scan_cut_short_by_ctrl_c_plans_and_removes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[package]\nname = \"p\"\n").unwrap();
        std::fs::write(target.join("debug/app"), vec![0u8; 2048]).unwrap();
        let config = temp.path().join("config.toml");
        std::fs::write(&config, "").unwrap();

        let cli = crate::cli::Cli::try_parse_from([
            "bloatrail".as_ref(),
            "clean".as_ref(),
            "--no-progress".as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
            root.as_os_str(),
            "--all".as_ref(),
            "--yes".as_ref(),
            "--permanent".as_ref(),
        ])
        .unwrap();
        let crate::cli::Command::Clean(args) = &cli.command else {
            panic!("expected the clean command");
        };
        let context = Context::new(&cli.global).unwrap();
        context.cancel.cancel();

        let error = run(&context, args).unwrap_err();
        assert!(error.to_string().contains("interrupted"));
        assert!(target.join("debug/app").exists());
    }

    #[test]
    fn ctrl_c_stops_a_real_run_and_leaves_a_preview_whole() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[package]\nname = \"p\"\n").unwrap();
        std::fs::write(target.join("debug/app"), vec![0u8; 2048]).unwrap();
        let config = temp.path().join("config.toml");
        std::fs::write(&config, "").unwrap();

        let cli = crate::cli::Cli::try_parse_from([
            "bloatrail".as_ref(),
            "clean".as_ref(),
            "--no-progress".as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
        ])
        .unwrap();
        let context = Context::new(&cli.global).unwrap();
        let scan = context.scan(root).unwrap();
        let plan = CleanupPlan::from_scan_with(&scan, context.settings.stale_days);
        let selected: Vec<_> = plan.selectable().collect();
        let run = |dry_run| {
            let mode = ExecutionMode {
                dry_run,
                permanent: true,
                limit: CleanupSafety::Safe,
            };
            execute(&context, &plan, &selected, &[], mode)
        };

        context.cancel.cancel();
        let preview = run(true);
        assert!(!preview.cancelled);
        assert_eq!(preview.removed.len(), 1);

        let report = run(false);
        assert!(report.cancelled);
        assert!(report.removed.is_empty());
        assert!(target.join("debug/app").exists());
    }

    #[test]
    fn an_excluded_file_that_appears_after_the_scan_still_holds_its_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[package]\nname = \"p\"\n").unwrap();
        std::fs::write(target.join("debug/app"), vec![0u8; 2048]).unwrap();
        let config = temp.path().join("config.toml");
        std::fs::write(&config, "exclude = [\"*.keepme\"]\n").unwrap();

        let cli = crate::cli::Cli::try_parse_from([
            "bloatrail".as_ref(),
            "clean".as_ref(),
            "--no-progress".as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
        ])
        .unwrap();
        let context = Context::new(&cli.global).unwrap();
        let scan = context.scan(root).unwrap();
        let mut plan = CleanupPlan::from_scan_with(&scan, context.settings.stale_days);
        let excludes = ExcludeSet::new(&context.settings.exclude);
        let withheld = withhold(&mut plan, &scan.tree, &excludes);
        assert!(withheld.is_empty(), "nothing is excluded at scan time");
        let selected: Vec<_> = plan.selectable().collect();
        assert_eq!(selected.len(), 1);

        std::fs::write(target.join("debug/late.keepme"), b"mine").unwrap();
        let report = execute(
            &context,
            &plan,
            &selected,
            &withheld,
            ExecutionMode {
                dry_run: false,
                permanent: true,
                limit: CleanupSafety::Safe,
            },
        );

        assert!(report.removed.is_empty());
        assert_eq!(report.refused_count(), 1);
        assert!(target.join("debug/app").exists());
        assert!(target.join("debug/late.keepme").exists());
    }

    #[test]
    fn an_absurd_range_is_rejected_rather_than_expanded() {
        // Before this was bounded, parsing allocated one entry per number in
        // the range and the process died before printing anything.
        let error = parse_selection("1-99999999999").unwrap_err();
        assert!(error.contains("never has more than"), "got: {error}");

        let error = parse_selection("99999999999").unwrap_err();
        assert!(error.contains("no group"), "got: {error}");

        // Ordinary ranges still work.
        assert_eq!(
            parse_selection("1-3").unwrap(),
            Selection::Indexes(vec![1, 2, 3])
        );
    }

    #[test]
    fn keywords_are_recognised() {
        assert_eq!(parse_selection("all").unwrap(), Selection::All);
        assert_eq!(parse_selection(" ALL \n").unwrap(), Selection::All);
        assert_eq!(parse_selection("safe").unwrap(), Selection::Safe);
        assert_eq!(parse_selection("none").unwrap(), Selection::None);
    }

    #[test]
    fn an_empty_answer_selects_nothing() {
        assert_eq!(parse_selection("").unwrap(), Selection::None);
        assert_eq!(parse_selection("   \n").unwrap(), Selection::None);
    }

    #[test]
    fn numbers_and_ranges_are_parsed_and_normalised() {
        assert_eq!(
            parse_selection("3,1,2").unwrap(),
            Selection::Indexes(vec![1, 2, 3])
        );
        assert_eq!(
            parse_selection("1-3").unwrap(),
            Selection::Indexes(vec![1, 2, 3])
        );
        assert_eq!(
            parse_selection("1-2,2,5").unwrap(),
            Selection::Indexes(vec![1, 2, 5])
        );
    }

    #[test]
    fn nonsense_never_becomes_a_selection() {
        for input in ["banana", "0", "3-1", "1-", "-2", "1,x"] {
            assert!(
                parse_selection(input).is_err(),
                "`{input}` must not parse into a selection"
            );
        }
    }
}
