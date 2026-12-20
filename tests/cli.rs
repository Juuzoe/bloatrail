//! End-to-end tests that run the real `bloatrail` binary.
//!
//! These check the parts no library test can: exit codes, stdout shape,
//! `--json` being machine-readable, and — most importantly — that a `clean`
//! invocation from a non-interactive shell cannot delete anything.

mod support;

use std::path::Path;
use std::process::{Command, Output};

use support::Fixture;

/// Run the binary with a private state directory so tests never touch the
/// developer's real scan history or configuration.
fn run(state: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bloatrail"))
        .args(args)
        .env("BLOATRAIL_HOME", state)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to run bloatrail")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn sample(fixture: &Fixture) {
    fixture.rust_project("api", 4096);
    fixture.node_project("web", 8192);
    fixture.file("media/clip.mp4", 2048);
    fixture.write("api/.git/HEAD", b"ref: refs/heads/main\n");
    fixture.dir("api/.git/refs");
    fixture.file("api/.git/objects/pack/p.pack", 1024);
}

#[test]
fn version_and_help_are_available() {
    let state = Fixture::new();

    let version = run(state.path(), &["--version"]);
    assert!(version.status.success());
    assert!(stdout(&version).contains(env!("CARGO_PKG_VERSION")));

    let help = run(state.path(), &["--help"]);
    assert!(help.status.success());
    let text = stdout(&help);
    for command in [
        "scan",
        "tree",
        "clean",
        "explain",
        "largest",
        "duplicates",
        "doctor",
        "diff",
        "growth",
    ] {
        assert!(
            text.contains(command),
            "`{command}` should appear in --help"
        );
    }
}

#[test]
fn running_with_no_arguments_prints_help_and_fails() {
    let state = Fixture::new();
    let output = run(state.path(), &[]);
    assert!(!output.status.success());
}

#[test]
fn scan_reports_the_developer_categories() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &["scan", &fixture.path().to_string_lossy(), "--no-progress"],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("BLOATRAIL"));
    assert!(text.contains("Storage breakdown"));
    assert!(text.contains("Build artifacts"));
    assert!(text.contains("Developer dependencies"));
    assert!(text.contains("Git repositories"));
}

#[test]
fn no_color_output_contains_no_escape_sequences() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "scan",
            &fixture.path().to_string_lossy(),
            "--no-color",
            "--no-progress",
        ],
    );
    assert!(!stdout(&output).contains('\u{1b}'));
}

#[test]
fn scan_json_is_machine_readable() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &["scan", &fixture.path().to_string_lossy(), "--json"],
    );
    assert!(output.status.success());

    let document: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("output should be valid JSON");

    assert_eq!(document["schema_version"], 1);
    assert!(document["totals"]["bytes"].as_u64().unwrap() > 0);
    assert!(document["categories"].as_array().unwrap().len() > 1);
    assert!(document["tree"]["path"].is_string());
}

#[test]
fn json_output_carries_no_progress_or_colour() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &["scan", &fixture.path().to_string_lossy(), "--json"],
    );
    let text = stdout(&output);
    assert!(!text.contains('\u{1b}'));
    assert!(text.starts_with('{'));
}

#[test]
fn clean_from_a_non_interactive_shell_cannot_delete_anything() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    // No --yes, no selection, stdin is not a terminal: this must be a dry run.
    let output = run(
        state.path(),
        &["clean", &fixture.path().to_string_lossy(), "--no-progress"],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("Potential cleanup"));
    assert!(text.contains("Dry run"));

    assert!(fixture.join("api/target/debug/app").exists());
    assert!(fixture.join("web/node_modules/left-pad/index.js").exists());
    assert!(fixture.join("api/src/main.rs").exists());
}

#[test]
fn clean_dry_run_is_explicit_about_changing_nothing() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "clean",
            &fixture.path().to_string_lossy(),
            "--dry-run",
            "--all",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    assert!(stdout(&output).contains("nothing was modified"));
    assert!(fixture.join("api/target").exists());
    assert!(fixture.join("web/node_modules").exists());
}

#[test]
fn clean_removes_only_what_was_selected() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "clean",
            &fixture.path().to_string_lossy(),
            "--yes",
            "--safe",
            "--permanent",
            "--no-progress",
        ],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(!fixture.join("api/target").exists());
    assert!(!fixture.join("web/node_modules").exists());
    assert!(fixture.join("api/src/main.rs").exists());
    assert!(fixture.join("api/.git/objects/pack/p.pack").exists());
    assert!(fixture.join("media/clip.mp4").exists());
}

#[test]
fn an_unparseable_selection_is_an_error_not_a_silent_fallback() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "clean",
            &fixture.path().to_string_lossy(),
            "--select",
            "banana",
            "--yes",
            "--permanent",
            "--no-progress",
        ],
    );

    assert!(!output.status.success(), "a typo must not be interpreted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--select"), "stderr was: {stderr}");

    // And nothing was touched.
    assert!(fixture.join("api/target").exists());
    assert!(fixture.join("web/node_modules").exists());
}

#[test]
fn explain_names_the_evidence_it_used() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let target = fixture.join("api/target");
    let output = run(
        state.path(),
        &["explain", &target.to_string_lossy(), "--no-progress"],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("Rust build artifacts"));
    assert!(text.contains("Cargo.toml"));
    assert!(text.contains("SAFE"));
    assert!(text.contains("cargo build"));
}

#[test]
fn explain_is_cautious_about_a_directory_it_cannot_identify() {
    let fixture = Fixture::new();
    fixture.decoy_target("marketing", 2048);
    let state = Fixture::new();

    let target = fixture.join("marketing/target");
    let output = run(
        state.path(),
        &["explain", &target.to_string_lossy(), "--no-progress"],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("no project context"));
    assert!(text.contains("REVIEW"));
    assert!(
        !text.contains("Remove it with"),
        "Bloatrail must not suggest removing something it could not identify"
    );
}

#[test]
fn explain_protects_sensitive_files() {
    let fixture = Fixture::new();
    let key = fixture.write("id_ed25519", b"PRIVATE KEY\n");
    let state = Fixture::new();

    let output = run(state.path(), &["explain", &key.to_string_lossy()]);
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("private key"));
    assert!(text.contains("DO NOT AUTO DELETE"));
}

#[test]
fn largest_ranks_directories_and_files() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "largest",
            &fixture.path().to_string_lossy(),
            "--no-progress",
            "-n",
            "5",
        ],
    );
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Largest directories"));
    assert!(text.contains("Largest files"));

    let files_only = run(
        state.path(),
        &[
            "largest",
            &fixture.path().to_string_lossy(),
            "--files",
            "--no-progress",
        ],
    );
    let text = stdout(&files_only);
    assert!(text.contains("Largest files"));
    assert!(!text.contains("Largest directories"));
}

#[test]
fn duplicates_finds_identical_files_and_refuses_to_act() {
    let fixture = Fixture::new();
    let payload = vec![7u8; 64 * 1024];
    fixture.write("a/one.bin", &payload);
    fixture.write("b/two.bin", &payload);
    fixture.file("c/unique.bin", 64 * 1024 - 1);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "duplicates",
            &fixture.path().to_string_lossy(),
            "--min-file-size",
            "1KB",
            "--no-progress",
        ],
    );
    assert!(output.status.success());

    let text = stdout(&output);
    assert!(text.contains("Group 1"));
    assert!(text.contains("one.bin"));
    assert!(text.contains("two.bin"));
    assert!(!text.contains("unique.bin"));
    assert!(text.contains("never deletes duplicates automatically"));
}

#[test]
fn duplicates_folds_hardlinks_out_of_the_reclaim_figure() {
    let fixture = Fixture::new();
    let payload = vec![9u8; 64 * 1024];
    fixture.write("keep/original.bin", &payload);
    fixture.write("elsewhere/copy.bin", &payload);
    if let Err(error) = std::fs::hard_link(
        fixture.join("keep/original.bin"),
        fixture.join("keep/alias.bin"),
    ) {
        // The filesystem refused to create a hardlink; nothing to test. A
        // missing source would be a test bug, though, and must not skip.
        assert!(
            fixture.join("keep/original.bin").exists(),
            "hard_link failed for a missing source: {error}"
        );
        return;
    }
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "duplicates",
            &fixture.path().to_string_lossy(),
            "--min-file-size",
            "1KB",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(
        text.contains("64 KB reclaimable"),
        "three paths but two copies: exactly one file's worth is reclaimable\n{text}"
    );
    assert!(
        text.contains("hardlink of the copy above"),
        "the extra name must be labelled\n{text}"
    );
    assert!(
        text.contains("also named by the hardlink below"),
        "the head of a multi-name copy must state its deletion unit\n{text}"
    );
    assert!(text.contains("1 hardlinked path folded"), "{text}");

    let json = run(
        state.path(),
        &[
            "duplicates",
            &fixture.path().to_string_lossy(),
            "--min-file-size",
            "1KB",
            "--json",
        ],
    );
    assert!(json.status.success());
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&json)).expect("output should be valid JSON");
    assert_eq!(document["hardlinks"], 1);
    assert_eq!(document["reclaimable"], 64 * 1024);
    let group = &document["groups"][0];
    assert_eq!(group["reclaimable"], 64 * 1024);
    assert_eq!(
        group["paths"].as_array().map(Vec::len),
        Some(3),
        "every path is still listed"
    );
    assert_eq!(
        group["copies"].as_array().map(Vec::len),
        Some(2),
        "two pieces of storage"
    );
    for copy in group["copies"].as_array().unwrap() {
        assert!(copy["paths"].is_array());
        assert_eq!(
            copy["linked_elsewhere"], false,
            "every name of every copy sits inside the search"
        );
    }
}

#[test]
fn doctor_runs_without_changing_anything() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let before = fixture.scan().totals.bytes;
    let output = run(
        state.path(),
        &[
            "doctor",
            &fixture.path().to_string_lossy(),
            "--no-docker",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    assert!(stdout(&output).contains("Bloatrail Doctor"));
    assert_eq!(fixture.scan().totals.bytes, before);
}

#[test]
fn diff_needs_a_previous_scan_and_then_reports_growth() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    let first = run(state.path(), &["diff", &root, "--no-progress"]);
    assert!(
        !first.status.success(),
        "there is nothing to compare against yet"
    );

    run(state.path(), &["scan", &root, "--no-progress"]);
    fixture.file("api/target/debug/extra.bin", 100_000);

    let second = run(state.path(), &["diff", &root, "--no-progress"]);
    assert!(second.status.success());
    let text = stdout(&second);
    assert!(text.contains("Disk change since last scan"));
    assert!(text.contains("Net change"));
    assert!(text.contains('+'));
}

#[test]
fn growth_begins_as_a_starting_line_and_then_attributes_what_grew() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    // The first run has no past to compare against. That is the normal way
    // to meet this command, so it succeeds and says how growth begins.
    let first = run(state.path(), &["growth", &root, "--no-progress"]);
    assert!(first.status.success());
    let text = stdout(&first);
    assert!(text.contains("First scan recorded"));
    assert!(text.contains("measured between scans"));

    // `scan` is what builds the record; `growth` reads it without adding to
    // it, so that checking a trend cannot reshape the trend.
    run(state.path(), &["scan", &root, "--no-progress"]);

    // Grow the build tree and ask again: two points, an attribution, and the
    // grown directory annotated with the live classification.
    fixture.file("api/target/debug/extra.bin", 5_000_000);
    let second = run(state.path(), &["growth", &root, "--no-progress"]);
    assert!(second.status.success());
    let text = stdout(&second);
    assert!(text.contains("2 scans"));
    assert!(text.contains("Where it went"));
    assert!(text.contains("Build artifacts"));
    assert!(text.contains("`cargo build` recreates it"));
    assert!(text.contains("Net change"));
}

#[test]
fn growth_stored_reads_the_record_and_fails_without_one() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    let empty = run(state.path(), &["growth", &root, "--stored"]);
    assert!(!empty.status.success(), "nothing recorded, nothing to read");

    run(state.path(), &["scan", &root, "--no-progress"]);
    let stored = run(state.path(), &["growth", &root, "--stored"]);
    assert!(stored.status.success());
    assert!(!stdout(&stored).is_empty());
}

#[test]
fn snapshots_recorded_in_the_same_second_are_both_kept() {
    // In-process rather than through the binary: the collision under test is
    // two saves inside one second, which two process spawns cannot hit
    // reliably. Every spawned binary in this file gets its own explicit
    // `BLOATRAIL_HOME`, so setting the process-level one here races nothing.
    let state = Fixture::new();
    std::env::set_var("BLOATRAIL_HOME", state.path());

    let snapshot = bloatrail::history::Snapshot {
        version: bloatrail::history::SNAPSHOT_VERSION,
        root: state.path().join("scanned"),
        timestamp: 1_700_000_000,
        bytes: 10,
        files: 1,
        dirs: 1,
        categories: Default::default(),
        largest: Vec::new(),
        disk_total: None,
        disk_available: None,
        reclaimable: None,
        coverage: None,
    };
    let first = bloatrail::history::save(&snapshot).expect("first save");
    let second = bloatrail::history::save(&snapshot).expect("second save");
    assert_ne!(first, second, "a colliding name must be nudged, not reused");

    let loaded = bloatrail::history::load_all(&snapshot.root).expect("load");
    std::env::remove_var("BLOATRAIL_HOME");
    assert_eq!(
        loaded.len(),
        2,
        "the second scan must not replace the first"
    );
}

#[test]
fn growth_json_is_machine_readable() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    run(state.path(), &["scan", &root, "--no-progress"]);
    fixture.file("api/target/debug/extra.bin", 5_000_000);

    let output = run(state.path(), &["growth", &root, "--json"]);
    assert!(output.status.success());
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("output should be valid JSON");

    assert_eq!(document["schema_version"], 1);
    let points = document["points"].as_array().expect("points");
    assert_eq!(points.len(), 2);
    // Every recorded point carries the volume figures that make the trend
    // possible, from the moment this version records it.
    for point in points {
        assert!(point["timestamp"].is_u64());
        assert!(point["bytes"].is_u64());
        assert!(point["disk_available"].is_u64());
        assert!(point["reclaimable"].is_u64());
    }
    assert!(document["net"].as_i64().expect("net") > 0);
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_str(&stdout(output)).expect("output should be valid JSON")
}

/// Every snapshot recorded under `state`, oldest first.
fn stored_snapshots(state: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![state.join("history")];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("history directory")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "json") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn identical_coverage_is_compared_exactly_as_before() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    run(state.path(), &["scan", &root, "--no-progress"]);
    fixture.file("api/target/debug/extra.bin", 5_000_000);
    run(state.path(), &["scan", &root, "--no-progress"]);

    let diff = json(&run(state.path(), &["diff", &root, "--stored", "--json"]));
    assert_eq!(diff["coverage_changed"], false);
    assert_eq!(diff["net"], 5_000_000);

    let growth = json(&run(state.path(), &["growth", &root, "--stored", "--json"]));
    assert!(growth.get("coverage_changed_at").is_none());
    assert_eq!(growth["earlier_scans"], 0);
    assert_eq!(growth["points"].as_array().expect("points").len(), 2);
    assert_eq!(growth["net"], 5_000_000);

    let text = stdout(&run(state.path(), &["growth", &root, "--stored"]));
    assert!(!text.contains("Coverage changed"));
    assert!(!text.contains("different rules"));
}

#[test]
fn a_coverage_change_is_reported_as_such_and_not_as_growth() {
    let fixture = Fixture::new();
    sample(&fixture);
    // A dot-directory no rule walks by default: invisible to the first scan,
    // counted by the second, and not one byte of it new.
    fixture.file(".private-store/blob.bin", 3_000_000);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    run(state.path(), &["scan", &root, "--no-progress"]);
    run(
        state.path(),
        &["scan", &root, "--no-progress", "--include-hidden"],
    );

    // `diff` still answers "what changed since last time", but says that the
    // two scans did not count the same things.
    let diff = json(&run(state.path(), &["diff", &root, "--stored", "--json"]));
    assert_eq!(diff["coverage_changed"], true);
    assert_eq!(diff["net"], 3_000_000, "the figures are still reported");
    let text = stdout(&run(state.path(), &["diff", &root, "--stored"]));
    assert!(text.contains("counted under different rules"));
    assert!(text.contains("including the change in coverage"));

    // `growth` measures from the change: nothing comparable has happened yet.
    let growth = json(&run(state.path(), &["growth", &root, "--stored", "--json"]));
    assert!(growth["coverage_changed_at"].is_u64());
    assert_eq!(growth["earlier_scans"], 1);
    assert_eq!(growth["points"].as_array().expect("points").len(), 1);
    assert_eq!(growth["net"], 0, "3 MB newly counted is not 3 MB of growth");
    assert!(growth["categories"]
        .as_array()
        .expect("categories")
        .is_empty());
    let text = stdout(&run(state.path(), &["growth", &root, "--stored"]));
    assert!(text.contains("Coverage changed"));
    assert!(text.contains("First scan under the current rules"));
    assert!(!text.contains("Net change"));

    // Real growth after the change is measured from it.
    fixture.file("api/target/debug/extra.bin", 5_000_000);
    run(
        state.path(),
        &["scan", &root, "--no-progress", "--include-hidden"],
    );
    let growth = json(&run(state.path(), &["growth", &root, "--stored", "--json"]));
    assert_eq!(growth["earlier_scans"], 1);
    assert_eq!(growth["points"].as_array().expect("points").len(), 2);
    assert_eq!(growth["net"], 5_000_000);
}

#[test]
fn scans_recorded_before_coverage_was_tracked_are_not_compared_as_growth() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    // Record a scan, then strip its coverage stamp: that is exactly what a
    // snapshot written by 0.3.0 looks like.
    run(state.path(), &["scan", &root, "--no-progress"]);
    let stored = stored_snapshots(state.path());
    assert_eq!(stored.len(), 1);
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&stored[0]).unwrap()).unwrap();
    let stamp = snapshot
        .as_object_mut()
        .unwrap()
        .remove("coverage")
        .expect("a scan records its coverage");
    assert!(stamp.is_string());
    std::fs::write(&stored[0], snapshot.to_string()).unwrap();

    fixture.file("api/target/debug/extra.bin", 100_000);
    let diff = json(&run(
        state.path(),
        &["diff", &root, "--json", "--no-progress"],
    ));
    assert_eq!(
        diff["coverage_changed"], true,
        "what an unstamped scan counted is unknown"
    );

    let growth = json(&run(state.path(), &["growth", &root, "--stored", "--json"]));
    assert_eq!(growth["earlier_scans"], 1);
    assert_eq!(growth["points"].as_array().expect("points").len(), 1);
    assert_eq!(growth["net"], 0);
    // The volume trend reads free space, which the scanner's rules do not
    // touch, so the unstamped scan still counts towards it.
    if let Some(volume) = growth.get("volume") {
        assert!(volume["first_timestamp"].as_u64() <= growth["coverage_changed_at"].as_u64());
    }
}

#[test]
fn explain_why_not_answers_from_the_real_safety_guard() {
    let fixture = Fixture::new();
    sample(&fixture);
    fixture.write(
        "api/.git/HEAD",
        b"ref: refs/heads/main
",
    );
    let state = Fixture::new();

    // Regenerable build output: offered, with the command that brings it back.
    let target = fixture.join("api/target");
    let output = run(
        state.path(),
        &[
            "explain",
            &target.to_string_lossy(),
            "--why-not",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("Would `clean` remove it?"));
    assert!(text.contains("Yes, if you select it"));
    assert!(text.contains("cargo build"));

    // Git data: identified with certainty and still refused, which is the
    // distinction the product is built on.
    let git = fixture.join("api/.git");
    let output = run(
        state.path(),
        &[
            "explain",
            &git.to_string_lossy(),
            "--why-not",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("No."), "git data must not be offered: {text}");
    assert!(text.contains("Confidence and safety are independent"));

    // A `target` with no project around it: same name, opposite answer.
    let decoy = fixture.join("marketing/target");
    fixture.file("marketing/target/data.csv", 2048);
    let output = run(
        state.path(),
        &[
            "explain",
            &decoy.to_string_lossy(),
            "--why-not",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    assert!(stdout(&output).contains("No."));
}

#[test]
fn tree_annotates_what_it_finds() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "tree",
            &fixture.path().to_string_lossy(),
            "--depth",
            "3",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("node_modules"));
    assert!(text.contains("npm dependencies"));
    assert!(text.contains("Rust build artifacts"));
}

#[test]
fn ascii_mode_avoids_box_drawing_characters() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "tree",
            &fixture.path().to_string_lossy(),
            "--ascii",
            "--no-progress",
        ],
    );
    let text = stdout(&output);
    assert!(!text.contains('├'));
    assert!(!text.contains('└'));
    assert!(text.contains("|-- ") || text.contains("`-- "));
}

#[test]
fn ascii_mode_writes_only_ascii() {
    // The glyph set covered tree lines and bars, while the prose around them
    // still carried dashes, ellipses and arrows. The fixture's names are all
    // ASCII, so every byte of the report must be too.
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();

    for args in [
        vec!["scan", root.as_str(), "--reclaim", "--tree"],
        vec!["clean", root.as_str(), "--dry-run"],
        vec!["explain", root.as_str()],
        vec!["largest", root.as_str()],
    ] {
        let mut args = args;
        args.extend(["--ascii", "--no-progress"]);
        let output = run(state.path(), &args);
        assert!(output.status.success(), "{args:?} failed");
        let text = stdout(&output);
        let stray: String = text.chars().filter(|ch| !ch.is_ascii()).collect();
        assert!(stray.is_empty(), "{args:?} printed {stray:?}:\n{text}");
    }
}

/// Strip SGR escape sequences, leaving what a terminal would display.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn the_reclaimable_column_lines_up_when_coloured() {
    let fixture = Fixture::new();
    sample(&fixture);
    let state = Fixture::new();

    let output = Command::new(env!("CARGO_BIN_EXE_bloatrail"))
        .args([
            "scan",
            &fixture.path().to_string_lossy(),
            "--reclaim",
            "--no-progress",
        ])
        .env("BLOATRAIL_HOME", state.path())
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .expect("failed to run bloatrail");
    assert!(output.status.success());
    let raw = stdout(&output);
    assert!(raw.contains('\x1b'), "colour was not forced on");

    let text = strip_ansi(&raw);
    let table: Vec<&str> = text
        .lines()
        .skip_while(|line| !line.contains("Reclaimable storage"))
        .skip(2)
        .take_while(|line| !line.trim().is_empty())
        .collect();
    assert!(table.len() >= 3, "too few rows:\n{text}");

    // Every row, coloured or not, ends its reclaimable cell in the column the
    // header does: the confidence column is right-aligned after it.
    let widths: Vec<usize> = table
        .iter()
        .map(|line| unicode_width(line.trim_end()))
        .collect();
    assert!(
        widths.windows(2).all(|pair| pair[0] == pair[1]),
        "rows end at different columns {widths:?}:\n{}",
        table.join("\n")
    );
}

fn unicode_width(text: &str) -> usize {
    // Every character in this table is one column wide.
    text.chars().count()
}

#[test]
fn largest_json_honours_min_size() {
    let fixture = Fixture::new();
    fixture.file("big/blob.bin", 64 * 1024);
    fixture.file("small/note.txt", 100);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "largest",
            &fixture.path().to_string_lossy(),
            "--json",
            "--min-size",
            "10KB",
            "--no-progress",
        ],
    );
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for key in ["directories", "files"] {
        let rows = document[key].as_array().expect(key);
        assert!(!rows.is_empty(), "{key} is empty");
        for row in rows {
            assert!(
                row["bytes"].as_u64().unwrap() >= 10_000,
                "{key} lists {row} under the floor"
            );
        }
    }
}

#[test]
fn a_missing_path_fails_with_a_readable_message() {
    let state = Fixture::new();
    let output = run(state.path(), &["scan", "/definitely/not/a/real/path/xyzzy"]);
    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("bloatrail:"));
    assert!(stderr.contains("does not exist"));
}

#[test]
fn exclusions_reach_the_scanner_from_the_command_line() {
    let fixture = Fixture::new();
    fixture.file("keep/a.bin", 1000);
    fixture.file("drop/b.bin", 100_000);
    let state = Fixture::new();

    let output = run(
        state.path(),
        &[
            "scan",
            &fixture.path().to_string_lossy(),
            "--exclude",
            "drop",
            "--json",
        ],
    );
    let document: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("json");
    assert_eq!(document["totals"]["bytes"].as_u64().unwrap(), 1000);
}

#[test]
fn config_example_is_printed_and_describes_the_real_path() {
    let state = Fixture::new();

    let output = run(state.path(), &["config", "--example"]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("min_size"));

    let path = run(state.path(), &["config", "--path"]);
    assert!(path.status.success());
    assert!(stdout(&path).contains("config.toml"));
}

/// Give a file an age a sweep of temporary files will act on.
fn make_old(path: &Path) {
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(400 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(then))
        .expect("set the modification time");
}

#[test]
fn clean_keeps_a_folder_holding_an_excluded_file() {
    let absolute = |fixture: &Fixture| {
        fixture
            .join("api/target/debug/notes.keepme")
            .to_string_lossy()
            .into_owned()
    };
    // A name pattern from config.toml, then path patterns from the command line.
    for case in ["config name", "relative path", "absolute path"] {
        let fixture = Fixture::new();
        fixture.rust_project("api", 8192);
        fixture.rust_project("lib", 4096);
        let kept = fixture.file("api/target/debug/notes.keepme", 100);
        let built = fixture.join("api/target/debug/app");
        let other = fixture.join("lib/target");
        let state = Fixture::new();
        let pattern = match case {
            "config name" => {
                state.write("config.toml", b"exclude = [\"*.keepme\"]\n");
                None
            }
            "relative path" => Some("debug/notes.keepme".to_string()),
            _ => Some(absolute(&fixture)),
        };
        let root = fixture.path().to_string_lossy().into_owned();
        let clean = |flags: &[&str]| {
            let mut args = vec!["clean", root.as_str(), "--no-progress"];
            args.extend_from_slice(flags);
            if let Some(pattern) = &pattern {
                args.extend_from_slice(&["--exclude", pattern]);
            }
            let output = run(state.path(), &args);
            assert!(output.status.success(), "{case}: {output:?}");
            output
        };
        let intact = |step: &str| {
            assert!(kept.exists(), "{case}: {step} took the excluded file");
            assert!(built.exists(), "{case}: {step} emptied the folder");
        };
        let recoverable = format!(
            "Potentially recoverable: {}",
            bloatrail::units::ByteSize(4096)
        );
        let check_json = |document: &serde_json::Value| {
            assert_eq!(document["recoverable"], 4096, "{case}");
            assert_eq!(document["safe"], 4096, "{case}");
            let listed = document["groups"].to_string();
            assert!(!listed.contains("api"), "{case}: {listed}");
            let removed = document["execution"]["removed"].as_array().unwrap();
            assert_eq!(removed.len(), 1, "{case}: {removed:?}");
            assert_eq!(document["execution"]["bytes_freed"], 4096, "{case}");
            let failures = document["execution"]["failures"].as_array().unwrap();
            assert_eq!(failures.len(), 1, "{case}: {failures:?}");
            assert_eq!(failures[0]["refused"], true, "{case}");
        };

        for flags in [&[][..], &["--dry-run", "--all"]] {
            let text = stdout(&clean(flags));
            assert!(text.contains("Kept because of exclusions"), "{text}");
            assert!(text.contains(&recoverable), "{case}: {text}");
            assert!(text.contains("across 1 location."), "{case}: {text}");
            intact("a preview");
        }

        check_json(&json(&clean(&["--json", "--all"])));
        intact("a JSON preview");
        check_json(&json(&clean(&["--json", "--all", "--yes", "--permanent"])));
        intact("a real JSON run");
        assert!(!other.exists(), "{case}: the unrelated folder is removed");

        for select in [&["--all"][..], &["--safe"], &["--select", "1"]] {
            fixture.file("lib/target/debug/app", 4096);
            let text = stdout(&clean(&[select, &["--yes", "--permanent"]].concat()));
            assert!(text.contains("Kept because of exclusions"), "{text}");
            assert!(text.contains("across 1 location."), "{case}: {text}");
            intact("a real run");
            assert!(!other.exists(), "{case}: the unrelated folder is removed");
        }
    }
}

/// Takes away everyone's right to list a directory, until dropped.
struct Locked(std::path::PathBuf);

impl Locked {
    fn new(path: &Path) -> Self {
        let locked = Locked(path.to_path_buf());
        #[cfg(unix)]
        locked.set_mode(0o000);
        // `S-1-1-0` is Everyone, whatever language Windows speaks.
        #[cfg(windows)]
        locked.icacls(&["/deny", "*S-1-1-0:(RD)"]);
        locked
    }

    #[cfg(unix)]
    fn set_mode(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(windows)]
    fn icacls(&self, args: &[&str]) {
        let output = std::process::Command::new("icacls")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.set_mode(0o755);
        #[cfg(windows)]
        self.icacls(&["/remove:d", "*S-1-1-0"]);
    }
}

#[test]
fn clean_keeps_a_folder_it_cannot_fully_read_when_exclusions_are_set() {
    let fixture = Fixture::new();
    fixture.rust_project("api", 8192);
    let built = fixture.join("api/target/debug/app");
    let kept = fixture.file("api/target/locked/notes.keepme", 100);
    let locked = Locked::new(&fixture.join("api/target/locked"));
    if std::fs::read_dir(&locked.0).is_ok() {
        eprintln!("skipped: this user reads a locked directory anyway");
        return;
    }
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();
    let clean = |flags: &[&str]| {
        let args = [&["clean", &root, "--no-progress", "--all"], flags].concat();
        let output = run(state.path(), &args);
        assert!(output.status.success(), "{output:?}");
        output
    };

    let exclude = ["--exclude", "*.keepme"];
    let real = json(&clean(
        &[&exclude[..], &["--json", "--yes", "--permanent"]].concat(),
    ));
    assert!(built.exists(), "the folder is left whole");
    let removed = real["execution"]["removed"].as_array().unwrap();
    assert!(removed.is_empty(), "{removed:?}");
    let failures = real["execution"]["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["refused"], true);
    let reason = failures[0]["reason"].as_str().unwrap();
    assert!(reason.contains("locked` cannot be read"), "{reason}");

    let text = stdout(&clean(&exclude));
    assert!(text.contains("Kept because of exclusions"), "{text}");
    assert!(text.contains("cannot be read"), "{text}");

    // With nothing excluded there is nothing it could be hiding.
    let free = json(&clean(&["--json"]));
    assert_eq!(free["execution"]["removed"].as_array().unwrap().len(), 1);

    drop(locked);
    assert!(kept.exists());
}

#[test]
fn an_age_limited_sweep_stays_out_of_a_withheld_folder() {
    let fixture = Fixture::new();
    let loose = fixture.file("tmp/loose.dat", 1000);
    let cached = fixture.file("tmp/__pycache__/module.pyc", 3000);
    let kept = fixture.file("tmp/__pycache__/notes.keepme", 100);
    for file in [&loose, &cached, &kept] {
        make_old(file);
    }
    let state = Fixture::new();
    let root = fixture.path().to_string_lossy().into_owned();
    let flags = [
        "clean",
        &root,
        "--no-progress",
        "--all",
        "--exclude",
        "*.keepme",
        "--json",
    ];

    let preview = json(&run(state.path(), &flags));
    assert_eq!(preview["recoverable"], 1000, "{preview:#}");

    let real = json(&run(
        state.path(),
        &[&flags[..], &["--yes", "--permanent"]].concat(),
    ));
    assert_eq!(real["execution"]["bytes_freed"], 1000, "{real:#}");
    assert!(!loose.exists(), "the old file outside is swept");
    assert!(
        cached.exists(),
        "the withheld folder keeps everything in it"
    );
    assert!(kept.exists());
}
