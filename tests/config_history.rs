//! The desktop app and the CLI share one growth window under a config file.
//!
//! The app records history in-process, through the same library calls its
//! scan worker makes; the CLI then records through the real binary. Both read
//! the same `config.toml`, so both scans must carry the same coverage and the
//! second must extend the window the first started.
//!
//! This file holds a single test because it sets the process-level
//! `BLOATRAIL_HOME`, which the in-process half reads.

mod support;

use std::process::Command;

use bloatrail::analysis::Classifier;
use bloatrail::config::{self, Overrides};
use bloatrail::history::{self, Snapshot};
use bloatrail::platform::KnownPaths;
use bloatrail::scanner::{self, ScanOptions};
use support::Fixture;

#[test]
fn the_app_and_the_cli_extend_one_growth_window_under_a_config_file() {
    let fixture = Fixture::new();
    fixture.rust_project("api", 4096);
    fixture.file("vault/archive.bin", 8192);
    let state = Fixture::new();
    state.write(
        "config.toml",
        b"exclude = [\"vault\"]\ninclude_hidden = true\nstale_days = 30\n",
    );
    std::env::set_var("BLOATRAIL_HOME", state.path());

    // The app's scan worker: settings from the config file, scan, record.
    let settings = config::load(None, &Overrides::default()).expect("config loads");
    assert_eq!(settings.stale_days, 30);
    let options = settings.scan_options(fixture.path().to_path_buf());
    let scan = scanner::scan(
        &options,
        &Classifier::with_default_detectors(),
        &KnownPaths::discover(),
    )
    .expect("scan");
    assert!(
        scan.tree.find(&scan.root.join("vault")).is_none(),
        "the excluded folder is never scanned"
    );
    history::save(&Snapshot::capture(&scan, settings.stale_days)).expect("save");

    // Scanning without the config, as the app used to, counts something else.
    let unconfigured = scanner::coverage_stamp(
        &ScanOptions::new(fixture.path()),
        &KnownPaths::discover(),
    );
    assert_ne!(unconfigured, scan.coverage);

    // Then the CLI, which reads the same config file.
    let root = fixture.path().to_string_lossy().into_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_bloatrail"))
        .args(["scan", &root, "--no-progress"])
        .env("BLOATRAIL_HOME", state.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("run bloatrail");
    assert!(output.status.success(), "{output:?}");

    let snapshots = history::load_all(&scan.root).expect("load");
    std::env::remove_var("BLOATRAIL_HOME");
    assert_eq!(snapshots.len(), 2, "both scans were recorded");
    assert_eq!(snapshots[0].coverage, snapshots[1].coverage);

    let growth = history::growth(&snapshots).expect("growth");
    assert_eq!(growth.earlier_scans, 0, "the window was not reset");
    assert!(growth.coverage_changed_at.is_none());
    assert_eq!(growth.points.len(), 2);
}
