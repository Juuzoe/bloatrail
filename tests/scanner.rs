//! Traversal correctness against a real filesystem.

mod support;

use bloatrail::pattern::ExcludeSet;
use support::{node_named, Fixture};

#[test]
fn sizes_and_counts_aggregate_up_the_tree() {
    let fixture = Fixture::new();
    fixture.file("a/one.bin", 1000);
    fixture.file("a/two.bin", 2000);
    fixture.file("a/nested/three.bin", 3000);
    fixture.file("b/four.bin", 4000);

    let scan = fixture.scan();

    assert_eq!(scan.totals.bytes, 10_000);
    assert_eq!(scan.totals.files, 4);
    // root + a + a/nested + b
    assert_eq!(scan.totals.dirs, 4);

    let a = node_named(&scan, "a").expect("a");
    assert_eq!(a.total.bytes, 6_000);
    assert_eq!(a.own.bytes, 3_000, "own counts only direct children");
}

#[test]
fn children_are_ordered_largest_first() {
    let fixture = Fixture::new();
    fixture.file("small/x.bin", 10);
    fixture.file("large/x.bin", 10_000);
    fixture.file("medium/x.bin", 500);

    let scan = fixture.scan();
    let root = scan.tree.node(scan.tree.root());
    let names: Vec<&str> = root
        .children
        .iter()
        .map(|id| &*scan.tree.node(*id).name)
        .collect();
    assert_eq!(names, vec!["large", "medium", "small"]);
}

#[test]
fn exclusion_by_name_removes_a_directory_from_the_totals() {
    let fixture = Fixture::new();
    fixture.file("keep/a.bin", 1000);
    fixture.file("skipme/b.bin", 5000);

    let scan = fixture.scan_with(|options| {
        options.excludes = ExcludeSet::new(["skipme"]);
    });

    assert_eq!(scan.totals.bytes, 1000);
    assert!(node_named(&scan, "skipme").is_none());
}

#[test]
fn exclusion_by_path_removes_only_the_named_location() {
    let fixture = Fixture::new();
    fixture.file("one/target/a.bin", 1000);
    fixture.file("two/target/b.bin", 2000);

    let excluded = fixture.join("one/target");
    let scan = fixture.scan_with(|options| {
        options.excludes = ExcludeSet::new([excluded.to_string_lossy().to_string()]);
    });

    assert_eq!(scan.totals.bytes, 2000);
    assert!(node_named(&scan, "two/target").is_some());
}

#[test]
fn exclusion_patterns_also_apply_to_files() {
    let fixture = Fixture::new();
    fixture.file("data/keep.bin", 1000);
    fixture.file("data/skip.iso", 9000);

    let scan = fixture.scan_with(|options| {
        options.excludes = ExcludeSet::new(["*.iso"]);
    });
    assert_eq!(scan.totals.bytes, 1000);
}

#[test]
fn ordinary_dot_directories_are_skipped_unless_asked_for() {
    let fixture = Fixture::new();
    fixture.file("visible/a.bin", 1000);
    fixture.file(".private/secret.bin", 5000);

    let default = fixture.scan();
    assert_eq!(default.totals.bytes, 1000);

    let all = fixture.scan_with(|options| options.include_hidden = true);
    assert_eq!(all.totals.bytes, 6000);
}

#[test]
fn hidden_files_are_always_counted() {
    let fixture = Fixture::new();
    fixture.file("visible.bin", 1000);
    fixture.file(".hidden-but-huge.bin", 5000);

    // `--include-hidden` governs directories. A dot-file still occupies disk,
    // and silently omitting it would make the totals wrong.
    let scan = fixture.scan();
    assert_eq!(scan.totals.bytes, 6000);
    assert_eq!(scan.totals.files, 2);
}

#[test]
fn very_deep_trees_are_bounded_rather_than_fatal() {
    let fixture = Fixture::new();

    // Deeper than the traversal limit. Without a cap this recursion would
    // overflow the stack and abort the process instead of returning a result.
    let depth = usize::from(bloatrail::scanner::MAX_TRAVERSAL_DEPTH) + 40;
    let mut relative = String::from("deep");
    for _ in 0..depth {
        relative.push_str("/d");
    }
    fixture.file(&format!("{relative}/leaf.bin"), 256);
    fixture.file("shallow.bin", 1000);

    let scan = fixture.scan();
    assert!(
        scan.totals.bytes >= 1000,
        "the shallow part must be counted"
    );
    assert!(
        scan.skipped
            .iter()
            .any(|s| s.reason == bloatrail::scanner::SkipReason::TooDeep),
        "exceeding the depth limit must be reported, not silently ignored"
    );
}

#[test]
fn developer_dot_directories_are_always_traversed() {
    let fixture = Fixture::new();
    fixture.write("app/package.json", b"{}");
    fixture.file("app/.next/cache/chunk.pack", 4096);
    fixture.file("app/src/index.js", 100);

    let scan = fixture.scan();
    assert!(
        node_named(&scan, "app/.next").is_some(),
        "`.next` must be found without --include-hidden"
    );
    // 4096 (.next) + 100 (index.js) + 2 (package.json)
    assert_eq!(scan.totals.bytes, 4198);
}

#[test]
fn shared_tool_homes_are_counted_without_include_hidden() {
    let fixture = Fixture::new();
    fixture.file("home/.julia/packages/Example/abc/src/Example.jl", 3000);
    fixture.file(
        "home/.pub-cache/hosted/pub.dev/http-1.2.0/lib/http.dart",
        2000,
    );
    fixture.file("home/.stack/pantry/hackage/00-index.tar", 1000);
    // A VM home keeps an SSH key beside the disk, so it is walked only when
    // asked for, like any other dot-directory.
    fixture.file("home/.lima/default/diffdisk", 7000);
    fixture.file("home/.lima/_config/user", 100);

    let scan = fixture.scan();
    for store in ["home/.julia", "home/.pub-cache", "home/.stack"] {
        assert!(node_named(&scan, store).is_some(), "{store} must be walked");
    }
    assert!(node_named(&scan, "home/.lima").is_none());
    assert_eq!(scan.totals.bytes, 6000);

    let all = fixture.scan_with(|options| options.include_hidden = true);
    assert_eq!(all.totals.bytes, 13_100);
}

#[test]
fn a_scan_records_the_coverage_it_was_counted_under() {
    let fixture = Fixture::new();
    fixture.file("a.bin", 10);
    let known = bloatrail::platform::KnownPaths::empty();

    let default = fixture.scan();
    assert_eq!(
        default.coverage,
        bloatrail::scanner::coverage_stamp(
            &bloatrail::scanner::ScanOptions::new(fixture.path()),
            &known
        )
    );
    assert_eq!(
        fixture.scan().coverage,
        default.coverage,
        "stable across runs"
    );

    let hidden = fixture.scan_with(|options| options.include_hidden = true);
    assert_ne!(
        hidden.coverage, default.coverage,
        "walking every hidden directory counts different bytes"
    );
    let excluded = fixture.scan_with(|options| options.excludes = ExcludeSet::new(["*.iso"]));
    assert_ne!(excluded.coverage, default.coverage);
}

#[test]
fn a_pnpm_node_modules_reports_the_packages_inside_it() {
    let fixture = Fixture::new();
    fixture.write("app/package.json", b"{}");
    fixture.write("app/pnpm-lock.yaml", b"lockfileVersion: 9.0\n");
    // pnpm puts the packages in `node_modules/.pnpm` and leaves symlinks beside
    // it, so a scan that skips the dot-directory sees an empty `node_modules`.
    fixture.file(
        "app/node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad/index.js",
        9000,
    );

    let scan = fixture.scan();
    let modules = node_named(&scan, "app/node_modules").expect("node_modules");
    assert_eq!(
        modules.total.bytes, 9000,
        "the packages under `.pnpm` are the bytes `node_modules` occupies"
    );
}

#[test]
fn depth_limiting_reduces_retained_nodes_but_not_the_totals() {
    let fixture = Fixture::new();
    fixture.file("a/b/c/d/deep.bin", 4096);

    let full = fixture.scan();
    let shallow = fixture.scan_with(|options| options.max_depth = Some(2));

    assert_eq!(full.totals.bytes, shallow.totals.bytes);
    assert_eq!(full.totals.files, shallow.totals.files);
    assert!(
        shallow.tree.len() < full.tree.len(),
        "a depth limit must retain fewer nodes"
    );
    assert!(node_named(&shallow, "a/b").expect("a/b").truncated);
}

#[test]
fn the_largest_files_list_is_bounded_and_ordered() {
    let fixture = Fixture::new();
    for index in 0..20 {
        fixture.file(&format!("f{index}.bin"), (index + 1) * 100);
    }

    let scan = fixture.scan_with(|options| options.top_files = 5);
    assert_eq!(scan.largest_files.len(), 5);
    assert_eq!(scan.largest_files[0].size, 2000);
    assert!(scan
        .largest_files
        .windows(2)
        .all(|pair| pair[0].size >= pair[1].size));
}

#[test]
fn an_empty_directory_scans_cleanly() {
    let fixture = Fixture::new();
    let scan = fixture.scan();
    assert_eq!(scan.totals.bytes, 0);
    assert_eq!(scan.totals.files, 0);
    assert_eq!(scan.totals.dirs, 1);
    assert_eq!(scan.skipped_count, 0);
}

#[test]
fn scanning_a_file_rather_than_a_directory_is_an_error() {
    let fixture = Fixture::new();
    let file = fixture.file("a.bin", 10);

    let classifier = bloatrail::analysis::Classifier::with_default_detectors();
    let known = bloatrail::platform::KnownPaths::empty();
    let options = bloatrail::scanner::ScanOptions::new(file);
    let error = bloatrail::scanner::scan(&options, &classifier, &known).unwrap_err();
    assert!(matches!(error, bloatrail::Error::NotADirectory(_)));
}

#[test]
fn a_missing_root_is_reported_rather_than_panicking() {
    let fixture = Fixture::new();
    let missing = fixture.join("nope/not/here");

    let classifier = bloatrail::analysis::Classifier::with_default_detectors();
    let known = bloatrail::platform::KnownPaths::empty();
    let options = bloatrail::scanner::ScanOptions::new(missing);
    let error = bloatrail::scanner::scan(&options, &classifier, &known).unwrap_err();
    assert!(matches!(error, bloatrail::Error::NotFound(_)));
}

#[test]
fn thread_count_does_not_change_the_result() {
    let fixture = Fixture::new();
    for index in 0..8 {
        fixture.file(&format!("d{index}/a/b/file.bin"), 512 * (index + 1));
    }

    let single = fixture.scan_with(|options| options.threads = Some(1));
    let many = fixture.scan_with(|options| options.threads = Some(8));

    assert_eq!(single.totals.bytes, many.totals.bytes);
    assert_eq!(single.totals.files, many.totals.files);
    assert_eq!(single.totals.dirs, many.totals.dirs);
    assert_eq!(single.tree.len(), many.tree.len());
}

/// A file with several hard-linked names is one file's worth of disk, both in
/// the scan totals and in what `duplicates` says deleting copies would free.
#[cfg(any(unix, windows))]
#[test]
fn hard_linked_names_count_once_in_sizes_and_reclaimable_space() {
    use std::sync::Arc;

    use bloatrail::duplicates::{self, DuplicateOptions};
    use bloatrail::scanner::progress::Counters;

    const SIZE: u64 = 8192;

    let fixture = Fixture::new();
    let original = fixture.file("store/original.bin", SIZE as usize);
    fixture.dir("app-a");
    fixture.dir("app-b");
    if let Err(error) = std::fs::hard_link(&original, fixture.join("app-a/linked.bin")) {
        // Some sandboxes and network mounts refuse hard links; that proves
        // nothing either way. A missing source would be a test bug, though.
        assert!(
            original.exists(),
            "hard_link failed for a missing source: {error}"
        );
        eprintln!("skipped: this filesystem refuses hard links ({error})");
        return;
    }
    std::fs::hard_link(&original, fixture.join("app-b/linked.bin")).unwrap();
    // A real copy: separate storage with the same bytes.
    std::fs::copy(&original, fixture.join("copy.bin")).unwrap();

    let scan = fixture.scan();
    assert_eq!(
        scan.totals.bytes,
        2 * SIZE,
        "three names for one file plus one real copy is two files' worth of disk"
    );
    assert_eq!(
        scan.totals.files, 2,
        "extra hard-linked names are not files"
    );

    let options = DuplicateOptions {
        min_size: 1024,
        ..DuplicateOptions::new(fixture.path())
    };
    let report = duplicates::find(&options, Arc::new(Counters::default())).unwrap();
    assert_eq!(report.groups.len(), 1);
    assert_eq!(
        report.groups[0].copies.len(),
        2,
        "the linked names are one copy"
    );
    assert_eq!(report.hardlinks, 2, "both extra names must be folded");
    assert_eq!(
        report.reclaimable, SIZE,
        "only the real copy frees space; deleting a hard-linked name frees nothing"
    );
}

#[cfg(unix)]
mod unix_only {
    use super::*;

    #[test]
    fn broken_symlinks_do_not_abort_the_scan() {
        let fixture = Fixture::new();
        fixture.file("real.bin", 1000);
        std::os::unix::fs::symlink(fixture.join("gone.bin"), fixture.join("dangling")).unwrap();

        let scan = fixture.scan();
        assert_eq!(scan.totals.files, 2, "the link itself is still an entry");
        assert!(scan.totals.bytes >= 1000);
    }

    #[test]
    fn symlinked_directories_are_not_followed_by_default() {
        let fixture = Fixture::new();
        fixture.file("real/data.bin", 4096);
        std::os::unix::fs::symlink(fixture.join("real"), fixture.join("alias")).unwrap();

        let scan = fixture.scan();

        // The link itself is counted, and a symlink's own size is the length of
        // the path it stores, so the total is 4096 plus a few dozen bytes. What
        // must not happen is the target being counted twice.
        assert!(
            scan.totals.bytes >= 4096,
            "the real data should still be counted"
        );
        assert!(
            scan.totals.bytes < 2 * 4096,
            "following the link would double-count the data, got {}",
            scan.totals.bytes
        );
        assert!(
            node_named(&scan, "alias").is_none(),
            "a symlinked directory must not become a node in the tree"
        );
    }

    #[test]
    fn symlink_loops_terminate_when_following_is_enabled() {
        let fixture = Fixture::new();
        fixture.file("a/data.bin", 1024);
        std::os::unix::fs::symlink(fixture.path(), fixture.join("a/loop")).unwrap();

        let scan = fixture.scan_with(|options| options.follow_symlinks = true);
        assert!(scan.totals.bytes >= 1024);
        assert!(scan.tree.len() < 1000, "the loop must be broken");
    }

    #[test]
    fn hard_links_are_counted_once() {
        let fixture = Fixture::new();
        let original = fixture.file("original.bin", 8192);
        std::fs::hard_link(&original, fixture.join("linked.bin")).unwrap();

        let scan = fixture.scan();
        assert_eq!(
            scan.totals.bytes, 8192,
            "a hard link is the same bytes under another name"
        );
    }

    #[test]
    fn unreadable_directories_are_skipped_and_reported() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new();
        fixture.file("open/a.bin", 1000);
        let locked = fixture.dir("locked");
        fixture.file("locked/secret.bin", 5000);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root, and anyone else holding CAP_DAC_OVERRIDE, reads the directory
        // regardless of its mode, so the scenario this test needs cannot be
        // built there. That is the normal case inside a container or a
        // devcontainer, where `cargo test` runs as uid 0; without this the
        // suite fails for a reason that has nothing to do with the scanner.
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("skipped: this user reads a 0o000 directory anyway");
            return;
        }

        let scan = fixture.scan();

        // Restore permissions so the fixture can clean itself up.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(scan.totals.bytes, 1000, "the readable part still counted");
        assert!(scan.skipped_count >= 1, "the skip must be reported");
        assert!(scan
            .skipped
            .iter()
            .any(|s| s.reason == bloatrail::scanner::SkipReason::PermissionDenied));
    }
}

/// Mark an open file sparse, so extending it allocates nothing.
///
/// Unix filesystems make a file sparse just by extending it; Windows needs
/// `FSCTL_SET_SPARSE` first, or NTFS allocates every extended byte.
#[cfg(windows)]
fn mark_sparse(file: &std::fs::File) -> bool {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            device: RawHandle,
            control_code: u32,
            in_buffer: *const c_void,
            in_size: u32,
            out_buffer: *mut c_void,
            out_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;

    let mut returned: u32 = 0;
    // SAFETY: the handle is open for the call, no buffers are passed, and
    // `returned` is a live local.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    ok != 0
}

#[cfg(not(windows))]
fn mark_sparse(_file: &std::fs::File) -> bool {
    true
}

/// A sparse file is recorded at what it occupies on disk as well as its
/// length, and the reports stop presenting its length as space a clean-up
/// frees.
#[test]
fn sparse_files_record_their_allocated_size_and_are_flagged() {
    use bloatrail::cleanup::planner::CleanupPlan;
    use bloatrail::output::{terminal, ColorMode, Theme};
    use bloatrail::platform::KnownPaths;

    const APPARENT: u64 = 64 * 1024 * 1024;

    let fixture = Fixture::new();
    fixture.rust_project("api", 1);
    let path = fixture.join("api/target/debug/disk.img");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("create sparse file");
    if !mark_sparse(&file) {
        eprintln!("skipped: this filesystem does not support sparse files");
        return;
    }
    file.set_len(APPARENT).expect("extend sparse file");
    drop(file);

    let scan = fixture.scan();
    let target = node_named(&scan, "api/target").expect("target");

    // The sparse file plus the one-byte `app` beside it.
    assert_eq!(
        target.total.bytes,
        APPARENT + 1,
        "apparent size is unchanged"
    );
    if cfg!(unix) && target.total.allocated >= APPARENT {
        eprintln!("skipped: this filesystem allocated the whole file");
        return;
    }
    assert!(
        target.total.allocated < APPARENT / 2,
        "a 64 MiB hole must not be counted as occupying 64 MiB on disk: {} bytes",
        target.total.allocated
    );
    assert_eq!(target.total.sparse_files, 1);
    assert_eq!(scan.totals.sparse_files, 1);

    let theme = Theme::new(ColorMode::Never, true);
    let known = KnownPaths::empty();
    let report = terminal::scan_report(&scan, &theme, &known, None);
    assert!(
        report.contains("on disk)"),
        "the headline shows allocated size next to apparent size:\n{report}"
    );
    assert!(
        report.contains("1 sparse or compressed file takes up less space on disk"),
        "{report}"
    );

    let plan = CleanupPlan::from_scan(&scan);
    assert_eq!(plan.sparse_files, 1, "the sparse file is inside a target");
    let cleanup = terminal::cleanup_report(&plan, &theme, &known);
    assert!(
        cleanup.contains("includes 1 sparse or compressed file: deleting it frees less"),
        "the recoverable headline is flagged:\n{cleanup}"
    );
}

/// A directory whose name is not valid UTF-8 must still be walked.
///
/// Rebuilding the child path from `to_string_lossy` produced a path containing
/// U+FFFD, which does not exist: `read_dir` failed, the subtree was recorded
/// as zero bytes, and the skip line claimed the directory "no longer exists".
#[cfg(unix)]
#[test]
fn non_utf8_directory_names_are_traversed_not_dropped() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let fixture = Fixture::new();
    // 0xE9 is `é` in Latin-1 and invalid on its own in UTF-8.
    let raw = OsStr::from_bytes(b"caf\xe9");
    let dir = fixture.path().join(raw);
    // APFS and HFS+ store names as UTF-8 and refuse this one with EILSEQ, so
    // on macOS the situation the test guards against cannot arise.
    if let Err(error) = std::fs::create_dir(&dir) {
        eprintln!("skipped: this filesystem refuses non-UTF-8 names ({error})");
        return;
    }
    std::fs::write(dir.join("track.flac"), vec![0u8; 4096]).expect("write");

    let scan = fixture.scan();

    assert_eq!(
        scan.totals.bytes, 4096,
        "the subtree's bytes must be counted, not dropped"
    );
    assert_eq!(scan.totals.files, 1);
    assert!(
        scan.skipped.is_empty(),
        "nothing should be reported as skipped: {:?}",
        scan.skipped
    );
}
