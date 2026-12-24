# Changelog

Notable changes to Bloatrail. Versions follow [semantic versioning](https://semver.org).

## 0.5.3

### Installing

- The Windows programs start on PCs that lack the Microsoft Visual C++ runtime.
  Earlier versions closed at once there with error 0xC0000135.

## 0.5.2

### Cleanup

- `bloatrail clean` stops with an error when Ctrl+C interrupts its scan, and
  removes nothing. Earlier versions could go on to clean from a partial scan.
- An age-limited folder with more than 4,096 entries in its top three levels has
  its old files removed. Earlier versions refused the whole folder.
- An age-limited cleanup lists what it leaves behind, with the reason: sensitive
  files, links, hidden or excluded entries and anything it cannot read. Files
  newer than the age limit are not listed.

### Desktop app

- The recoverable figures leave out refused folders, matching `bloatrail clean`.
- The removal report shows refusals above the list of removed files.

### Library

- `cleanup::executor::deduct_withheld` takes withheld folders out of a plan's
  figures.

### Installing

- `Cargo.lock` moves to current releases of five crates whose earlier versions
  were withdrawn from crates.io.
- `install.sh` retries its version lookup after a temporary network error.

## 0.5.1

**Please update if you use exclusions.** In 0.5.0 and earlier, `bloatrail clean`
could remove a folder that held excluded files, and those files went with it.
0.5.1 keeps such a folder and says why.

### Cleanup

- `bloatrail clean` keeps a folder that holds an excluded file, as the desktop
  app does. The preview, the `--json` groups and the totals leave it out, and
  the run reports why.
- Ctrl+C stops a `bloatrail clean` removal before its next item, and the
  desktop app has a Cancel button that does the same. What was already removed
  stays in the report, which says the run was stopped.
- An age-limited cleanup moves old files to the Recycle Bin or Trash in batches,
  which is faster for large folders. A file that fails to move is still listed
  with its reason.
- When exclusions are set, a folder with a subfolder that cannot be read is
  refused, and the report names the subfolder.

### Desktop app

- An age-limited cleanup leaves a folder that holds an excluded file whole, as
  `bloatrail clean` does, and the report names the folder.
- The removal report lists refusals and failures apart, and caps each list.
  Its heading says items moved only when some did.

### Library

- `ExecutionReport` has a new public field, `cancelled`, which is true when a
  run was stopped early. Code that builds the struct field by field needs to
  set it.

## 0.5.0

### Sizes and scanning

- Windows counts a hard-linked file once, by volume serial and file index, as
  Unix already did by device and inode. pnpm stores and Cargo targets are no
  longer counted once per name, so Windows totals can be lower than 0.4.0
  reported for the same files.
- Windows scans are about 2x slower as a result: Windows gives a file's link
  count only through an open handle, so each file is now opened to read it.
- Scans also record what each file occupies on disk. The `scan` headline shows
  it next to the apparent size when the two differ, the report counts the files
  that take up less space than their length (sparse or compressed files, such as
  a sparse `.vhdx`), and `clean` flags its recoverable figure when such files
  are among the targets. Sizes and the recoverable figure are still apparent
  sizes. On Windows, space saved by `compact.exe` (WOF compression) is not
  detected.

### Cleanup

- Permanent deletion checks each target again just before removing it, and
  refuses one that has become a symlink or junction since it was verified, so
  the deletion does not follow it.
- The desktop app's Move to Recycle Bin confirmation lists the full path of
  every location in every selected group, in a list that scrolls.
- On macOS, the desktop app's cleanup button, report and confirmation say Trash.
- After a removal, the desktop app takes the removed files out of the Cleanup
  view's list and totals, and updates the Growth view's recoverable figure to
  match.

### Desktop app

- The app now reads `config.toml`, as the CLI does. Excluded paths stay out of
  its scans and removals, and a folder holding an excluded entry is refused.
  `stale_days` applies too.
- Each file in the Largest files view has a menu to open it or show it in the
  file manager.
- A path that cannot be opened or shown is reported in the status bar.
- After a removal, the Largest view drops the removed files and folders and
  updates the sizes above them.
- Screen readers hear a name for each cleanup checkbox and tree toggle.

### The desktop app moves to eframe 0.37

- The two `quick-xml` advisories that `.cargo/audit.toml` acknowledged
  (RUSTSEC-2026-0194, RUSTSEC-2026-0195) are fixed rather than ignored. They
  reached the build through eframe 0.29's Linux accessibility bridge; the
  bridge in 0.37 parses its D-Bus interface descriptions without `quick-xml`,
  and the ignore list is empty again. The CLI was never affected.
- The app draws through wgpu, eframe's default renderer since 0.34, instead of
  OpenGL: Direct3D 12 on Windows and Metal on macOS, where the release
  archives ship it.
- The Move to Recycle Bin confirmation sits above the dimmed backdrop. It used
  to share the backdrop's layer and could be drawn under it, dimming its own
  text and buttons along with the window behind.
- Dragging the details panel's edge past its minimum width closes it, which
  clears the selection the way its Close button does.
- The desktop app needs Rust 1.95, up from 1.86. The CLI still builds on 1.85.

### Installing

- `brew install juuzoe/tap/bloatrail` installs from the new
  [Juuzoe/homebrew-tap](https://github.com/Juuzoe/homebrew-tap), on macOS (the
  CLI and the desktop app) and Linux (the CLI). The tap's workflow installs the
  formula and runs its test on both before anyone else does.
- The winget manifests follow the 1.28 schema that winget-pkgs asks for, and
  0.4.0 is submitted there as `Juuzoe.Bloatrail`.
- When `install.ps1` adds the install directory to your PATH, it now tells
  running programs that the environment changed, so processes they start can see
  the new PATH without signing out.

### Build provenance

- The release workflow now signs build provenance for every archive and for
  `SHA256SUMS`, and attaches the bundle to the release as
  `provenance.sigstore.jsonl`. The
  [README](README.md#verifying-a-release) shows how to check it by hand.
- From 0.5.0 onwards, the install scripts require provenance: they verify the
  archive against it with the GitHub CLI (`gh` 2.49 or newer). A failed check
  stops the install. A missing `gh` or bundle also stops it unless
  `BLOATRAIL_NO_VERIFY=1` is set.
- Releases before 0.5.0 have no provenance. For them the scripts warn that
  provenance was not checked and rely on the checksum.

### Dependencies

- `rustix` moves from 1.1.4 to 1.1.6. 1.1.4 is flagged as unsound
  (RUSTSEC-2026-0486): its xattr functions mark unwritten bytes as initialised
  when given a zero-length buffer.
- `url`, among the desktop app's dependencies, moves from 2.5.8 to 2.5.9, which
  fixes RUSTSEC-2026-0592: `Url::origin()` could overflow the stack on nested
  `blob:` URLs. `form_urlencoded` moves to 1.2.3 with it.
- `serde_json` moves from 1.0.151 to 1.0.157, which fixes RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659.

## 0.4.0

### `bloatrail growth`: what grew, and when the volume runs out

Every disk analyser answers "what is large today?". On the day the disk fills
up that answer has not changed in months; the useful questions are what has
been *growing* and how long is left. Monitoring tools can plot a trend but
cannot name a culprit; cleaners can name directories but have no memory.
`growth` is both halves: it reads every recorded scan of a directory as one
trajectory.

- One table of every recorded scan — size, proportion bar, and the volume's
  free space at the time. Attribution compares the first scan against the last,
  and each grown directory is annotated with its live classification and the
  command that recreates it.
- A projected exhaustion date, under rules that keep it honest: it is a trend
  extended forward and always "around"; a record shorter than 48 hours projects
  nothing; scans from before a capacity change are excluded, so a replaced disk
  does not fake a trend; a date more than a year out is reported as exactly
  that instead of a day.
- The rate is a least-squares fit across every point, not the difference
  between the first and the last. Because `clean` frees space, a window
  containing a cleanup ends with more free space than it started with, and
  endpoint differencing would read that as "not shrinking" and withhold the
  projection — going quiet for the people using the tool most.
- Reading a trend does not change it: `growth` records nothing unless given
  `--record`. Snapshots are thinned by age rather than a flat count —
  everything from the last week, one a day for a month, one a week for a year —
  so one busy afternoon cannot evict the months that make a trend meaningful.
- The first run is a starting line, not an error: growth is measured between
  scans, and the report says so.
- `--json` emits the full series, the attribution and the trend under the
  existing schema-versioned contract.

### `bloatrail explain --why-not`

Answers the question a person actually asks before trusting a deleter: not what
something is, but what would have been done to it. It runs the real safety
guard against a real cleanup target and prints the verdict, so the explanation
is the behaviour rather than a second account of it that can drift out of
agreement.

### Desktop app

- A Growth view: every recorded scan of the folder with its size and the
  volume's free space at the time, what grew between the first scan and the
  last (each grown directory labelled with its classification from the current
  scan), the volume's trend and projected date under the same rules as
  `bloatrail growth`, and the recoverable amount with a way into Cleanup. A
  folder with one recorded scan shows a starting line instead.
- The app now records each finished scan in the scan history, as `bloatrail
  scan` does, so its scans and the CLI's build one record. A scan stopped early
  is not recorded. History is read and written on the scan worker, never the
  UI thread.
- Snapshots are built by one library function, `Snapshot::capture`, for the
  CLI and the app alike, and both list the same changes above the same noise
  floor.

### Coverage

A dot-directory missing from the traversal allowlist is counted nowhere, and a
shared store missing from the registry of well-known locations is categorised
file by file. Both gaps are smaller now, and because closing a gap changes what
a scan counts, every recorded scan says what it covered.

- Every snapshot records a coverage stamp: a short digest of the
  always-traversed list, the hidden-directory, symlink, filesystem and exclude
  settings, and the well-known location rules. Rules are hashed as anchor and
  relative path (`~/.cargo/registry`, `%LOCALAPPDATA%/npm-cache`), never as a
  resolved path, so the stamp is the same on every run and on every machine of
  one platform with the same settings.
- `growth` measures attribution, the scan table and the net change from the
  first scan recorded under the newest scan's coverage, and says where that was
  and how many earlier scans it left out. Before, an upgrade that started
  walking a directory, or one scan with `--include-hidden`, showed up as growth
  that never happened on disk. The free-space trend still uses every scan: it
  reads the volume, which the scanner's rules do not change.
- `diff` across a coverage change still reports the figures, but says the two
  scans were counted under different rules and marks the net change as
  including it.
- Scans recorded before coverage was tracked count as different coverage from
  stamped ones. A record with no stamps at all, or one stamp throughout,
  behaves exactly as before.
- JSON: `diff` gains `coverage_changed`; `growth` gains `coverage_changed_at`
  (absent when coverage never changed) and `earlier_scans`, and its `points`
  hold only the comparable scans. All additive, so `schema_version` stays 1.
- Walked by default now: `.pub-cache`, `.ivy2`, `.sbt`, `.stack`, `.ghcup`,
  `.elan`, `.opam`, `.julia`, `.hex`, `.conan`, `.conan2`, `.volta`,
  `.terraform.d`, `.vagrant.d`, `.platformio`, `.espressif` and `.arduino15`.
  `~/.terraform.d/plugin-cache` was registered before, but its parent was never
  walked, so it was never seen. `.lima`, `.colima` and `.minikube` stay behind
  `--include-hidden`: they keep SSH keys and cluster certificates beside the
  VM disks.
- New well-known locations offered as safe, because the owning tool refills
  them on demand: pre-commit's hook environments, the Hex, opam, nvm,
  SDKMAN!, GHCup, Volta, ESP-IDF, Arduino and PlatformIO download caches,
  Julia's precompilation cache, Bazelisk's downloads and node-gyp's headers.
- Probably safe, because they come back at a cost or need a step before
  projects build again: Dart's pub cache, Coursier, Ivy, sbt's launcher
  downloads, Stack's package index and snapshot builds, Conan 1 and 2 package
  caches (locally built packages take hours to rebuild), Julia packages and
  artifacts, PlatformIO toolchains, ESP-IDF tools and Python environments,
  minikube's download cache and Electron's binary cache.
- Held for review and reclaimed through the tool that owns them, because they
  are choices or state: Node.js versions under nvm and Volta, pyenv versions
  (which can be pyenv-virtualenv environments), SDKMAN! candidates, elan
  toolchains, GHCup and Stack compilers, Arduino board cores, Vagrant boxes,
  minikube machines, Lima and Colima VMs, and Bazel's output root, which is
  cleared with `bazel clean --expunge`: deleting files under a running Bazel
  server is not safe, and Bazel marks its outputs read-only.
- Stores that move between platforms are registered where each platform puts
  them: `~/.cache` on Linux, `~/Library/Caches` on macOS, `%LOCALAPPDATA%` on
  Windows (Coursier, Bazelisk, Electron, node-gyp, Cypress, Playwright, pub,
  Volta, Arduino), and Bazel's `_bazel_<user>` output root on each.

### New ecosystems, from contributors

- Dart and Flutter `build/` output, recognised by a `pubspec.yaml` beside it
  and held at medium confidence until a `pubspec.lock` confirms the project
  (#6, @QIU-Guanzong).
- Nx's `.nx` task cache, only when an `nx.json` sits beside it (#7,
  @QIU-Guanzong).
- Unreal Engine's `Intermediate/`, `Binaries/` and `DerivedDataCache/`, with
  `Saved/` held for review because it carries autosaves and local settings
  (#8, @Visio-Vanitas).
- Bazel's `bazel-out`, `bazel-bin`, `bazel-testlogs` and execution-root links
  in a workspace (#9, @Visio-Vanitas). The execution-root rule matches only
  `bazel-<workspace directory>`, so a hand-made `bazel-configs/` in the same
  repository is never offered, and the output names with no workspace file
  beside them are reported for review rather than as safe.
- Contributions arriving on separate branches each picked "the next free"
  marker bit and two of them collided, which would have made a
  `pubspec.lock` count as an Unreal project. A test now fails whenever two
  markers share a bit.

### A pnpm `node_modules` measured as empty

Hidden directories are only traversed by default when their name is on an
allowlist. `.pnpm-store` — the global store — was on it, but `node_modules/.pnpm`
was not, and that is the per-project virtual store holding the packages
themselves; everything beside it in `node_modules` is a symlink pointing back
into it. A pnpm project's `node_modules` therefore measured 0 B, which is the
one directory the tool exists to find.

- `.pnpm` is traversed by default, so `node_modules` reports the space it
  occupies.
- `.nx` joins it: Nx keeps its build cache there and it grows to gigabytes on a
  monorepo.

### Cleanup safety

Age-limited removal — the `Reclaim::OlderThan` path used for `logs/`, `tmp/`,
`cache/` and `~/Downloads` — is the one target kind whose deletions are not the
path the safety guard verified: the guard clears the container, and the
executor then walks it live. That walk trusted only a list of eight credential
directory names, so anything else old enough inside a swept directory was
removed.

- The sweep now re-checks every subdirectory on its own account and stops at
  any it may not enter: version-control metadata by name (`.git`, `.hg`,
  `.svn`, `.jj`, `_darcs`, `CVS`), credential stores, anything a detector
  classifies as not deletable, and anything that looks like a project root. A
  repository or source tree unpacked under `~/Downloads` is no longer pruned
  file by file.
- The sweep now follows the scan's hidden-directory policy. It previously
  descended into dot-directories the scan had skipped, deleting bytes that were
  in no total and on no screen the user had seen.
- Subtrees it declines to enter are reported with a reason, so what was
  preserved is visible rather than silently passed over. Files that fail to
  delete are reported too, instead of a wholly failed sweep looking like a
  sweep that had nothing to do.
- `sensitive::is_protected_directory` matches case-insensitively, like
  `classify` already did. On Windows and macOS `.SSH` is the same directory as
  `.ssh` and now gets the same answer.

### Reliability

- `--select 1-99999999999` expanded the range before validating it, allocating
  until the process died. Selections are bounded first.
- Directories whose names are not valid UTF-8 had their child paths rebuilt
  from a lossy string, producing a path that does not exist: the whole subtree
  was counted as zero bytes and reported as "no longer exists". Traversal now
  carries the real name and reserves the lossy copy for display.
- On Windows, every reparse tag was treated as a link. OneDrive and other cloud
  placeholders set that attribute without being links, so on a stock Windows 11
  machine — where OneDrive backs Desktop, Documents and Pictures — those trees
  were silently dropped from every total. Only name-surrogate tags (symlinks
  and junctions) count as links now.
- A directory crossing the edge of the recorded top-25 list was reported by
  `growth` and `diff` as created or deleted at its full size. Its absence is
  now bounded by the list's floor, so the reported change is the smallest the
  data supports rather than an invention.
- Two scans recorded within the same second no longer overwrite each other.

### Output

- `--ascii` now produces ASCII. The glyph set covered tree lines and bars,
  while the prose around them still carried dashes, ellipses and arrows;
  report text is folded to ASCII before it is written, and elided paths end
  in `...` with the width budget adjusted so columns still line up. JSON is
  left as serialised.
- Scan speed is reported in files a second instead of bytes. Sizes come from
  metadata without reading file contents, so `118 GB/s` described the files
  rather than the scan.
- The scan progress block measures its lines in display columns. A path with
  CJK characters used to wrap a line, and every redraw then left a stale row
  behind.
- `largest --json` applies `--min-size`, as the table always did.
- `diff` counts the changes past its ten-row limit in a closing line, the way
  `growth` does, instead of dropping them without a word.
- The reclaimable column pads the plain figure and colours it afterwards,
  rather than relying on how the width library counts escape bytes.

### Snapshots

- Snapshots record the volume's capacity and free space and the recoverable
  estimate at scan time. The fields are additive: snapshots written by earlier
  versions still load, and older binaries ignore the new fields.
- `scan`, `diff` and `growth` build their snapshots through one path, so the
  record cannot depend on which command wrote it.

### Reports

- Directory change lists (in `growth` and `diff`) no longer repeat a parent
  directory whose change is already explained by a listed child; a parent
  survives only when something else inside it moved.
- `growth` hides changes smaller than a thousandth of the biggest mover behind
  a counted "… and N smaller changes" line rather than listing them.

### Platforms

- A static ARM64 Linux build (`aarch64-unknown-linux-musl`), built and run on
  an ARM runner, and preferred by the install script, so Alpine on a
  Raspberry Pi or a Graviton container no longer needs glibc. Asking an older
  release for it falls back to the glibc build. Both ARM Linux builds are now
  native rather than cross-compiled, so each gets the same "does it run"
  check as x86.
- CI runs the test suite on ARM64 Linux as well as x86 Linux, macOS and
  Windows.
- The install scripts read the newest tag from the `releases/latest`
  redirect instead of the REST API, which answers 403 once a shared address
  (an office NAT, a pool of CI runners) has spent its 60 anonymous requests an
  hour. The API remains as the fallback.
- `cargo binstall bloatrail` fetches the prebuilt archive instead of
  compiling, once the crate is on crates.io.

### Documentation and CI

- `docs/demo/` builds the synthetic tree behind every screenshot, with VHS
  tapes for the CLI recordings. The tree reports about 9 GB and occupies about
  2 MB, because its files are sparse — which makes the README's claim that no
  screenshot comes from a real machine checkable by running one script.
- CI runs `cargo audit`, exercises `install.sh` and `install.ps1` end to end on
  all three platforms — the front door had no test at all — and rebuilds the
  demo fixture so the documentation cannot quietly stop being reproducible.

### Tests

- The unreadable-directory test probes the directory it locked instead of
  assuming the mode took effect. Root ignores a `0o000` directory, so the
  assertion failed inside a container or devcontainer for a reason unrelated to
  the scanner.

## 0.3.0

### Duplicate detection understands hardlinks

Two hardlinked paths are one file under two names, so reporting them as a
duplicate pair claimed space that deleting a name would never free. Developer
trees are full of exactly this: pnpm links every package from its store into
each project's `node_modules`, and Cargo links binaries inside `target`.

- A fold stage now sits between size grouping and hashing. Paths sharing a
  storage identity collapse into one copy, so reclaim figures count bodies
  rather than names, and each copy is read at most once. On a tree with 2,000
  pnpm-style links, the claimed reclaimable space dropped from a fictional
  ~500 MB to the true 2.5 MB, and none of those links reached the hash stages.
- Copies with names the search could not see — outside the scanned root,
  excluded, hidden, or unmatchable because the filesystem's file IDs cannot be
  trusted — are marked and left out of the reclaim figure. Deleting their
  listed names frees nothing. A snapshot tree pinned entirely from outside now
  reports zero rather than a figure no deletion could realise.
- Where file identity is unavailable, the result degrades toward underclaiming
  rather than counting space that is not there.
- Concurrent mutation resolves toward silence rather than wrong answers: a name
  unlinked mid-scan is dropped while its siblings carry on, and a name another
  file was renamed over is recognised and skipped instead of having the
  impostor's bytes attributed to names that were never read.
- Copy-on-write clones share storage without hardlinks. Bloatrail cannot see
  that from metadata and counts them as ordinary copies; the README says so.

### Output

- `duplicates` groups paths by storage and labels every name with what deleting
  it would actually free.
- `--json` keeps its flat `paths` list and adds `copies`, each with a
  `linked_elsewhere` flag, plus a `hardlinks` count of folded paths.

### Platform

- New internal primitive for file identity: device and inode on Unix, volume
  serial and file ID through `GetFileInformationByHandle` on Windows.

## 0.2.0

- Native desktop app (`bloatrail-gui`), built on egui, shipping as a single
  executable with no runtime dependencies.
- Scan history and `bloatrail diff`, which reports what grew since last time.
- `bloatrail doctor` reads Docker's own disk usage through the CLI and never
  touches its files.
- Detectors for Rust, JavaScript, Python, Go, the JVM, .NET, C and C++, IDEs
  and system package managers, each deciding from project context rather than
  directory names alone.
- Cleanup pipeline with four independent axes: what a directory is, how
  confident the identification is, whether it can be removed, and what would
  come back. Removals go to the recycle bin unless `--permanent` is passed, and
  `--dry-run` returns before reaching any code that can write.

## 0.1.0

- First release: parallel scanner, annotated tree, and the classification model.
