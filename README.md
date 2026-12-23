# Bloatrail

**Find out where your disk space actually went.**

[![CI](https://github.com/Juuzoe/bloatrail/actions/workflows/ci.yml/badge.svg)](https://github.com/Juuzoe/bloatrail/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Juuzoe/bloatrail?sort=semver)](https://github.com/Juuzoe/bloatrail/releases/latest)
[![crates.io](https://img.shields.io/crates/v/bloatrail.svg)](https://crates.io/crates/bloatrail)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/Juuzoe/bloatrail/blob/main/LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)

Bloatrail is a developer-aware disk analyser written in Rust, with a command-line
tool and a native desktop app. It identifies dependencies, build artifacts,
caches, Git data and container storage, explains why each one sits on your disk,
and offers to remove the parts your build tools can recreate. It also remembers
every scan, so it can tell you [what has been growing, and roughly when the
volume runs out](#what-grew-and-when-the-volume-runs-out) — and how much of the
growth is regenerable.

![Bloatrail labelling a project folder: every directory carries what it is, and the two directories named `target` are judged differently](https://raw.githubusercontent.com/Juuzoe/bloatrail/main/docs/demo.gif)

> Every screenshot and sample output on this page comes from a synthetic project
> folder built for the purpose. None of it is a real machine, and no benchmark
> figures are quoted anywhere in this repository. The animation above is
> rendered from the tool's own output by
> [`docs/make-demo.py`](docs/make-demo.py).

## Install

**macOS and Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/Juuzoe/bloatrail/main/install.sh | sh
```

**Windows**

```powershell
irm https://raw.githubusercontent.com/Juuzoe/bloatrail/main/install.ps1 | iex
```

**Homebrew (macOS and Linux)**

```sh
brew install juuzoe/tap/bloatrail
```

**Scoop (Windows)**

```powershell
scoop install https://raw.githubusercontent.com/Juuzoe/bloatrail/main/packaging/scoop/bloatrail.json
```

**Cargo**

```sh
cargo install bloatrail --locked      # builds from crates.io
cargo binstall bloatrail              # downloads the release archive instead
```

Or take an archive from the [latest release](https://github.com/Juuzoe/bloatrail/releases/latest):
Windows, macOS and Linux, on both x86 and ARM. Every archive has a SHA-256 in
`SHA256SUMS`, and the install scripts check it before writing anything; if the
checksum cannot be fetched they stop rather than install unverified.

### Verifying a release

`SHA256SUMS` is published in the same release as the archives, so on its own it
catches a corrupted download but not someone who replaced both. Each release
therefore also carries signed build provenance: the release workflow attests
every archive and `SHA256SUMS` with
[GitHub artifact attestations](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations),
signed through Sigstore with a certificate that names this repository and
`.github/workflows/release.yml`. The signed bundle is attached to the release as
`provenance.sigstore.jsonl`.

What the install scripts check, in order, before extracting anything:

1. The archive's SHA-256 matches its line in `SHA256SUMS`.
2. For v0.5.0, the first signed release, and every later one,
   `gh attestation verify` confirms the archive was built by this repository's
   release workflow, using the [GitHub CLI](https://cli.github.com) (2.49 or newer). A failed check stops
   the install. So does a missing `gh` or a missing `provenance.sigstore.jsonl`:
   whoever could replace the archive could also delete the bundle. Releases
   before 0.5.0 predate the bundle, so for them the scripts warn and rely on the
   checksum alone.

`BLOATRAIL_NO_VERIFY=1` lets the install go ahead when the checksum file or the
provenance cannot be checked (no `gh`, no bundle). It never overrides a checksum
mismatch or a failed signature.

To verify an archive by hand, download it with `provenance.sigstore.jsonl` and
run:

```sh
gh attestation verify bloatrail-v0.5.0-x86_64-unknown-linux-musl.tar.gz \
  --repo Juuzoe/bloatrail \
  --bundle provenance.sigstore.jsonl \
  --signer-workflow Juuzoe/bloatrail/.github/workflows/release.yml
```

Leave out `--bundle` to fetch the attestation from GitHub instead (this needs
`gh auth login`). The same command works on `SHA256SUMS`, after which
`shasum -a 256 -c SHA256SUMS --ignore-missing` covers the rest of the archives.

Then point it at a directory:

```sh
bloatrail scan ~/Developer
```

---

## Why Bloatrail?

Any disk analyser sorts directories by size:

```
node_modules   6.2 GB
target         4.8 GB
.git           1.7 GB
```

That list names the space and tells you nothing about which entry you can
delete. `du` treats all three the same. Bloatrail adds the column that decides
what you do next:

```
$ bloatrail tree C:\Projects --depth 2

C:\Projects                                              14.2 GB

├── backend-api\                                          5.0 GB   ████████████████
│   ├── target\                                           3.7 GB   Rust build artifacts
│   ├── .git\                                             910 MB   Git repository data (kept)
│   ├── logs                                              383 MB   Application logs
│   └── src\                                              721 KB   █░░░░░░░░░░░░░░░
├── dashboard\                                            2.8 GB   █████████░░░░░░░
│   ├── .next\                                            1.1 GB   Next.js build cache
│   ├── node_modules\                                     1.0 GB   pnpm dependencies
│   ├── public\                                           633 MB   █████████░░░░░░░
│   ├── dist\                                              40 MB   JavaScript build output
│   └── src\                                              864 KB   █░░░░░░░░░░░░░░░
├── ml-pipeline\                                          841 MB   ███░░░░░░░░░░░░░
│   ├── .venv\                                            807 MB   Python virtual environment
│   ├── .mypy_cache\                                       17 MB   mypy incremental cache
│   └── __pycache__\                                       11 MB   Python bytecode cache
├── android-client\                                       809 MB   ███░░░░░░░░░░░░░
│   ├── build\                                            467 MB   Gradle build output
│   └── .gradle\                                          342 MB   Gradle project cache
└── marketing\                                            5.0 MB   █░░░░░░░░░░░░░░░
    └── target                                            2.0 MB   Directory named `target` with no project context
```

Look at the last two lines. Both directories are called `target`. One sits
beside a `Cargo.toml` and gets called regenerable build output. The other sits
in a marketing folder and keeps its contents.

Ask about either one:

```
$ bloatrail explain C:\Projects\backend-api\target

C:\Projects\backend-api\target
Size: 3.7 GB
916 files, 20 directories

Detected as:
Rust build artifacts (Rust)
category: Build artifacts · confidence: HIGH

Why:
A `Cargo.toml` file exists in the parent directory.
Cargo writes every compiled artifact, dependency build and incremental compilation cache into `target/`.
Removing it does not touch any source file.
A `Cargo.lock` file confirms this is a Cargo project root.

Cleanup:
SAFE
Safe to remove: the contents are regenerated automatically.

Regenerated by:
  cargo build

Remove it with:
  bloatrail clean C:\Projects\backend-api\target --dry-run

Recoverable:
3.7 GB
```

```
$ bloatrail explain C:\Projects\marketing\target

Detected as:
Directory named `target` with no project context
category: Other · confidence: LOW

Why:
The name matches a Rust build directory, but no `Cargo.toml` was found in the parent directory.
Bloatrail will not treat this as regenerable build output.

Cleanup:
REVIEW

Recoverable:
nothing; this is not disposable storage
```

The name matched twice and the verdict followed the evidence. Every rule in
Bloatrail works this way: a directory earns its classification from the project
around it, never from its name alone.

### "So would you delete it?"

Before trusting a tool that removes things, the question is less "what is this"
than "what would you have done to it". `--why-not` answers that by *running the
safety layer* and printing what it decided:

```
$ bloatrail explain C:\Projects\backend-api\.git --why-not

Would `clean` remove it?
No.
`C:\Projects\backend-api\.git` was refused: its recorded classification does not permit deletion.
Confidence and safety are independent: Bloatrail can be certain what
this is and still refuse to remove it.
```

```
$ bloatrail explain C:\Projects\backend-api\target --why-not

Would `clean` remove it?
Yes, if you select it. It is classified SAFE.
It comes back with `cargo build`.
Selection and confirmation are still required, and the same checks run
again at the moment of deletion.
```

The refusal text is the guard's own, produced by the same code path a real
`clean` would take. It is not a second description of the rules written
alongside them, so it cannot quietly drift out of agreement with what the tool
actually does.

### Where this fits

There are excellent disk analysers already, and they answer a different
question. `du`, `ncdu`, `dust`, `dua` and `gdu` measure: they tell you how big
something is, quickly and well, and then leave the decision to you. That is the
right tool when you know your own disk.

Bloatrail is for the case where you do not, because the space went to machinery
you did not put there by hand: a `target/` you have never opened, a
`node_modules` in a project you last touched in March, four Gradle caches.
Sorting those by size does not help, because the sizes were never the hard
part. What each one *is*, and whether your build tools can make it again, is.

Ecosystem-specific cleaners — `cargo clean`, `npkill`, `./gradlew clean` — know
one of those answers each. Bloatrail is the cross-ecosystem version: it reads
the project files around a directory, says what it found and why, and sorts the
result by whether removing it is safe. If you would rather it only told you and
never touched anything, that is what `scan`, `tree` and `explain` are. Nothing
is removed unless you run `clean`.

---

## What grew, and when the volume runs out

Every disk analyser answers "what is large today?". That is the wrong question
on the day the disk fills up, because the answer has not changed in months —
what you need to know is *what has been growing*, and how long you have.
Monitoring stacks can plot the trend but cannot name the culprit; cleaners can
name directories but have no memory. Bloatrail has both halves: every completed
scan is recorded — a few kilobytes each — and `bloatrail growth` reads the
series back.

```
$ bloatrail growth C:\Projects

Growth of C:\Projects
5 scans over 27 days · 2026-08-01 09:12 UTC → 2026-08-28 18:45 UTC

  2026-08-01     11.2 GB  █████████████████░░░░░  62.3 GB free
  2026-08-09     11.9 GB  ██████████████████░░░░  55.4 GB free
  2026-08-16     12.8 GB  ████████████████████░░  44.0 GB free
  2026-08-23     13.6 GB  █████████████████████░  30.8 GB free
  2026-08-28     14.2 GB  ██████████████████████  21.9 GB free

Where it went
     +1.9 GB  Build artifacts
     +610 MB  Developer dependencies
     +480 MB  Caches
      +85 MB  Logs
  … and 3 smaller changes

By directory
     +1.4 GB  backend-api\target      Rust build artifacts — `cargo build` recreates it
     +610 MB  dashboard\node_modules  pnpm dependencies — `pnpm install` recreates it
     +480 MB  dashboard\.next         Next.js build cache — `next build` recreates it
      +85 MB  backend-api\logs        Application logs — review before removing

Net change: +3.0 GB

This volume
  Free space fell from 62.3 GB to 21.9 GB — about 1.5 GB a day, averaged over 27 days.
  At that rate, this volume runs out around 2026-10-12 — about 14 days from the last scan.

Of what is here today, 7.6 GB is recoverable — `bloatrail clean --dry-run` lists it.
```

Three tools' worth of answer in one report: the volume is filling, the build
tree did most of it, and the largest movers are regenerable — each one
annotated with the command that brings it back, and the way out at the bottom.

The forecast follows the same rules as everything else here:

- **The date is arithmetic, not prophecy.** It is the average rate across the
  recorded window extended forward, it is always "around", and the report says
  what window it came from. Growth attribution covers the scanned tree; the
  free-space trend covers the whole volume, and the report keeps the two apart.
- **A short record projects nothing.** Two scans an hour apart show what moved
  and by how much, but Bloatrail will not stretch one build afternoon into a
  calendar date: under 48 hours of history, it says the window is too short and
  asks to be run again in a few days.
- **A replaced or resized disk resets the trend.** A rate straddling a capacity
  change would measure the hardware swap, not your usage, so only scans on the
  current capacity count.
- **A distant date is not a date.** More than a year out, the trend will not
  survive its own horizon, and the report says that instead.
- **A change in what Bloatrail counts restarts the window.** Each scan records
  a stamp of what it covered: which hidden directories it walked, the symlink,
  filesystem and exclude settings, and the shared stores it recognises. An
  upgrade that starts counting `~/.julia`, or one scan with `--include-hidden`,
  would otherwise read as gigabytes of growth that never happened on disk, so
  growth is measured from the first scan under the current rules and the
  report says when that was. The free-space trend keeps every scan, because it
  measures the volume rather than the tree.

Every `scan`, `diff` and desktop-app scan adds a point of a few kilobytes,
with nothing to set up and no daemon; `--no-record` opts a scan out. Until a
second scan lands, the report says that growth is measured between scans
rather than pretending. Reading the trend does not change it: `growth` records
nothing unless given `--record`. History is thinned by age (every scan from the
last week, one a day for a month, one a week for a year), so one busy afternoon
cannot evict the months a trend needs. `bloatrail diff` stays the quick
pairwise answer to what changed since last time.

The rate is a least-squares fit across every point, not the difference between
the first and the last. `clean` frees space, so a window containing a cleanup
often ends with more free space than it began with; comparing endpoints would
call that "not shrinking" and withhold the projection from the people who use
the tool most.

---

## The desktop app

`bloatrail-gui` runs the same engine behind a window. The two frontends share
the scanner, the classifier and the safety layer, so they cannot disagree about
what is safe.

![The Bloatrail desktop app showing a storage breakdown, an annotated directory tree, and the details panel explaining why a target directory is safe to remove](https://raw.githubusercontent.com/Juuzoe/bloatrail/main/docs/screenshots/overview.png)

### Review what you would remove

Groups are ordered by how confident Bloatrail is, and the checkboxes start
empty. **Select safe** ticks the `SAFE` groups; nothing else is ever ticked for
you.

![The Cleanup view listing groups under SAFE, PROBABLY SAFE and REVIEW headings, with a NOT OFFERED section below showing videos, Git repositories and source files](https://raw.githubusercontent.com/Juuzoe/bloatrail/main/docs/screenshots/cleanup.png)

### Confirm before anything moves

The dialog restates the exact scope, Cancel holds focus, and Escape closes it.
Removals from the app go to the Recycle Bin. Permanent deletion lives in the
CLI, behind a flag you have to type.

![A confirmation dialog reading "Move 6.3 GB in 7 locations to the Recycle Bin?" with the full path of every location listed under its group and Cancel focused](https://raw.githubusercontent.com/Juuzoe/bloatrail/main/docs/screenshots/confirm.png)

### Find the individual files

Each row carries its category and its age, because the age answers the question
the size raises: is this still in use? The **…** button on a row opens the file
or shows it in the file manager.

![The Largest files view, a ranked table of file paths with sizes, categories and modification ages](https://raw.githubusercontent.com/Juuzoe/bloatrail/main/docs/screenshots/largest.png)

### See what grew

Every finished scan in the app is recorded in the same history the CLI keeps,
so the **Growth** view and `bloatrail growth` read one record. It shows each
recorded scan with the free space at the time, what grew by category and by
directory, and the projected date under the same rules as the CLI. A scan you
stop early is not recorded.

Build the app with:

```bash
cargo build --release --features gui
```

---

## Installation

The [Install](#install) section above covers the prebuilt binaries. What
follows is everything else.

### Which download do I want?

| You are on | File |
| --- | --- |
| Windows, ordinary PC | `x86_64-pc-windows-msvc.zip` |
| Windows on ARM (Snapdragon, Surface Pro X) | `aarch64-pc-windows-msvc.zip` |
| Mac with Apple silicon (M1 and later) | `aarch64-apple-darwin.tar.gz` |
| Mac with an Intel processor | `x86_64-apple-darwin.tar.gz` |
| Linux, ordinary PC | `x86_64-unknown-linux-musl.tar.gz` |
| Linux on ARM (Raspberry Pi 4 and 5, ARM servers) | `aarch64-unknown-linux-musl.tar.gz` |

Both Linux builds are statically linked against musl, so they run on any
distribution whatever its glibc version, Alpine included, and the install
script picks them. `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`
are published alongside for anyone who would rather link against the system
glibc. Releases before 0.4.0 have no static ARM build; the install script
falls back to the glibc one for those. The Windows and macOS archives carry the
desktop app next to the CLI; the Linux archives do not, for the reason in
[From source](#from-source) below.

macOS quarantines anything downloaded through a browser. The install script is
not affected; for a manual download, clear the flag:

```sh
xattr -dr com.apple.quarantine bloatrail
```

### From source

```bash
git clone https://github.com/Juuzoe/bloatrail
cd bloatrail
cargo build --release                    # the CLI
cargo build --release --features gui     # the CLI and the desktop app
```

The binaries land in `target/release/`. Copy them onto your `PATH`, or install
the CLI with `cargo install --path .`.

The CLI needs Rust 1.85 or newer; the desktop app needs 1.95, because its
window and dialog dependencies ask for it. Both numbers are checked in CI
against the committed lockfile. Nothing else is required: the Docker
integration is optional and skips itself when Docker is absent.

On Linux the desktop app is built from source rather than downloaded, because a
prebuilt binary would need a matching GTK and X11 at runtime and no single
archive can promise that across distributions:

```bash
cargo install bloatrail --locked --features gui
```

---

## Usage

```bash
bloatrail scan                 # where did the space in this directory go?
bloatrail scan ~/Developer     # ...or somewhere else
bloatrail tree ~/Developer     # annotated directory tree
bloatrail clean --dry-run      # what could be removed, and why
bloatrail clean                # review, select, confirm, remove
bloatrail explain ./target     # what is this, exactly?
bloatrail explain ./target --why-not   # ...and would `clean` remove it?
bloatrail largest --files      # biggest files, with categories and ages
bloatrail duplicates           # byte-identical files
bloatrail doctor               # read-only health check
bloatrail diff                 # what changed since the last scan
bloatrail growth               # what grew across every scan, and when the volume runs out
bloatrail config --example     # a starter configuration file
bloatrail completions <shell>  # bash, zsh, fish, powershell or elvish
```

Ctrl+C during a scan stops it cleanly. You keep the totals for everything
reached so far, labelled as partial, and a cancelled scan is never recorded as a
`diff` baseline. A second Ctrl+C aborts.

### Global options

| Option | Meaning |
| --- | --- |
| `-d`, `--depth <N>` | Levels of nesting to display (default `2`) |
| `-n`, `--top <N>` | Rows in ranked output (default `10`) |
| `--min-size <SIZE>` | Hide entries smaller than this in `tree` and `largest`, and use it as a floor for `duplicates`. Never changes the totals |
| `-j`, `--threads <N>` | Worker threads (default: one per core) |
| `-x`, `--exclude <PATTERN>` | Skip matching paths; repeatable |
| `--include-hidden` | Traverse dot-*directories* that are not developer storage. Hidden files are always counted |
| `--follow-symlinks` | Descend into links and Windows junctions |
| `--same-filesystem` | Do not cross filesystem boundaries |
| `--json` | Machine-readable output |
| `--no-color` | Disable colour (`NO_COLOR` is honoured too) |
| `--ascii` | ASCII box drawing instead of Unicode |
| `--no-progress` | Do not draw live scan progress |
| `--config <FILE>` | Use a specific configuration file |

### Per-command options

| Command | Options |
| --- | --- |
| `scan` | `--tree`, `--reclaim`, `--no-record` |
| `tree` | `--max-children <N>` (default 12), `--no-bars` |
| `clean` | `--dry-run`, `--all`, `--safe`, `--select <SPEC>`, `-y`/`--yes`, `--permanent` |
| `explain` | `--why-not` |
| `largest` | `--files`, `--dirs` |
| `duplicates` | `--min-file-size <SIZE>` (default `1MB`) |
| `doctor` | `--no-docker`, `--show-skipped` |
| `diff` | `--stored`, `--no-record` |
| `growth` | `--stored`, `--record` |
| `config` | `--example`, `--path`, `--init` |

### Sizes next to what you can get back

```
$ bloatrail scan C:\Projects --reclaim

Reclaimable storage

  Directory                                             Size   Reclaimable  Confidence
  C:\Projects\backend-api\target                      3.7 GB        3.7 GB        HIGH
  C:\Projects\dashboard\.next                         1.1 GB        1.1 GB        HIGH
  C:\Projects\dashboard\node_modules                  1.0 GB        1.0 GB        HIGH
  C:\Projects\backend-api\.git                        910 MB             —       NEVER
  C:\Projects\ml-pipeline\.venv                       807 MB        807 MB     CERTAIN
  C:\Projects\android-client\build                    467 MB        467 MB        HIGH
  C:\Projects\backend-api\logs                        383 MB         95 MB      MEDIUM
  C:\Projects\android-client\.gradle                  342 MB        342 MB        HIGH
  C:\Projects\dashboard\dist                           40 MB         40 MB      MEDIUM
```

Sorting by size puts `.git` near the top. The second column is what keeps you
from acting on that.

---

## Cleanup safety

`bloatrail clean` follows one order of operations, always:

```
detect → explain → classify → preview → select → confirm → remove
```

```
$ bloatrail clean C:\Projects --dry-run

Potential cleanup

SAFE
✓ [1] Rust build artifacts                     3.7 GB
      C:\Projects\backend-api\target
✓ [2] Next.js build cache                      1.1 GB
      C:\Projects\dashboard\.next
✓ [3] pnpm dependencies                        1.0 GB
      C:\Projects\dashboard\node_modules
✓ [4] Gradle build output                      467 MB
      C:\Projects\android-client\build
✓ [5] Gradle project cache                     342 MB
      C:\Projects\android-client\.gradle
✓ [6] Python bytecode cache                     18 MB
      2 locations
✓ [7] mypy incremental cache                    17 MB
      C:\Projects\ml-pipeline\.mypy_cache

PROBABLY SAFE
✓ [8] Python virtual environment               807 MB
      C:\Projects\ml-pipeline\.venv
✓ [9] JavaScript build output                   40 MB
      C:\Projects\dashboard\dist

REVIEW
! [10] Application logs older than 90 days      95 MB
      C:\Projects\backend-api\logs

DO NOT AUTO DELETE
× Videos                                       2.6 GB
× Git repositories                             910 MB
× Images                                       101 MB
× Documents                                    5.0 MB
× Project source files                         2.6 MB

Potentially recoverable: 7.6 GB
Safe automatic cleanup:  6.6 GB
```

The `logs` directory is 383 MB. Bloatrail offers 95 MB of it, because that is
the part older than the age threshold, and it says so in the group title.

The guarantees behind that flow:

- **The default is always no.** An empty answer, an unrecognised answer, or
  anything other than `y`/`yes` cancels. A `--select` value that fails to parse
  is an error, never a fallback.
- **`--dry-run` performs no filesystem mutation.** This is structural rather
  than a policy check: the executor returns before any mutating call, and the
  test suite asserts that every file survives a dry run of a plan that would
  otherwise delete them.
- **Non-interactive means read-only.** If stdin is not a terminal and you did
  not pass `--yes` with an explicit selection, `clean` downgrades itself to a
  dry run and says so. Piping Bloatrail into something cannot delete your files.
- **Removals go to the trash** (Recycle Bin, Trash, or the freedesktop trash)
  unless you pass the explicitly named `--permanent`.
- **Plans are re-verified at deletion time.** If the `Cargo.toml` beside a
  `target/` disappeared between the preview and the confirmation, the removal is
  abandoned. So is any path that is not absolute, contains `..`, lies outside
  the scanned root, resolves outside it through a symlink, passes through
  `.ssh`/`.gnupg`/`.aws`/`.kube`, or is a filesystem root or home directory.
- **Anything below `High` confidence is searched for secrets first.** A `Review`
  directory holding a `.pem`, `.env`, wallet or database file is refused, with
  the reason printed.
- **Large age-limited folders are cleaned.** The search for secrets covers the
  top three levels of an age-limited folder however many entries they hold. A
  folder removed whole is refused when that search passes 4,096 entries.
- **An age-limited cleanup lists what it keeps.** Each old or unreadable item
  left in place, and each folder it stays out of, appears with its reason.

Bloatrail never removes user documents, source code, `.git` directories,
databases, credentials, SSH keys, unknown files, or arbitrary project folders.

### Classification vocabulary

Three orthogonal questions, three separate types:

| Question | Type | Values |
| --- | --- | --- |
| What is it? | `Category` | `SourceCode`, `Dependency`, `BuildArtifact`, `Cache`, `PackageCache`, `ContainerData`, `GitData`, `VirtualMachine`, `Log`, `Temporary`, `Download`, `Archive`, `Video`, `Image`, `Audio`, `Document`, `Application`, `Game`, `System`, `Unknown` |
| How sure are we? | `Confidence` | `Low`, `Medium`, `High`, `Certain` |
| May it be removed? | `CleanupSafety` | `Safe`, `ProbablySafe`, `Review`, `Dangerous`, `NeverDelete` |

A fourth type, `Reclaim`, answers how much: `All`, `OlderThan { days }`,
`External` (reclaim through the owning tool) or `None`. It lets Bloatrail say
"Downloads: 14.2 GB, 6.3 GB reclaimable" instead of pretending the whole folder
is disposable.

Being certain something is a `.git` directory and refusing to delete it sit
together without tension: confidence and safety are independent by design.

---

## Supported developer ecosystems

| Ecosystem | Recognised by | Detected storage |
| --- | --- | --- |
| **Rust** | `Cargo.toml`, `Cargo.lock` | `target/`, `~/.cargo/registry`, `~/.cargo/git`, `~/.rustup` |
| **JavaScript / TypeScript** | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock(b)`, `nx.json` | `node_modules/`, `.next/`, `.nuxt/`, `.turbo/`, `.nx/`, `.parcel-cache/`, `.svelte-kit/`, `.astro/`, `.angular/`, `.vite/`, `dist/`, `out/`, `coverage/`, `.yarn/`, npm/pnpm/yarn/bun caches |
| **Python** | `pyproject.toml`, `requirements.txt`, `setup.py`, `poetry.lock`, `Pipfile`, `pyvenv.cfg` | `__pycache__/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.tox/`, `.nox/`, `.venv/`, `site-packages/`, `*.egg-info`, pip/uv/Poetry/Conda caches |
| **JVM** | `pom.xml`, `build.gradle(.kts)`, `gradlew` | `target/` (Maven), `build/`, `out/`, `.gradle/`, `~/.m2/repository`, `~/.gradle/caches` |
| **.NET** | `*.csproj`, `*.fsproj`, `*.sln` | `bin/`, `obj/`, `.vs/`, `packages/`, `~/.nuget/packages` |
| **Go** | `go.mod`, `go.sum` | `vendor/`, `bin/`, `~/go/pkg/mod`, `~/.cache/go-build` |
| **C / C++** | `CMakeLists.txt`, `Makefile`, `meson.build`, `configure` | `build/`, `cmake-build-*/`, `CMakeFiles/`, `.ccache/` |
| **Swift / Xcode** | `Package.swift`, `*.xcodeproj`, `Podfile` | `.build/`, `Pods/`, `DerivedData/`, `xcuserdata/`, iOS DeviceSupport, simulators |
| **Zig / Nim** | `build.zig`, `build.zig.zon` | `zig-out/`, `zig-cache/`, `.zig-cache/`, `nimcache/` |
| **Cloudflare Workers** | `wrangler.toml`, `wrangler.json(c)` | `.wrangler/`, held at `ProbablySafe` because it holds local D1 and KV state |
| **Dart / Flutter** | `pubspec.yaml`, `pubspec.lock` | `build/`, `.dart_tool/` |
| **Bazel** | `WORKSPACE`, `WORKSPACE.bazel`, `MODULE.bazel` | `bazel-out/`, `bazel-bin/`, `bazel-testlogs/`, `bazel-<workspace>/` |
| **Others** | `Gemfile`, `composer.json`, `mix.exs`, `*.cabal`, `*.tf` | `vendor/`, `deps/`, `_build/`, `dist-newstyle/`, `.stack-work/`, `.terraform/`, `elm-stuff/` |
| **Unity** | `Assets/` and `ProjectSettings/` together | `Library/`, `Temp/`, `Obj/` |
| **Unreal Engine** | `*.uproject` | `Intermediate/`, `Binaries/`, `DerivedDataCache/`, `Saved/` (review) |
| **IDEs** | | `.idea/`, `.vscode/`, `.vs/`, `.fleet/`, `.zed/`, JetBrains caches, VS Code caches |
| **Version control** | | `.git/`, `.hg/`, `.svn/`, `.jj/`, measured and never offered |
| **Containers** | | Docker Desktop data, `/var/lib/docker`, Podman storage, `overlay2/`, BuildKit cache |

Home-directory locations resolve per platform: `%LOCALAPPDATA%` and `%APPDATA%`
on Windows, `~/Library/...` on macOS, XDG paths on Linux.

Adding an ecosystem means writing one `Detector` and appending it to the
registry in [`src/detectors/mod.rs`](https://github.com/Juuzoe/bloatrail/blob/main/src/detectors/mod.rs). Nothing else in the
codebase changes.

---

## Docker

Bloatrail reports Docker usage and never touches it. It asks the Docker CLI what
it is using and points at the official prune commands:

```
Docker reclaimable storage

  Images             8.4 GB       5.1 GB reclaimable
  Containers         750 MB       600 MB reclaimable
  Volumes            9.2 GB       1.1 GB reclaimable
  Build cache        3.1 GB       3.1 GB reclaimable

  docker image prune -a
  docker builder prune
  docker volume prune
      volumes can hold databases and other state you have no second copy of

Bloatrail never deletes Docker's files directly.
```

Docker missing, stopped, or slower than five seconds to answer all produce the
same result: a note, and every other command carries on. Docker is never a
runtime requirement.

---

## Duplicates

```bash
bloatrail duplicates ~/Downloads
```

The search is staged so that almost nothing gets read:

1. **Group by size.** Different sizes cannot be identical, and size comes free
   from the directory walk.
2. **Discard unique sizes.** This removes most files without reading a byte.
3. **Fold hardlinks.** Paths that share a storage identity are one file under
   several names. They collapse into a single copy without reading anything,
   and only one name per copy is ever hashed.
4. **Partial hash.** BLAKE3 over the first and last 16 KiB of the survivors;
   files under 32 KiB are read in full at this stage, which is what makes the
   next step safe to skip for them.
5. **Full hash.** Only groups that still collide are read end to end.

Hardlinks get folded because counting names overstates what deletion frees.
pnpm links every package from its store into each project's `node_modules`,
and Cargo links final binaries inside `target`, so a developer tree is full of
files with several names and one body. Bloatrail counts bodies:

```
$ bloatrail duplicates C:\Projects --include-hidden

Duplicate files

Group 1 — 18 MB reclaimable
  C:\Projects\.pnpm-store\v3\files\react-dom.js (also named by the 2 hardlinks below — deleting one name frees nothing)
  C:\Projects\admin-panel\node_modules\react-dom\cjs.js (hardlink of the copy above — frees nothing)
  C:\Projects\web-app\node_modules\react-dom\cjs.js (hardlink of the copy above — frees nothing)
  C:\Projects\backups\react-dom-copy.js

4 candidate files compared, 2 read in full, 2 hardlinked paths folded
Bloatrail never deletes duplicates automatically: only you know which copy matters.
```

Four names, two bodies, and the stray copy in `backups` is the only thing
worth deleting. A copy can also have names the search never saw, in an
excluded directory or beyond the scanned root. Bloatrail reads the file's link
count, marks such copies with `more hardlink names than shown`, and leaves
them out of the reclaimable figure, because deleting their listed names frees
nothing.

A reported duplicate is a byte-for-byte match. Copy-on-write clones (macOS
Finder duplicates, `cp --reflink` on Linux) share storage without hardlinks;
Bloatrail cannot see that from metadata and counts them as ordinary copies.
Bloatrail never deletes duplicates: which copy should survive is a judgement
only you can make.

---

## Health check

```
$ bloatrail doctor C:\Projects

BLOATRAIL
Bloatrail Doctor

WARN  4.2 GB of build artifacts can be regenerated
      see `bloatrail clean --dry-run`
WARN  The volume holding this path is 88% full (56.1 GB free)
      run `bloatrail clean --dry-run` to see what can be recovered
WARN  1 file larger than 2.0 GB (2.1 GB in total)
      `bloatrail largest --files` lists them
INFO  Rust storage accounts for 3.7 GB
INFO  Node.js storage accounts for 2.2 GB

Possible recovery: 4.2 GB
```

`doctor` reads and reports. It changes nothing.

---

## Configuration

Optional. Every setting has a defensible default, and command-line flags always
win.

```bash
bloatrail config            # what is in effect right now
bloatrail config --path     # where the file would be read from
bloatrail config --example  # a commented starter file
bloatrail config --init     # write that starter file
```

```toml
# ~/.config/bloatrail/config.toml                       (Linux)
# ~/Library/Application Support/bloatrail/config.toml    (macOS)
# %APPDATA%\bloatrail\config.toml                        (Windows)

exclude = ["/mnt/archive", "~/VMs", "*.iso"]
min_size = "1MB"
threads = 8
follow_symlinks = false
depth = 2
top = 10
stale_days = 90
```

Setting `BLOATRAIL_HOME` overrides both the configuration and scan-history
locations, which is how the test suite stays out of your real state.

---

## JSON output

Every command accepts `--json`. Dedicated types in
[`src/output/json.rs`](https://github.com/Juuzoe/bloatrail/blob/main/src/output/json.rs) define the schema, kept separate from
the internal engine types, and every document carries `schema_version`.

```bash
bloatrail scan --json   | jq '.categories[] | select(.bytes > 1e9)'
bloatrail clean --json  | jq '.groups[] | select(.safety == "safe") | .title'
bloatrail doctor --json | jq '.findings[] | select(.severity == "warn")'
bloatrail growth --json | jq '.volume.full_around'
```

```json
{
  "schema_version": 1,
  "root": "C:\\Projects",
  "totals": { "bytes": 15195025270, "files": 7196, "directories": 146 },
  "categories": [
    { "category": "build_artifact", "label": "Build artifacts", "bytes": 4512402003, "files": 1458 }
  ],
  "tree": {
    "path": "C:\\Projects\\backend-api\\target",
    "bytes": 3980897446,
    "reclaimable": 3980897446,
    "truncated": true,
    "detection": {
      "category": "build_artifact",
      "technology": "Rust",
      "confidence": "high",
      "cleanup": "safe",
      "reason": "Rust build artifacts",
      "regenerated_by": "cargo build"
    }
  }
}
```

---

## Performance

The scanner is a parallel depth-first traversal built on Rayon. Each directory
reads its own entries and hands its subdirectories to the work-stealing pool.
Because the recursion returns aggregated values, directory totals are computed
on the way back up with no second pass and no shared mutable tree.

Three decisions keep it fast and bounded:

- **Collapsed subtrees.** A directory classified as opaque (`node_modules`,
  `target`, `.git`) is measured exactly, and its children are neither retained
  nor classified. On a developer machine that is the difference between a
  hundred thousand retained nodes and a million.
- **Arena-allocated tree.** Nodes store their own name and a parent index;
  paths are reconstructed on demand. A `PathBuf` per node would repeat every
  ancestor's bytes at every level.
- **Allocation-free rejection.** "Largest files" is one shared bounded heap
  behind an atomic threshold, so a file that will not make the list costs one
  relaxed load and no allocation. Classification dispatches on the directory
  name through a hash table, so a directory no rule cares about costs one hash
  lookup. Marker files come from the directory listing that already happened,
  which is why project context costs zero extra syscalls.

Benchmarks live in [`benches/`](https://github.com/Juuzoe/bloatrail/blob/main/benches) and run on Criterion:

```bash
cargo bench --bench scanner          # end-to-end traversal throughput
cargo bench --bench classification   # per-directory classification cost
```

[`docs/BENCHMARKS.md`](https://github.com/Juuzoe/bloatrail/blob/main/docs/BENCHMARKS.md) explains how to record results on
your own hardware. **No performance figures appear in this repository**, because
none have been measured on a machine you could compare against.

### Known limits

- Hard-linked files count once, by device and inode on Unix and by volume
  serial and file index on Windows. Windows exposes a file's link count only
  through an open handle, so scans there open one attribute-only handle per
  file; that is what keeps pnpm stores and Cargo targets from being counted
  once per name.
- `--same-filesystem` uses the device id on Unix. On Windows it compares the
  volume prefix and refuses to traverse reparse points, which gives the same
  practical guarantee without a syscall per directory.
- Sizes and the recoverable figure are apparent sizes. The scan also records
  each file's on-disk allocation, and the `scan` headline shows it next to the
  apparent total (`120 GB (84 GB on disk)`) when the two differ. Sparse files,
  compressed files and cloud placeholders take up less than their length, so
  the report counts them, and `clean` flags its recoverable figure when they
  are among the targets: deleting a sparse Docker or WSL `.vhdx` frees what it
  occupies, not what its length says. On Unix the allocation is `st_blocks`.
  On Windows it comes from `GetCompressedFileSizeW`, queried only for files
  marked sparse or compressed, so cluster slack is not included and every
  other file costs no extra call. Space saved by `compact.exe`
  (WOF compression) is not detected. Sizes come from metadata without reading
  the files, which is why scan speed is reported in files a second: a
  bytes-a-second figure would measure how large the files are, not how fast
  anything ran.
- Traversal stops at 400 levels of nesting. The walk is recursive, so unbounded
  depth means an unbounded stack, and a stack overflow aborts the process
  instead of raising an error. Anything deeper is reported as skipped. No real
  filesystem comes close.
- Bare Git repositories (a `HEAD`/`objects`/`refs` layout not named `.git`) are
  measured as ordinary directories. Recognising them would mean a structural
  check on every directory in the scan, for a classification that would be
  `NeverDelete` either way.

---

## Architecture

```
src/
├── main.rs              CLI entry point: parse, dispatch, report errors
├── bin/gui/             the desktop app (feature `gui`): state, views, palette
├── lib.rs               library root and architecture notes
├── units.rs             ByteSize and human-readable formatting
├── error.rs             domain errors (thiserror); the binary adds anyhow context
├── pattern.rs           the exclusion glob matcher
├── timefmt.rs           minimal date and duration formatting
├── config.rs            defaults < config file < command line
├── history.rs           scan snapshots, `diff`, and the `growth` trajectory
├── docker.rs            Docker CLI integration, with a timeout
├── duplicates.rs        staged duplicate detection
├── doctor.rs            read-only health checks
├── platform/            where things live, disk capacity, protected paths
│   ├── windows.rs       GetDiskFreeSpaceExW, reparse points, volume identity
│   ├── unix.rs          statvfs, symlinks, device ids
│   └── fallback.rs      neutral behaviour elsewhere
├── analysis/            the vocabulary and the rules engine
│   ├── domain.rs        Category, Technology, Confidence, CleanupSafety, Reclaim
│   ├── context.rs       DirContext and the Markers bitset
│   ├── engine.rs        detector registry, dispatch and scoring
│   ├── categorize.rs    file-extension fallback
│   ├── sensitive.rs     keys, credentials, wallets, databases
│   └── reclaim.rs       reclaimability scoring
├── detectors/           one module per ecosystem
├── scanner/             the parallel walk
│   ├── walker.rs        traversal, collapse, hard links, symlink loops
│   ├── tree.rs          the node arena and the bounded top-N heap
│   └── progress.rs      live progress on a dedicated thread
├── cleanup/             planner → safety guard → executor
├── output/              rendering; imported by nothing below it
└── cli/                 one module per subcommand
```

The layering runs one way. Nothing in `scanner`, `analysis` or `cleanup` knows
that a terminal exists, which is what makes the engine testable without
capturing output and usable as a library:

```rust
use bloatrail::{analysis::Classifier, cleanup::CleanupPlan, platform::KnownPaths, scanner};

let classifier = Classifier::with_default_detectors();
let known = KnownPaths::discover();
let result = scanner::scan(&scanner::ScanOptions::new("."), &classifier, &known)?;

let plan = CleanupPlan::from_scan(&result);
println!("recoverable: {}", plan.recoverable());
```

---

## Development

```bash
cargo build --release --features gui
cargo test                                             # unit + integration
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo bench
```

The test suite covers byte formatting, glob matching, category classification,
technology detection, exclusion rules, tree aggregation, duplicate grouping and
configuration merging. The safety rules get the heaviest coverage, including a
test proving a dry run leaves every file in place and one proving a stale plan
cannot delete a directory that stopped looking like build output.

Hard-link counting is covered on Unix and Windows by tests that create real
links. Unix-only behaviour (symlink loops, permission-denied recovery) is
covered by `#[cfg(unix)]` tests that create real links and real unreadable
directories.

The desktop app tests itself. Build it with `--features screenshots`, set
`BLOATRAIL_SHOT_DIR` and `BLOATRAIL_SHOT_SCAN`, and it drives its own UI end to
end, writing a PNG of each view before exiting. The screenshots on this page
were produced that way. The harness sits behind its own feature so the shipped
app carries no PNG encoder.

---

## Contributing

Contributions are welcome. The most valuable ones are new detectors: if
Bloatrail does not recognise something that eats your disk, that is a gap worth
closing.

A new detector is one file:

```rust
pub struct MyToolCache;

static TRIGGERS: &[Trigger] = &[Trigger::Name(".mytool-cache")];

impl Detector for MyToolCache {
    fn id(&self) -> &'static str { "mytool.cache" }
    fn triggers(&self) -> &'static [Trigger] { TRIGGERS }

    fn detect(&self, ctx: &DirContext<'_>) -> Option<Detection> {
        // Demand corroborating context before claiming anything.
        if !ctx.parent_is_project(Markers::PACKAGE_JSON) {
            return None;
        }
        Some(
            Detection::new(Category::Cache, Confidence::High, CleanupSafety::Safe,
                           "MyTool build cache")
                .with_evidence("Regenerated by the next `mytool build`.")
                .regenerated_by("mytool build")
                .collapsed()
        )
    }
}
```

Add it to `detectors::all()`, then write tests covering the positive case and
the case where the same directory name appears without the supporting context.
A detector that fires on a name alone is a bug.

[CONTRIBUTING.md](https://github.com/Juuzoe/bloatrail/blob/main/CONTRIBUTING.md) has the full guide, including the rules for
touching the cleanup safety layer.

---

## License

MIT. See [LICENSE](https://github.com/Juuzoe/bloatrail/blob/main/LICENSE).
