//! Which releases the install scripts expect to carry signed provenance.
//!
//! Each test cuts the version check out of the real script and runs it in that
//! script's own shell, so a change to either script is tested as shipped and
//! nothing is downloaded or installed.

use std::io::{ErrorKind, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Release tags, and whether the scripts must check provenance for them.
const CASES: &[(&str, bool)] = &[
    ("v0.3.0", false),
    ("v0.4.0", false),
    ("0.4.9", false),
    ("v0.4.9", false),
    ("0.5.0", true),
    ("v0.5.0", true),
    ("0.5.1", true),
    ("v0.5.1", true),
    ("v0.10.0", true),
    ("1.0.0", true),
    ("v1.0.0", true),
    // A tag that cannot be read as a version never relaxes the check.
    ("nightly", true),
];

fn script(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    // A Windows checkout may have CRLF endings, which sh does not accept.
    std::fs::read_to_string(path).unwrap().replace('\r', "")
}

/// The part of `source` from `start` through the first `end` after it.
fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).expect("start of the version check");
    let rest = &source[from..];
    let len = rest.find(end).expect("end of the version check") + end.len();
    &rest[..len]
}

/// Runs a shell with `code` on stdin, or returns `None` if it is not installed.
fn run(shell: &str, args: &[&str], code: &str) -> Option<Output> {
    let spawned = Command::new(shell)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) if error.kind() == ErrorKind::NotFound => return None,
        Err(error) => panic!("could not start {shell}: {error}"),
    };
    let mut stdin = child.stdin.take().unwrap();
    // The exit status and output are checked below; a shell that exits before
    // reading its input should report its own error rather than a broken pipe.
    let _ = stdin.write_all(code.as_bytes());
    drop(stdin);
    Some(child.wait_with_output().unwrap())
}

fn assert_cases(shell: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{shell} failed: {stderr}");

    let actual: Vec<&str> = stdout.lines().collect();
    let expected: Vec<String> = CASES
        .iter()
        .map(|(tag, signed)| format!("{tag} {}", if *signed { "signed" } else { "unsigned" }))
        .collect();
    assert_eq!(actual, expected, "{shell}: {stderr}");
    println!("{shell}:\n{stdout}");
}

#[test]
fn install_sh_expects_provenance_from_0_5_0_on() {
    let source = script("install.sh");
    let mut code = String::from("set -eu\n");
    code.push_str(section(&source, "publishes_provenance() {", "\n}\n"));
    for (tag, _) in CASES {
        code.push_str(&format!(
            "if publishes_provenance {tag}; then r=signed; else r=unsigned; fi\necho {tag} $r\n"
        ));
    }

    match run("sh", &["-s"], &code) {
        Some(output) => assert_cases("sh", &output),
        // Windows has sh only where Git or similar provides it.
        None if cfg!(windows) => println!("sh is not installed; skipped"),
        None => panic!("sh is not installed"),
    }
}

#[test]
fn install_ps1_expects_provenance_from_0_5_0_on() {
    let source = script("install.ps1");
    let gate = section(&source, "$plain = ", "\n        }\n");
    let tags: Vec<String> = CASES.iter().map(|(tag, _)| format!("'{tag}'")).collect();
    let code = format!(
        "Set-StrictMode -Version Latest\n\
         $ErrorActionPreference = 'Stop'\n\
         foreach ($Version in @({})) {{\n\
         {gate}\n\
         if ($hasProvenance) {{ $Version + ' signed' }} else {{ $Version + ' unsigned' }}\n\
         }}\n",
        tags.join(", ")
    );

    // Windows PowerShell 5.1 is part of Windows; PowerShell 7 is optional.
    let mut ran = false;
    for shell in ["powershell", "pwsh"] {
        let args = ["-NoProfile", "-NonInteractive", "-Command", &code];
        if let Some(output) = run(shell, &args, "") {
            assert_cases(shell, &output);
            ran = true;
        }
    }
    if !ran {
        if cfg!(windows) {
            panic!("PowerShell is not installed");
        }
        println!("PowerShell is not installed; skipped");
    }
}
