//! Handing a path to the platform: opening it, or showing it in the file
//! manager.

use std::io;
use std::path::Path;
use std::process::Command;

/// What to do with a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Open it with the system's default application.
    Open,
    /// Show it in the file manager: a folder is opened, and a file is shown in
    /// the folder that holds it.
    Reveal,
}

/// The command that carries out `action` on `path`.
///
/// Fails when the path is gone, which the launcher itself would not report:
/// Explorer opens another folder for a missing path.
pub fn command(action: Action, path: &Path) -> io::Result<Command> {
    let metadata = std::fs::metadata(path)?;
    Ok(match action {
        Action::Reveal if !metadata.is_dir() => reveal_file(path),
        Action::Open | Action::Reveal => open(path),
    })
}

/// Explorer splits an unquoted argument at commas, so the path is quoted by
/// hand. Windows file names cannot contain a quote.
#[cfg(windows)]
fn explorer(switch: &str, path: &Path) -> Command {
    use std::os::windows::process::CommandExt;

    let mut argument = std::ffi::OsString::from(switch);
    argument.push("\"");
    argument.push(path);
    argument.push("\"");
    let mut command = Command::new("explorer");
    command.raw_arg(argument);
    command
}

#[cfg(windows)]
fn open(path: &Path) -> Command {
    explorer("", path)
}

#[cfg(windows)]
fn reveal_file(path: &Path) -> Command {
    explorer("/select,", path)
}

#[cfg(target_os = "macos")]
fn open(path: &Path) -> Command {
    let mut command = Command::new("open");
    command.arg(path);
    command
}

#[cfg(target_os = "macos")]
fn reveal_file(path: &Path) -> Command {
    let mut command = Command::new("open");
    command.arg("-R").arg(path);
    command
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open(path: &Path) -> Command {
    let mut command = Command::new("xdg-open");
    command.arg(path);
    command
}

/// `xdg-open` cannot select a file, so this opens the folder that holds it.
#[cfg(all(unix, not(target_os = "macos")))]
fn reveal_file(path: &Path) -> Command {
    open(path.parent().unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn arguments(command: &Command) -> Vec<OsString> {
        command.get_args().map(OsString::from).collect()
    }

    #[test]
    fn a_missing_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone.bin");
        for action in [Action::Open, Action::Reveal] {
            let error = command(action, &gone).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }

    #[test]
    fn a_folder_is_opened_by_either_action() {
        let dir = tempfile::tempdir().unwrap();
        let open = command(Action::Open, dir.path()).unwrap();
        let reveal = command(Action::Reveal, dir.path()).unwrap();
        assert_eq!(arguments(&open), arguments(&reveal));
    }

    #[test]
    fn revealing_a_file_does_not_open_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a, b.txt");
        std::fs::write(&file, "x").unwrap();
        let open = command(Action::Open, &file).unwrap();
        let reveal = command(Action::Reveal, &file).unwrap();
        assert_ne!(arguments(&open), arguments(&reveal));
    }
}
