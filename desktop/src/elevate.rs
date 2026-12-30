//! What needs an administrator, whom the system asks: starting Peerlark's
//! service, and letting a user manage networks where the service can't ask
//! by itself (with polkit it can).

use std::{
    io,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

pub enum Task {
    StartService,
    /// Let this user (an ID, as the service gave it) manage networks.
    Allow(String),
}

/// Whether there's a way to ask here.
pub fn can(task: &Task) -> bool {
    match task {
        _ if cfg!(any(windows, target_os = "macos")) => true,
        Task::StartService => std::path::Path::new("/run/systemd/system").exists(),
        Task::Allow(_) => false,
    }
}

/// Blocks until the user has answered, and it's done.
pub fn run(task: &Task) -> io::Result<()> {
    let mut command = command(task)?;
    let output = command.stdin(Stdio::null()).output()?;
    check(&output)
}

fn check(output: &Output) -> io::Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    let error = error.trim();
    Err(io::Error::other(match error.is_empty() {
        true => "it wasn't allowed, or failed",
        false => error,
    }))
}

/// Where the macOS installer puts peerlark (see `macos/package.sh`): it's run as
/// root, and other programs may be able to replace what's in /Applications.
#[cfg(target_os = "macos")]
const INSTALLED: &str = "/Library/Application Support/Peerlark/peerlark";

/// Peerlark's command line program: beside this one, or where it's installed.
fn peerlark() -> io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    if std::path::Path::new(INSTALLED).exists() {
        return Ok(INSTALLED.into());
    }
    let peerlark = std::env::current_exe()?.with_file_name(match cfg!(windows) {
        true => "peerlark.exe",
        false => "peerlark",
    });
    match peerlark.exists() {
        true => Ok(peerlark),
        false => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} is missing", peerlark.display()),
        )),
    }
}

/// The arguments of `peerlark` for a task. The user's ID comes from the
/// service: nothing in it may mean anything to a shell.
fn arguments(task: &Task) -> io::Result<Vec<&str>> {
    match task {
        Task::StartService => Ok(vec!["service", "install"]),
        Task::Allow(user) => {
            let fine = |c: char| c.is_ascii_alphanumeric() || c == '-';
            if user.is_empty() || user.starts_with('-') || !user.chars().all(fine) {
                return Err(io::Error::other("the service gave an invalid user"));
            }
            Ok(vec!["service", "allow", user])
        }
    }
}

#[cfg(target_os = "macos")]
fn command(task: &Task) -> io::Result<Command> {
    let peerlark = peerlark()?;
    let mut command = Command::new("/usr/bin/osascript");
    // the path as an argument, quoted by AppleScript
    command
        .args(["-e", "on run argv", "-e", "set c to \"\""])
        .args(["-e", "repeat with a in argv"])
        .args([
            "-e",
            "set c to c & quoted form of a & \" \"",
            "-e",
            "end repeat",
        ])
        .args(["-e", "do shell script c with administrator privileges"])
        .args(["-e", "end run"])
        .arg(peerlark)
        .args(arguments(task)?);
    Ok(command)
}

#[cfg(windows)]
fn command(task: &Task) -> io::Result<Command> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Windows' own, not one of that name that is found first
    let system = std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("no SystemRoot"))?;
    let powershell = r"System32\WindowsPowerShell\v1.0\powershell.exe";
    let mut command = Command::new(std::path::Path::new(&system).join(powershell));
    // the path in the environment, where nothing in it is code
    let arguments = arguments(task)?.join(" ");
    command
        .env("PEERLARK_EXE", peerlark()?)
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "$ErrorActionPreference = 'Stop'; \
             $p = Start-Process -FilePath $env:PEERLARK_EXE -ArgumentList '{arguments}' \
             -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
        ))
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn command(task: &Task) -> io::Result<Command> {
    match task {
        Task::StartService => {
            let mut command = Command::new("systemctl");
            // it asks through polkit by itself
            command.args(["enable", "--now", "peerlark-service.service"]);
            Ok(command)
        }
        Task::Allow(_) => {
            let arguments = arguments(task)?.join(" ");
            let peerlark = peerlark()?;
            Err(io::Error::other(format!(
                "run sudo {} {arguments}",
                peerlark.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_users() {
        for user in ["1000", "S-1-5-21-1-2-3-1001"] {
            assert!(arguments(&Task::Allow(user.into())).is_ok(), "{user}");
        }
        for user in ["", "a b", "$(id)", "-x", "a';b"] {
            assert!(arguments(&Task::Allow(user.into())).is_err(), "{user}");
        }
    }
}
