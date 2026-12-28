//! What the Windows installer needs done as SYSTEM. It starts programs with
//! their windows, and console programs have one, even then: this one has
//! none, and runs them without.

use std::{
    io,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn run(what: &str) -> Result<(), String> {
    let app = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = match what {
        "install-service" | "uninstall-service" => {
            let mut command = Command::new(app.with_file_name("peerlark.exe"));
            command.args(["service", what.trim_end_matches("-service")]);
            command
        }
        // the window and the icon of every user, but not this one
        "close-apps" => {
            let name = app.file_name().ok_or("no name")?;
            let system = std::env::var_os("SystemRoot").ok_or("no SystemRoot")?;
            let taskkill = std::path::Path::new(&system).join(r"System32\taskkill.exe");
            let mut command = Command::new(taskkill);
            command.args(["/F", "/FI"]);
            command.arg(format!("PID ne {}", std::process::id()));
            command.arg("/IM").arg(name);
            command
        }
        _ => return Err(format!("no such step: {what}")),
    };
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(io::Error::other(status.to_string())),
        Err(e) => Err(e),
    }
    .map_err(|e| format!("{what}: {e}"))
}
