//! The desktop app: a window for this computer's networks, and an icon in
//! the panel. Both ask Peerlark's service (`weft::desktop`), and may only do
//! what it lets this user do.

// no console window
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
#[cfg(test)]
mod app_tests;
mod backend;
mod dialogs;
mod elevate;
mod format;
mod icon;
mod instance;
mod news;
mod poll;
#[cfg(windows)]
mod setup;
mod theme;
mod tray;
mod widgets;

use std::{process::ExitCode, sync::Arc};

use app::App;
use backend::{Backend, Demo, Service};
use eframe::egui::{IconData, ViewportBuilder};
use instance::{Claim, Role};

/// Also the name of the .desktop file and the icon.
pub const APP_ID: &str = "dev.peerlark.Peerlark";

const USAGE: &str = "\
Usage: peerlark-desktop [--demo] [--tray | <invite> | --invite-stdin]
       peerlark-desktop --quit

  <invite>        Join a network: weft://enroll?... or a join link
  --invite-stdin  The same, with the invite read from standard input
  --tray          Only the icon in the panel, and notifications
  --quit          End the window and the icon that run
  --demo          Imitate Peerlark's service, with a few networks";

/// As long as an invite over the socket may be (see `instance::listen`).
const LONGEST_INVITE: u64 = 16 << 10;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("peerlark-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
enum Start {
    /// A step of the Windows installer.
    Setup(String),
    Quit,
    Version,
    Help,
    App {
        demo: bool,
        only_tray: bool,
        invite: Invite,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum Invite {
    None,
    Given(String),
    Stdin,
}

/// Links are opened with the link as the one argument, which is whatever a
/// web page wants it to be: so the invite is the last argument, nothing in
/// or after it is an option, and the installer's `--setup` is only the first.
fn arguments(args: impl IntoIterator<Item = std::ffi::OsString>) -> Result<Start, String> {
    let args: Result<Vec<String>, _> = args.into_iter().map(|a| a.into_string()).collect();
    let args = args.map_err(|_| USAGE)?;
    if args.first().is_some_and(|a| a == "--setup") {
        return match (cfg!(windows), &args[1..]) {
            (true, [what]) => Ok(Start::Setup(what.clone())),
            _ => Err(USAGE.into()),
        };
    }
    let (mut demo, mut only_tray, mut invite) = (false, false, Invite::None);
    for arg in args {
        if invite != Invite::None {
            return Err(USAGE.into());
        }
        match arg.as_str() {
            "--demo" => demo = true,
            "--tray" => only_tray = true,
            "--invite-stdin" => invite = Invite::Stdin,
            "--quit" => return Ok(Start::Quit),
            "--version" => return Ok(Start::Version),
            "--help" | "-h" => return Ok(Start::Help),
            _ if arg.starts_with('-') => return Err(USAGE.into()),
            _ => invite = Invite::Given(arg),
        }
    }
    Ok(Start::App {
        demo,
        only_tray,
        invite,
    })
}

/// The arguments of a process are for every user of the computer to read,
/// as long as it runs, and an invite lets whoever has it join: so the window
/// that stays is another process, which gets the invite through a pipe, and
/// this one ends. Whether that worked: if not, a window here is better than
/// none.
#[cfg(unix)]
fn hand_on(demo: bool, invite: &str) -> bool {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    // nothing of ours is claimed yet: if another start is faster than the
    // new process, that one tells it, as any later start does
    if matches!(instance::tell(Role::Window, invite), Ok(true)) {
        return true;
    }
    let Ok(program) = std::env::current_exe() else {
        return false;
    };
    let mut command = Command::new(program);
    if demo {
        command.arg("--demo");
    }
    command.arg("--invite-stdin").stdin(Stdio::piped());
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let Some(mut pipe) = child.stdin.take() else {
        return false;
    };
    let line = format!("{}\n", invite.replace('\n', " "));
    pipe.write_all(line.as_bytes()).is_ok()
}

fn from_stdin() -> Option<String> {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let stdin = std::io::stdin().lock();
    stdin.take(LONGEST_INVITE).read_line(&mut line).ok()?;
    Some(line.trim().to_owned()).filter(|invite| !invite.is_empty())
}

fn run() -> Result<(), String> {
    let (demo, only_tray, invite) = match arguments(std::env::args_os().skip(1))? {
        #[cfg(windows)]
        Start::Setup(what) => return setup::run(&what),
        #[cfg(not(windows))]
        Start::Setup(_) => return Err(USAGE.into()),
        Start::Quit => {
            instance::quit();
            return Ok(());
        }
        Start::Version => {
            println!("peerlark-desktop {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Start::Help => {
            println!("{USAGE}");
            return Ok(());
        }
        Start::App {
            demo,
            only_tray,
            invite,
        } => (demo, only_tray, invite),
    };
    let invite = match invite {
        Invite::None => None,
        Invite::Stdin => from_stdin(),
        Invite::Given(invite) => {
            #[cfg(unix)]
            if !only_tray && !invite.is_empty() && hand_on(demo, &invite) {
                return Ok(());
            }
            Some(invite)
        }
    };
    let backend: Arc<dyn Backend> = match demo {
        true => Arc::new(Demo::new(true)),
        false => Arc::new(Service),
    };
    if only_tray {
        return tray::run(backend, !demo);
    }
    let message = invite.clone().unwrap_or_default();
    let listener = match instance::claim(Role::Window, &message) {
        Ok(Claim::Told) => return Ok(()),
        Ok(Claim::First(listener)) => Some(listener),
        Err(e) => {
            // a second window is better than none
            eprintln!("peerlark-desktop: {e}");
            None
        }
    };
    if !demo {
        // if there's none yet
        tray::start(&["--tray"]);
    }
    const ICON: u32 = 128;
    let window = ViewportBuilder::default()
        .with_title("Peerlark")
        .with_app_id(APP_ID)
        .with_inner_size([940.0, 720.0])
        .with_min_inner_size([640.0, 420.0])
        .with_icon(IconData {
            rgba: icon::draw(ICON, true),
            width: ICON,
            height: ICON,
        });
    let options = eframe::NativeOptions {
        viewport: window,
        #[cfg(windows)]
        wgpu_options: direct3d(),
        ..eframe::NativeOptions::default()
    };
    let ran = eframe::run_native(
        APP_ID,
        options,
        Box::new(move |cc| {
            let app = App::new(&cc.egui_ctx, backend, invite);
            if let Some(listener) = listener {
                let inbox = app.inbox();
                instance::listen(Role::Window, listener, move |invite| {
                    inbox.raise(Some(invite).filter(|i| !i.is_empty()));
                });
            }
            Ok(Box::new(app))
        }),
    );
    instance::release(Role::Window);
    ran.map_err(|e| e.to_string())
}

/// Direct3D 12, on the graphics card that needs less power, if there's one,
/// and with the shader compiler that is part of Windows.
#[cfg(windows)]
fn direct3d() -> eframe::egui_wgpu::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup
        .instance_descriptor
        .backend_options
        .dx12
        .shader_compiler = wgpu::Dx12Compiler::Fxc;
    setup.power_preference = wgpu::PowerPreference::LowPower;
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..WgpuConfiguration::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(args: &[&str]) -> Result<Start, String> {
        arguments(args.iter().map(Into::into))
    }

    fn app(demo: bool, only_tray: bool, invite: Invite) -> Result<Start, String> {
        Ok(Start::App {
            demo,
            only_tray,
            invite,
        })
    }

    #[test]
    fn reads_what_starts_it() {
        let link = "peerlark://enroll?server=https://example.net";
        assert_eq!(start(&[]), app(false, false, Invite::None));
        assert_eq!(start(&["--demo", "--tray"]), app(true, true, Invite::None));
        assert_eq!(
            start(&[link]),
            app(false, false, Invite::Given(link.into()))
        );
        let given = Invite::Given("nonsense".into());
        assert_eq!(start(&["--demo", "nonsense"]), app(true, false, given));
        let stdin = app(true, false, Invite::Stdin);
        assert_eq!(start(&["--demo", "--invite-stdin"]), stdin);
        assert_eq!(start(&["--demo", "--quit"]), Ok(Start::Quit));
        assert!(start(&["--no-such"]).is_err());
    }

    /// What a link could add to the command line it's opened with.
    #[test]
    fn nothing_follows_an_invite() {
        let link = "peerlark://enroll?server=https://example.net";
        for more in [
            &["--quit"][..],
            &["--demo"],
            &["--tray"],
            &["--invite-stdin"],
            &["--setup", "close-apps"],
            &["weft://enroll?server=https://example.org"],
        ] {
            let args = [&[link], more].concat();
            assert!(start(&args).is_err(), "{more:?}");
        }
        assert!(start(&["--invite-stdin", "--quit"]).is_err());
        assert!(start(&["--demo", "--setup", "close-apps"]).is_err());
        assert!(start(&["--setup", "close-apps", "more"]).is_err());
        assert!(start(&["--setup"]).is_err());
        let setup = start(&["--setup", "close-apps"]);
        match cfg!(windows) {
            true => assert_eq!(setup, Ok(Start::Setup("close-apps".into()))),
            false => assert!(setup.is_err()),
        }
    }
}
