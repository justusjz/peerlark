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
Usage: peerlark-desktop [--demo] [--tray | <invite>]
       peerlark-desktop --quit

  <invite>  Join a network: weft://enroll?... or a join link
  --tray    Only the icon in the panel, and notifications
  --quit    End the window and the icon that run
  --demo    Imitate Peerlark's service, with a few networks";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("peerlark-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    // the installer's
    #[cfg(windows)]
    if let Some(what) = std::env::args().skip_while(|a| a != "--setup").nth(1) {
        return setup::run(&what);
    }
    let (mut demo, mut only_tray, mut invite) = (false, false, None);
    for arg in std::env::args_os().skip(1) {
        let arg = arg.into_string().map_err(|_| USAGE)?;
        match arg.as_str() {
            "--demo" => demo = true,
            "--tray" => only_tray = true,
            "--quit" => {
                instance::quit();
                return Ok(());
            }
            "--version" => {
                println!("peerlark-desktop {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if arg.starts_with('-') || invite.is_some() => return Err(USAGE.into()),
            _ => invite = Some(arg),
        }
    }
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
