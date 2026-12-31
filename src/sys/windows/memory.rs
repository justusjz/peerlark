//! Keeping secrets out of crash dumps and swap on Windows: no dumps, but
//! no locking yet. There is no equivalent of locking all memory; `VirtualLock` only locks
//! the regions it's given, and much key material lives on heaps we don't
//! control. Running a node therefore requires `lock_memory = false` here.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};

pub const LOCK_HINT: &str = "Locking memory isn't supported on Windows yet.";

pub const SWAP_ADVICE: &str = "Use a machine without a page file (or with an encrypted disk), \
                               especially for the CA.";

/// No report of a crash to Windows Error Reporting, which is what writes
/// dumps of a process's memory (to the user's `CrashDumps`, where an
/// administrator set that up, or to be sent to Microsoft).
pub fn no_dumps() -> io::Result<()> {
    // SAFETY: no pointers; what the mode was doesn't matter
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    Ok(())
}

pub fn lock_all() -> Result<(), &'static str> {
    Err("not supported on Windows yet")
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Command};

    use super::*;

    // TEMPORARY: whether a crash leaves a dump, with and without `no_dumps`
    #[test]
    fn dump_child() {
        let Some(mode) = std::env::var_os("WEFT_DUMP_PROBE") else {
            return;
        };
        if mode == "quiet" {
            no_dumps().unwrap();
        }
        // SAFETY: none: this is the crash
        unsafe { std::ptr::null_mut::<u8>().write_volatile(1) };
    }

    #[test]
    #[ignore = "TEMPORARY probe, needs an administrator"]
    fn dump_probe() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let key =
            format!(r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\{name}");
        let mut report = String::new();
        for mode in ["loud", "quiet"] {
            let dir = std::env::temp_dir().join(format!("weft-dumps-{mode}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let folder = dir.to_str().unwrap();
            for (value, kind, data) in [
                ("DumpFolder", "REG_EXPAND_SZ", folder),
                ("DumpType", "REG_DWORD", "2"),
            ] {
                let done = Command::new("reg")
                    .args(["add", &key, "/v", value, "/t", kind, "/d", data, "/f"])
                    .output()
                    .unwrap();
                assert!(done.status.success(), "{done:?}");
            }
            let status = Command::new(&exe)
                .args([
                    "--exact",
                    "sys::windows::memory::tests::dump_child",
                    "--nocapture",
                ])
                .env("WEFT_DUMP_PROBE", mode)
                .status()
                .unwrap();
            std::thread::sleep(std::time::Duration::from_secs(20));
            let dumps: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            report.push_str(&format!("PROBE {mode}: {status:?} dumps={dumps:?}\n"));
        }
        let _ = Command::new("reg").args(["delete", &key, "/f"]).output();
        panic!("\n{report}");
    }
}
