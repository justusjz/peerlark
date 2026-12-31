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
