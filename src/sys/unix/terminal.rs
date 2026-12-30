//! The terminal on Linux, macOS and FreeBSD: /dev/tty, with echoing turned off by
//! termios, and back on before a signal ends or stops the program.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsFd, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use nix::{
    errno::Errno,
    sys::{
        select::{FdSet, select},
        termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr},
    },
};
use signal_hook::{
    SigId,
    consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP},
    flag,
    low_level::{emulate_default_handler, pipe, unregister},
};

/// What ends or stops the program at the prompt (Ctrl-C, Ctrl-\, Ctrl-Z,
/// a closed terminal, `kill`): echoing is turned back on first, or the
/// shell that follows wouldn't show what is typed.
const SIGNALS: [i32; 5] = [SIGINT, SIGQUIT, SIGTSTP, SIGHUP, SIGTERM];

pub struct HiddenInput {
    tty: File,
    original: Termios,
    silent: Termios,
    /// Readable once one of `SIGNALS` has come, and which.
    woken: UnixStream,
    came: Vec<(i32, Arc<AtomicBool>)>,
    registered: Vec<SigId>,
}

impl HiddenInput {
    pub fn open(prompt: &str) -> io::Result<HiddenInput> {
        let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        tty.write_all(prompt.as_bytes())?;
        let original = tcgetattr(&tty)?;
        let mut silent = original.clone();
        silent.local_flags.remove(LocalFlags::ECHO);
        // the newline still shows
        silent.local_flags.insert(LocalFlags::ECHONL);
        let (woken, wake) = UnixStream::pair()?;
        woken.set_nonblocking(true)?;
        let mut input = HiddenInput {
            tty,
            original,
            silent,
            woken,
            came: Vec::new(),
            registered: Vec::new(),
        };
        // (what is registered already is taken back when `input` drops)
        for signal in SIGNALS {
            let came = Arc::new(AtomicBool::new(false));
            input.registered.push(flag::register(signal, came.clone())?);
            input.came.push((signal, came));
            let wake = wake.try_clone()?;
            input.registered.push(pipe::register(signal, wake)?);
        }
        tcsetattr(&input.tty, SetArg::TCSAFLUSH, &input.silent)?;
        Ok(input)
    }

    /// A signal came: do what it does without us, with the terminal as it
    /// was. Only after stopping (Ctrl-Z) is there anything left to do:
    /// the prompt goes on.
    fn signaled(&mut self) -> io::Result<()> {
        let mut bytes = [0; 16];
        while self.woken.read(&mut bytes).is_ok_and(|n| n > 0) {}
        tcsetattr(&self.tty, SetArg::TCSAFLUSH, &self.original)?;
        self.deliver();
        tcsetattr(&self.tty, SetArg::TCSAFLUSH, &self.silent)?;
        Ok(())
    }

    /// What the signals that came do without us.
    fn deliver(&self) {
        for (signal, came) in &self.came {
            if came.swap(false, Ordering::SeqCst) {
                let _ = emulate_default_handler(*signal);
            }
        }
    }
}

impl Read for HiddenInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // (select, not poll, which macOS doesn't have for terminals)
            let mut readable = FdSet::new();
            readable.insert(self.tty.as_fd());
            readable.insert(self.woken.as_fd());
            match select(None, &mut readable, None, None, None) {
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
            }
            let signaled = readable.contains(self.woken.as_fd());
            let typed = readable.contains(self.tty.as_fd());
            if signaled {
                self.signaled()?;
            } else if typed {
                return self.tty.read(buf);
            }
        }
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.tty, SetArg::TCSAFLUSH, &self.original);
        // one that came after the last read isn't lost
        self.deliver();
        for id in self.registered.drain(..) {
            unregister(id);
        }
    }
}

/// Terminals here understand escape codes.
pub fn escape_codes() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
