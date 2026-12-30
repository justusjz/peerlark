//! The service's socket on Linux, macOS and FreeBSD: open to all users, in a
//! directory of its own that only root can write to, so that nobody else
//! can put a socket there.

use std::{
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    time::Duration,
};

use nix::unistd::{Uid, geteuid};

use super::api::peer_uid;
use crate::sys::service::User;

#[cfg(target_os = "linux")]
pub const DEFAULT: &str = "/run/weft-service/service.sock";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub const DEFAULT: &str = "/var/run/weft-service/service.sock";

pub struct Listener(UnixListener);

pub struct Stream(std::os::unix::net::UnixStream);

impl Listener {
    pub fn bind(name: &str) -> io::Result<Listener> {
        let path = Path::new(name);
        let with_path = |e: io::Error| io::Error::new(e.kind(), format!("{name}: {e}"));
        if let Some(dir) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .map_err(with_path)?;
            let meta = fs::symlink_metadata(dir).map_err(with_path)?;
            let owner = meta.uid() == 0 || meta.uid() == geteuid().as_raw();
            if !meta.is_dir() || !owner || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}, the directory of the service's socket, must be a directory that \
                         only root can write to",
                        dir.display()
                    ),
                ));
            }
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if std::os::unix::net::UnixStream::connect(path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{name}: the service is running already"),
                    ));
                }
                // left behind
                fs::remove_file(path).map_err(with_path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{name} exists, and isn't a socket"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(with_path(e)),
        }
        let listener = UnixListener::bind(path).map_err(with_path)?;
        // whoever connects: what they may do is decided per request
        fs::set_permissions(path, fs::Permissions::from_mode(0o666)).map_err(with_path)?;
        Ok(Listener(listener))
    }

    pub fn accept(&self) -> io::Result<(Stream, Option<User>)> {
        let (stream, _) = self.0.accept()?;
        let stream = Stream(stream);
        let user = stream.user()?;
        Ok((stream, Some(user)))
    }
}

/// The console's owner is who is logged in at the screen.
#[cfg(target_os = "macos")]
fn present(uid: u32) -> bool {
    uid != 0 && fs::metadata("/dev/console").is_ok_and(|m| m.uid() == uid)
}

#[cfg(not(target_os = "macos"))]
fn present(_uid: u32) -> bool {
    false
}

/// The process that connected, by its ID and start time. The ID may be
/// another process's by the time its start time is read, if the client has
/// ended: so the kernel is asked for a handle to the process itself (Linux
/// 6.5), which says, after the start time was read, whether the client
/// still lives. Until it ends and is waited for, nothing else has its ID.
#[cfg(target_os = "linux")]
fn peer_pid(stream: &std::os::unix::net::UnixStream) -> Option<crate::sys::service::Process> {
    use std::os::fd::AsFd;

    use nix::{
        errno::Errno,
        poll::{PollFd, PollFlags, PollTimeout, poll},
        sys::socket::{
            getsockopt,
            sockopt::{PeerCredentials, PeerPidfd},
        },
    };
    let pid = getsockopt(stream, PeerCredentials).ok()?.pid();
    let pid = u32::try_from(pid).ok().filter(|&pid| pid != 0)?;
    let handle = match getsockopt(stream, PeerPidfd) {
        Ok(handle) => Some(handle),
        // an older kernel: the start time alone, as good as it gets there
        Err(Errno::ENOPROTOOPT) => None,
        // gone already, and waited for
        Err(_) => return None,
    };
    // gone already: nobody polkit could say anything about
    let process = crate::sys::service::Process::now(pid).ok()?;
    if let Some(handle) = &handle {
        // readable once the process has ended
        let mut fds = [PollFd::new(handle.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut fds, PollTimeout::ZERO) {
                Ok(0) => break,
                Err(Errno::EINTR) => {}
                // ended, perhaps before the start time was read: it may be
                // another's
                Ok(_) | Err(_) => return None,
            }
        }
    }
    Some(process)
}

#[cfg(not(target_os = "linux"))]
fn peer_pid(_stream: &std::os::unix::net::UnixStream) -> Option<crate::sys::service::Process> {
    None
}

pub fn connect(name: &str) -> io::Result<Stream> {
    let stream = std::os::unix::net::UnixStream::connect(name)?;
    let uid = peer_uid(&stream)?;
    // (in tests, a service of our own)
    if uid != 0 && uid != geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{name}: not Peerlark's service: another user (ID {uid}) listens there"),
        ));
    }
    Ok(Stream(stream))
}

impl Stream {
    /// Whose connection it is before a request is read, where `accept`
    /// can't tell (Windows): here it always can.
    pub fn early_id(&self) -> io::Result<Option<String>> {
        Ok(None)
    }

    pub fn user(&self) -> io::Result<User> {
        let uid = peer_uid(&self.0)?;
        Ok(User {
            id: uid.to_string(),
            admin: uid == 0 || uid == geteuid().as_raw(),
            present: present(uid),
            pid: peer_pid(&self.0),
        })
    }

    /// How long a read or write may take.
    pub fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.0.set_read_timeout(Some(timeout))?;
        self.0.set_write_timeout(Some(timeout))
    }
}

impl io::Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl io::Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn user_id(name: &str) -> io::Result<String> {
    let found = match name.parse::<u32>() {
        Ok(uid) => nix::unistd::User::from_uid(Uid::from_raw(uid))?,
        Err(_) => nix::unistd::User::from_name(name)?,
    };
    found.map(|u| u.uid.to_string()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("there's no user {name:?} on this computer"),
        )
    })
}

pub fn user_name(id: &str) -> Option<String> {
    let uid = Uid::from_raw(id.parse().ok()?);
    Some(nix::unistd::User::from_uid(uid).ok()??.name)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::sys::service::Process;

    /// The other end of a socket of our own is this process; one whose
    /// other end has ended is nobody's.
    #[test]
    fn peer_is_the_process_that_connected() {
        let (a, b) = UnixStream::pair().unwrap();
        let own = Process::now(std::process::id()).unwrap();
        assert_eq!(peer_pid(&a), Some(own));
        assert_eq!(peer_pid(&b), Some(own));
        let user = Stream(a).user().unwrap();
        assert_eq!(user.id, geteuid().as_raw().to_string());
        assert_eq!(user.pid, Some(own));

        // another process, which connects and then ends (with python3,
        // where there is one: skipped without)
        let dir = std::env::temp_dir().join(format!("peerlark-peer-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let script = format!(
            "exec python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); \
             s.connect(sys.argv[1]); sys.stdin.read()' {}",
            path.display()
        );
        let child = std::process::Command::new("sh")
            .args(["-c", &script])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Ok(mut child) = child {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let accepted = loop {
                match listener.accept() {
                    Ok((stream, _)) => break Some(stream),
                    Err(_) if std::time::Instant::now() < deadline => {
                        if child.try_wait().unwrap().is_some() {
                            break None;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break None,
                }
            };
            if let Some(stream) = accepted {
                let theirs = Process::now(child.id()).unwrap();
                assert_eq!(peer_pid(&stream), Some(theirs));
                // ended and waited for: its ID is free for others
                drop(child.stdin.take());
                child.wait().unwrap();
                assert_eq!(peer_pid(&stream), None);
            } else {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
