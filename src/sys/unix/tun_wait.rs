//! Waiting for packets from several TUN devices at once.

use std::{io, os::fd::AsFd};

use arrayvec::ArrayVec;
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};

/// `sys::tun::wait_readable`, for devices with a descriptor: also those with
/// an error, which reading them tells.
pub fn wait_readable(devices: &[&impl AsFd], events: [&impl AsFd; 2]) -> io::Result<u32> {
    let events = events.iter().map(|e| e.as_fd());
    let mut fds: ArrayVec<PollFd, 34> = devices
        .iter()
        .map(|d| d.as_fd())
        .chain(events)
        .map(|fd| PollFd::new(fd, PollFlags::POLLIN))
        .collect();
    loop {
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => break,
            Err(Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let ready = |fd: &PollFd| fd.revents().is_none_or(|r| !r.is_empty());
    let devices = fds[..devices.len()].iter().enumerate();
    Ok(devices
        .filter(|(_, fd)| ready(fd))
        .fold(0, |bits, (i, _)| bits | 1 << i))
}
