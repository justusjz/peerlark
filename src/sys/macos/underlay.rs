//! Weft's own sockets are bound to the underlying network's interface
//! (`IP_BOUND_IF`) while the default route goes into the TUN device: each
//! interface with a network has a default route of its own on macOS, for
//! the sockets bound to it.

use std::{io, num::NonZeroU32};

use socket2::SockRef;

use crate::sys::underlay::{Kind, Underlay};

pub fn apply(socket: &SockRef, kind: Kind, underlay: Underlay) -> io::Result<()> {
    let index = |interface: Option<u32>| interface.and_then(NonZeroU32::new);
    match kind {
        Kind::V4 => socket.bind_device_by_index_v4(index(underlay.v4)),
        Kind::V6 => socket.bind_device_by_index_v6(index(underlay.v6)),
        // one interface for both: mostly it's the same
        Kind::Dual => match socket.bind_device_by_index_v6(index(underlay.v4.or(underlay.v6))) {
            // bound to an IPv4 address (`listen` with one): an IPv4 socket
            // to the system from then on, which takes only that option
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                socket.bind_device_by_index_v4(index(underlay.v4))
            }
            result => result,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    /// The node's sockets are IPv6 sockets for both families, whatever
    /// `listen` says.
    #[test]
    fn sockets_for_both_families_can_be_bound() {
        let loopback = Underlay {
            v4: Some(1),
            v6: Some(1),
        };
        for address in [
            "[::]:0",
            "[::ffff:0.0.0.0]:0",
            "[::ffff:127.0.0.1]:0",
            "[::1]:0",
        ] {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_only_v6(false).unwrap();
            let address: SocketAddr = address.parse().unwrap();
            socket.bind(&address.into()).unwrap();
            let socket = SockRef::from(&socket);
            apply(&socket, Kind::Dual, loopback).unwrap_or_else(|e| panic!("{address}: {e}"));
            apply(&socket, Kind::Dual, Underlay::default())
                .unwrap_or_else(|e| panic!("{address}, unbound: {e}"));
        }
    }
}
