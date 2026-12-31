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
        Kind::Dual => {
            let interface = index(underlay.v4.or(underlay.v6));
            match socket.bind_device_by_index_v6(interface) {
                // bound to an IPv4 address (`listen` with one): the system
                // takes neither family's option for it anymore. Nothing is
                // lost while it should be bound to none: it never was (and
                // with such a `listen`, there is no default route to bind
                // it for: `Config::check_default_route`)
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) && interface.is_none() => Ok(()),
                result => result,
            }
        }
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
    fn sockets_for_both_families() {
        let loopback = Underlay {
            v4: Some(1),
            v6: Some(1),
        };
        let bound = |address: &str| {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_only_v6(false).unwrap();
            let address: SocketAddr = address.parse().unwrap();
            socket.bind(&address.into()).unwrap();
            socket
        };
        for address in ["[::]:0", "[::1]:0"] {
            let socket = bound(address);
            let socket = SockRef::from(&socket);
            apply(&socket, Kind::Dual, loopback).unwrap();
            apply(&socket, Kind::Dual, Underlay::default()).unwrap();
        }
        // not once bound to an IPv4 address: if this starts to work, a full
        // tunnel can be allowed with such a `listen`
        for address in ["[::ffff:0.0.0.0]:0", "[::ffff:127.0.0.1]:0"] {
            let socket = bound(address);
            let socket = SockRef::from(&socket);
            apply(&socket, Kind::Dual, Underlay::default()).unwrap();
            assert!(apply(&socket, Kind::Dual, loopback).is_err());
        }
    }
}
