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
        Kind::Dual => socket.bind_device_by_index_v6(index(underlay.v4.or(underlay.v6))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener, UdpSocket};

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    // TEMPORARY: which sockets take which option
    #[test]
    fn probe() {
        let lo = NonZeroU32::new(1);
        let mut report = String::new();
        let mut note = |name: &str, socket: &Socket| {
            let s = SockRef::from(socket);
            report.push_str(&format!(
                "PROBE {name}: only_v6={:?} v4(0)={:?} v4(lo)={:?} v6(0)={:?} v6(lo)={:?}\n",
                s.only_v6().ok(),
                s.bind_device_by_index_v4(None).err().map(|e| e.to_string()),
                s.bind_device_by_index_v4(lo).err().map(|e| e.to_string()),
                s.bind_device_by_index_v6(None).err().map(|e| e.to_string()),
                s.bind_device_by_index_v6(lo).err().map(|e| e.to_string()),
            ));
        };
        note("udp4 bound", &UdpSocket::bind("0.0.0.0:0").unwrap().into());
        note("udp6 bound", &UdpSocket::bind("[::]:0").unwrap().into());
        let only = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        only.set_only_v6(true).unwrap();
        only.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        note("udp6 only", &only);
        let dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        dual.set_only_v6(false).unwrap();
        dual.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        note("udp6 dual", &dual);
        note(
            "udp4 unbound",
            &Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap(),
        );
        note(
            "udp6 unbound",
            &Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap(),
        );
        note(
            "tcp4 unbound",
            &Socket::new(Domain::IPV4, Type::STREAM, None).unwrap(),
        );
        note(
            "tcp6 unbound",
            &Socket::new(Domain::IPV6, Type::STREAM, None).unwrap(),
        );
        note(
            "tcp4 listener",
            &TcpListener::bind("127.0.0.1:0").unwrap().into(),
        );
        note(
            "tcp6 listener",
            &TcpListener::bind("[::]:0").unwrap().into(),
        );
        let clone = UdpSocket::bind("[::]:0").unwrap().try_clone().unwrap();
        note("udp6 clone", &clone.into());
        panic!("\n{report}");
    }
}
