//! Weft's own proxy for the networks a gateway serves (`gateway_proxy`):
//! instead of the TUN device and the system's forwarding (and masquerading),
//! the proxy ends the peers' connections itself and opens its own to the
//! hosts in the served networks, as any application on the gateway would.
//! Their answers come from the gateway's address, so the hosts need no
//! route back, and the system needs no forwarding.
//!
//! - TCP: a small IP stack (smoltcp) takes every connection, to whatever
//!   address in a served network (`any_ip`), and its data goes to and from
//!   a connection of our own (`tcp`).
//! - UDP: a socket of our own per flow, connected to the destination.
//! - ICMP echo (pings): an ICMP datagram socket per flow (`ping`), which
//!   needs the gateway's group in `net.ipv4.ping_group_range` (as Docker
//!   sets it, for all groups; for IPv6 too).
//!
//! The receive path hands the proxy what passed the firewall (see
//! `dataplane::gateway`), and the proxy's answers go into the send path
//! like packets from TUN (`Injector`): the firewall's connection tracking
//! lets them back.
//!
//! Sockets only go to the served networks, and never to the machine itself
//! or its link (see `open`).
//!
//! On Android, the app also says which of the system's networks has a host
//! (see `Networks`).

mod packet;
mod tcp;
mod udp;

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crossbeam_channel::Receiver;

use crate::{
    dataplane::{
        addressing::{Addressing, Own},
        gateway::QUEUE,
        resolver::Injector,
        stream::Doorbell,
    },
    sys::stream::{PollEntry, entry, wait},
    util::{
        prefix::{Prefix, PrefixSet},
        stop::Stop,
    },
};

use crate::node::resolver::{IPV4, IPV6, stack::allow_fragments};
use packet::Parsed;

/// The kinds of sockets the proxy opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Connecting (non-blocking).
    Tcp,
    /// Connected.
    Udp,
    /// An ICMP datagram socket, connected: for pings.
    Ping,
}

/// The smallest MTU IPv6 allows.
const IPV6_MIN_MTU: u16 = 1280;

/// The most sockets the proxy holds at once.
pub const MAX_SOCKETS: usize = tcp::MAX_CONNECTIONS + udp::MAX_FLOWS;

/// How the proxies get their sockets: `open`, for the networks served now.
type Open<'a> = &'a dyn Fn(Kind, SocketAddr) -> io::Result<OwnedFd>;

/// Binds a socket to one of the system's networks, by its handle.
pub type BindSocket = fn(BorrowedFd<'_>, u64) -> io::Result<()>;

/// The local networks the system is in, as whoever runs the node knows
/// them: prefixes with the handle of the network they're in. Android sends
/// what isn't bound through its default network, which is mobile data while
/// the Wi-Fi has no Internet access: hosts in the Wi-Fi's network would be
/// out of reach. Other addresses, and all of them unless we're told of any
/// networks, are up to the system.
#[derive(Clone, Default)]
pub struct Networks(Arc<Mutex<Option<Known>>>);

struct Known {
    networks: Vec<(Prefix, u64)>,
    bind: BindSocket,
}

impl Networks {
    /// From now on, for new sockets.
    pub fn set(&self, networks: Vec<(Prefix, u64)>, bind: BindSocket) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Known { networks, bind });
    }

    /// Bind `socket` to the network that has `ip`, by the longest prefix,
    /// if there is one. Fails if that network is gone.
    fn bind(&self, socket: BorrowedFd<'_>, ip: IpAddr) -> io::Result<()> {
        let known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(Known { networks, bind }) = &*known else {
            return Ok(());
        };
        let within = networks.iter().filter(|(prefix, _)| prefix.contains(ip));
        match within.max_by_key(|(prefix, _)| prefix.len()) {
            Some(&(_, network)) => bind(socket, network),
            None => Ok(()),
        }
    }
}

/// A non-blocking socket of `kind`, connected (TCP: connecting) to `addr`.
/// TCP connections get keepalives, so that dead ones end.
/// Refuses what isn't a single host in a `served` network (the firewall
/// let in only packets to those, but a reload may have changed them), and
/// the machine itself and link-local addresses, whatever networks are
/// served (see `beyond_reach`), nor what the system would send into the
/// overlay, with `ours` as our addresses there.
fn open(
    kind: Kind,
    addr: SocketAddr,
    served: &PrefixSet,
    ours: &Own,
    networks: &Networks,
) -> io::Result<OwnedFd> {
    let refused = |why| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} {why}", addr.ip()),
        ))
    };
    if !served.contains_unicast(addr.ip()) {
        return refused("isn't served");
    }
    if beyond_reach(addr.ip(), ours) {
        return refused("is out of the proxy's reach");
    }
    unchecked(kind, addr, networks)
}

/// `open` without the checks.
fn unchecked(kind: Kind, addr: SocketAddr, networks: &Networks) -> io::Result<OwnedFd> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = Domain::for_address(addr);
    let (kind, protocol) = match kind {
        Kind::Tcp => (Type::STREAM, Protocol::TCP),
        Kind::Udp => (Type::DGRAM, Protocol::UDP),
        Kind::Ping if addr.is_ipv4() => (Type::DGRAM, Protocol::ICMPV4),
        Kind::Ping => (Type::DGRAM, Protocol::ICMPV6),
    };
    let socket = Socket::new(domain, kind, Some(protocol)).map_err(|e| match protocol {
        Protocol::ICMPV4 | Protocol::ICMPV6 if e.kind() == io::ErrorKind::PermissionDenied => {
            io::Error::new(
                e.kind(),
                format!(
                    "{e}: pings aren't allowed for this group: allow them in \
                         net.ipv4.ping_group_range (e.g. \"0 2147483647\")"
                ),
            )
        }
        _ => e,
    })?;
    socket.set_nonblocking(true)?;
    if kind == Type::STREAM {
        socket.set_keepalive(true)?;
    }
    networks.bind(socket.as_fd(), addr.ip())?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(socket.into())
}

/// Addresses the proxy never reaches, even in a served network (a default
/// route covers them all): the machine itself, i.e. loopback and its own
/// addresses (or a device would reach the services behind the machine's
/// reverse proxy, or its firewall), unspecified ones (the machine too),
/// link-local ones (cloud metadata services, at 169.254.169.254), those of
/// other cloud metadata services, Weft's own resolver, and IPv4 addresses
/// within IPv6 ones (a dual-stack socket reaches them). And what the
/// system would send into the overlay again (see `through_overlay`).
fn beyond_reach(ip: IpAddr, ours: &Own) -> bool {
    if METADATA.contains(&ip) || [IpAddr::V4(IPV4), IpAddr::V6(IPV6)].contains(&ip) {
        return true;
    }
    let special = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4().is_some()
                || v6.segments()[0] & 0xffc0 == 0xfe80
        }
    };
    special || own(ip) || through_overlay(ip, ours)
}

/// Cloud metadata services, which hand out credentials to whoever is on the
/// machine, at addresses that aren't link-local: AWS and Google Cloud over
/// IPv6, Azure's host, and Alibaba Cloud.
const METADATA: [IpAddr; 4] = [
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
];

/// Whether `ip` is one of the machine's own addresses: a UDP socket
/// "connected" to it (which sends nothing) tells how the system would send
/// there. That's from the address itself, or, to further IPv4 addresses in
/// a network, from the interface's first one: then through the loopback
/// interface, whose MTU no other link has (64 KiB, unless someone lowered
/// it).
fn own(ip: IpAddr) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::new(ip, 9);
    // not bound first: the sandbox doesn't allow `bind`
    let Ok(probe) = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)) else {
        // can't tell: better not
        return true;
    };
    // unreachable: not ours (and the real connection fails the same way)
    probe.connect(&addr.into()).is_ok()
        && (probe
            .local_addr()
            .is_ok_and(|a| a.as_socket().is_some_and(|a| a.ip() == ip))
            || ip.is_ipv4() && path_mtu(&probe).is_none_or(|mtu| mtu >= LOOPBACK_MTU))
}

/// Whether the system would send to `ip` through the overlay, from one of
/// our addresses there (`ours`): a route of ours to a network behind
/// another node, or in another network of ours. The node there would take
/// the connection for our own, and apply its rules for us rather than for
/// the peer that asked: so nothing a peer sends gets there through the
/// proxy (as nothing does without it, where the packets keep the peer's
/// address). Probed like `own`.
fn through_overlay(ip: IpAddr, ours: &Own) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::new(ip, 9);
    let Ok(probe) = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)) else {
        // can't tell: better not
        return true;
    };
    probe.connect(&addr.into()).is_ok()
        && probe.local_addr().is_ok_and(|a| {
            a.as_socket()
                .is_some_and(|a| ours.contains(a.ip().to_canonical()))
        })
}

/// The loopback interface's MTU as the system tells it: at most the largest
/// IPv4 packet (65535 bytes).
const LOOPBACK_MTU: libc::c_int = 65535;

/// The MTU towards the address an IPv4 socket is connected to.
fn path_mtu(socket: &socket2::Socket) -> Option<libc::c_int> {
    use nix::sys::socket::{getsockopt, sockopt::IpMtu};
    getsockopt(socket, IpMtu).ok()
}

/// How long the thread sleeps at most while it has flows: it looks at
/// their timeouts.
const TICK: Duration = Duration::from_secs(1);
/// Packets per batch into the send path at most (one work item).
const BATCH: usize = 32;

/// Of the packets taken from a full queue in one go, one peer's at most:
/// the receive path dropped packets then, everyone's alike, so a peer that
/// sends faster than the proxy takes them would have most of the queue,
/// and the others' packets would mostly be lost. Its further ones are
/// dropped unread instead, which is quick, so that the queue has room
/// again while the proxy works. A queue that isn't full is taken as it is.
const PER_PEER: usize = QUEUE / 4;

/// The packets waiting in `packets`, each with its peer: as many as the
/// queue holds (then it's the sockets' turn), and within `PER_PEER` if it
/// was full, counted in `taken`.
fn waiting<'a>(
    packets: &'a Receiver<(Ipv6Addr, Vec<u8>)>,
    taken: &'a mut HashMap<Ipv6Addr, usize>,
) -> impl Iterator<Item = (Ipv6Addr, Vec<u8>)> + 'a {
    let full = packets.is_full();
    taken.clear();
    packets.try_iter().take(QUEUE).filter(move |(peer, _)| {
        if !full {
            return true;
        }
        let count = taken.entry(*peer).or_default();
        *count += 1;
        if *count == PER_PEER + 1 {
            crate::limited!(
                log::Level::Warn,
                peer:% = peer,
                limit = PER_PEER;
                "the gateway proxy drops packets of a peer that sends more than it can take"
            );
        }
        *count <= PER_PEER
    })
}

/// Run the proxy until `stop`: packets come in on `packets`, each with the
/// peer it came from (the receive
/// path rings `doorbell`), and what goes back to the peers into `injector`,
/// for a device with `mtu`. Sockets go to the networks `addressing` serves,
/// through those of the system's `networks` that have them.
pub fn run(
    packets: Receiver<(Ipv6Addr, Vec<u8>)>,
    doorbell: &Doorbell,
    addressing: &Addressing,
    networks: &Networks,
    mut injector: Injector,
    mtu: u16,
    stop: &Stop,
) {
    let open = |kind, addr| {
        let (served, ours) = (addressing.served(), addressing.own());
        open(kind, addr, &served, &ours, networks)
    };
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers
    let _ = aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed);
    let mut tcp = tcp::Proxy::new(mtu, u64::from_ne_bytes(seed));
    let mut udp = udp::Proxy::new(mtu);
    let mut output: VecDeque<Vec<u8>> = VecDeque::new();
    let mut taken = HashMap::new();
    loop {
        let now = Instant::now();
        // what came in
        for (peer, packet) in waiting(&packets, &mut taken) {
            match packet::parse(&packet) {
                Some(Parsed::Tcp(syn)) => {
                    // Our TCP stack doesn't learn the path's MTU (the
                    // tunnel's answer that a packet is too big goes
                    // nowhere), and the path to a peer may take less than
                    // the TUN MTU (PPPoE, mobile networks, relays): we send
                    // in packets of at most IPv6's minimum MTU, which the
                    // tunnel always carries (in fragments of its own if
                    // need be; IPv4 may be fragmented, see
                    // `allow_fragments`). What peers send us stays
                    // as large as their MTU allows.
                    let mut packet = packet;
                    if syn.is_some() {
                        packet::clamp_mss(&mut packet, IPV6_MIN_MTU);
                    }
                    tcp.input(packet, syn, peer, &open, now);
                }
                Some(Parsed::Udp(datagram)) => udp.input(&datagram, peer, &open, now),
                Some(Parsed::Echo(echo)) => udp.echo(&echo, peer, &open, now),
                None => {}
            }
        }

        tcp.poll(now, &mut output);
        udp.poll(now);
        while !output.is_empty() {
            // what doesn't fit is lost, as on a congested link
            let mut batch: Vec<Vec<u8>> = output.drain(..output.len().min(BATCH)).collect();
            for packet in &mut batch {
                allow_fragments(packet);
            }
            injector.send(&batch);
        }

        // wait: the doorbell first, then whatever the flows wait for
        doorbell.sleep();
        if stop.is_stopped() {
            return;
        }
        if !packets.is_empty() {
            doorbell.awake();
            continue;
        }
        // without flows, only the doorbell wakes us
        let timeout = match tcp.is_empty() && udp.is_empty() {
            true => Duration::MAX,
            false => tcp.delay().unwrap_or(TICK).min(TICK),
        };
        let mut entries: Vec<PollEntry> = vec![
            entry(doorbell.socket(), true, false),
            entry(stop.event(), true, false),
        ];
        let tcp_at = entries.len();
        tcp.entries(&mut entries);
        let udp_at = entries.len();
        udp.entries(&mut entries);
        if let Err(e) = wait(&mut entries, timeout) {
            log::error!(error:% = e; "the gateway proxy can't wait, stopping it");
            return;
        }
        let ready: Vec<(bool, bool)> = entries
            .iter()
            .map(|e| {
                (
                    crate::sys::stream::readable(e),
                    crate::sys::stream::writable(e),
                )
            })
            .collect();
        drop(entries);
        doorbell.awake();
        let now = Instant::now();
        tcp.ready(&ready[tcp_at..udp_at], now);
        udp.ready(&ready[udp_at..], now, &mut output);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::node::resolver::stack::Packets;
    use smoltcp::{
        iface::{Config, Interface, SocketSet},
        socket::tcp as smol_tcp,
        wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
    };
    use std::io::{Read, Write};
    use std::net::UdpSocket;

    const PEER: Ipv4Address = Ipv4Address::new(10, 42, 0, 2);
    /// The peer the packets come from, and another one.
    const NODE: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const OTHER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);

    /// Wait for the proxies' sockets a little, and tell them what's ready.
    fn wait_and_ready(tcp: &mut tcp::Proxy, udp: &mut udp::Proxy, output: &mut VecDeque<Vec<u8>>) {
        let mut entries = Vec::new();
        tcp.entries(&mut entries);
        let tcp_len = entries.len();
        udp.entries(&mut entries);
        if !entries.is_empty() {
            wait(&mut entries, Duration::from_millis(10)).unwrap();
        }
        let ready: Vec<(bool, bool)> = entries
            .iter()
            .map(|e| {
                (
                    crate::sys::stream::readable(e),
                    crate::sys::stream::writable(e),
                )
            })
            .collect();
        drop(entries);
        tcp.ready(&ready[..tcp_len], Instant::now());
        udp.ready(&ready[tcp_len..], Instant::now(), output);
    }

    /// Without the checks, whichever way the system sends it.
    fn unbound(kind: Kind, addr: SocketAddr) -> io::Result<OwnedFd> {
        unchecked(kind, addr, &Networks::default())
    }

    /// In the sandbox (see its tests): the proxy's sockets, to a TCP server
    /// at `tcp`, to `udp`, and one with all checks.
    pub fn open_in_the_sandbox(tcp: SocketAddr, udp: &UdpSocket) {
        let stream = std::net::TcpStream::from(unbound(Kind::Tcp, tcp).unwrap());
        let mut entries = [entry(&stream, false, true)];
        wait(&mut entries, Duration::from_secs(5)).unwrap();
        assert!(matches!(stream.take_error(), Ok(None)));
        let to = udp.local_addr().unwrap();
        let socket = UdpSocket::from(unbound(Kind::Udp, to).unwrap());
        socket.send(b"hello").unwrap();
        let mut buf = [0; 16];
        let (n, from) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(socket.local_addr().unwrap(), from);
        // the system may not allow pings, or have no route or no IPv6: only
        // the sandbox would kill us
        let everything = PrefixSet::new(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        for ip in ["192.0.2.1", "2001:db8::1"] {
            for kind in [Kind::Tcp, Kind::Udp, Kind::Ping] {
                let _ = open(
                    kind,
                    SocketAddr::new(ip.parse().unwrap(), 9),
                    &everything,
                    &Own::default(),
                    &Networks::default(),
                );
            }
        }
    }

    #[test]
    fn never_reaches_the_machine_itself() {
        // whatever is served
        let everything = PrefixSet::new(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "0.0.0.0",
            "::",
            "::ffff:10.0.0.1",
            "169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "100.100.100.200",
            "100.100.100.53",
        ] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 80);
            let e = open(
                Kind::Tcp,
                addr,
                &everything,
                &Own::default(),
                &Networks::default(),
            )
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{ip}");
        }
        // its own addresses, whichever it has: the one it'd send from
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        if probe.connect("192.0.2.1:9").is_ok() {
            let mine = probe.local_addr().unwrap().ip();
            assert!(beyond_reach(mine, &Own::default()), "{mine}");
            assert!(!beyond_reach("192.0.2.1".parse().unwrap(), &Own::default()));
        }
    }

    /// Further addresses in the same network, which the system sends to
    /// from the first one. Needs a network namespace of its own: run by
    /// hand, as root (`unshare -n`, with `ip link set lo up`), after
    /// `ip tuntap add d0 mode tun`, `ip link set d0 up` and
    /// `ip addr add` of 198.51.100.1/24 and 198.51.100.2/24.
    #[test]
    #[ignore = "needs a network namespace with these addresses"]
    fn never_reaches_the_machines_other_addresses() {
        for (ip, own) in [(1, true), (2, true), (3, false)] {
            let ip = IpAddr::from([198, 51, 100, ip]);
            assert_eq!(beyond_reach(ip, &Own::default()), own, "{ip}");
        }
    }

    /// Told of networks, a socket is bound to the one that has the host,
    /// by the longest prefix, before it connects; others stay unbound.
    #[test]
    fn binds_to_the_network_that_has_the_host() {
        let networks = Networks::default();
        let any = "192.0.2.1:9".parse().unwrap();
        assert!(unchecked(Kind::Udp, any, &networks).is_ok());
        // stands in for the system: the handle comes back as an error
        networks.set(
            vec![
                ("192.0.0.0/16".parse().unwrap(), 1),
                ("192.0.2.0/24".parse().unwrap(), 2),
                ("2001:db8::/64".parse().unwrap(), 3),
            ],
            |_, network| Err(io::Error::from_raw_os_error(network as i32)),
        );
        let bound = |ip: &str| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let result = networks.bind(socket.as_fd(), ip.parse().unwrap());
            result.err().and_then(|e| e.raw_os_error())
        };
        assert_eq!(bound("192.0.2.1"), Some(2));
        assert_eq!(bound("192.0.3.1"), Some(1));
        assert_eq!(bound("2001:db8::1"), Some(3));
        assert_eq!(bound("198.51.100.1"), None);
        // and a network that's gone fails the connection
        let e = unchecked(Kind::Tcp, any, &networks).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(2));
    }

    /// What the system sends from one of our overlay addresses goes into
    /// the overlay: here, to a loopback address, which the system sends to
    /// from 127.0.0.1.
    #[test]
    fn doesnt_reach_what_goes_through_the_overlay() {
        let ip: IpAddr = "127.0.0.7".parse().unwrap();
        let ours = Own::new(&["127.0.0.1/32".parse().unwrap()]);
        assert!(through_overlay(ip, &ours));
        assert!(!through_overlay(ip, &Own::default()));
        let elsewhere = Own::new(&["10.99.0.1/24".parse().unwrap()]);
        assert!(!through_overlay(ip, &elsewhere));
    }

    #[test]
    fn reaches_single_hosts_in_served_networks_only() {
        let served = PrefixSet::new(["192.0.2.0/24".parse().unwrap()]);
        // a UDP socket connects without asking the network: only a system
        // without any route there refuses it
        let result = open(
            Kind::Udp,
            "192.0.2.1:9".parse().unwrap(),
            &served,
            &Own::default(),
            &Networks::default(),
        );
        assert!(
            !matches!(&result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        let everything = PrefixSet::new(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        for (ip, served) in [
            ("10.0.0.1", &served),
            ("2001:db8::1", &served),
            ("192.0.2.255", &served),
            ("224.0.0.1", &everything),
            ("255.255.255.255", &everything),
            ("ff02::1", &everything),
            ("192.0.2.1", &PrefixSet::default()),
        ] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 53);
            for kind in [Kind::Tcp, Kind::Udp, Kind::Ping] {
                let e =
                    open(kind, addr, served, &Own::default(), &Networks::default()).unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{ip}");
            }
        }
    }

    #[test]
    fn tcp_through_the_proxy() {
        // a server in the "served network" (loopback), echoing a message
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            let (mut conn, _) = server.accept().unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            conn.write_all(&buf).unwrap();
        });
        // the peer: a stack of its own, sending through the proxy
        let mut device = Packets::new(1400, false);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            smoltcp::time::Instant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(PEER), 32));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(PEER);
        let mut sockets = SocketSet::new(Vec::new());
        let mut socket = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; 65536]),
            smol_tcp::SocketBuffer::new(vec![0; 65536]),
        );
        let to = (IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), port);
        socket.connect(iface.context(), to, 40000).unwrap();
        let handle = sockets.add(socket);

        let mut proxy = tcp::Proxy::new(1400, 1);
        let mut udp = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let mut sent = false;
        let mut received = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let now = smoltcp::time::Instant::now();
            iface.poll(now, &mut device, &mut sockets);
            let socket = sockets.get_mut::<smol_tcp::Socket>(handle);
            if socket.may_send() && !sent {
                socket.send_slice(b"hello through the proxy").unwrap();
                socket.close();
                sent = true;
            }
            while socket.can_recv() {
                socket
                    .recv(|b| {
                        received.extend_from_slice(b);
                        (b.len(), ())
                    })
                    .unwrap();
            }
            if sent && !socket.is_open() && received == b"hello through the proxy" {
                break;
            }
            iface.poll(now, &mut device, &mut sockets);
            for packet in device.output.drain(..) {
                let Some(packet::Parsed::Tcp(syn)) = packet::parse(&packet) else {
                    panic!("not TCP");
                };
                proxy.input(packet, syn, NODE, &unbound, Instant::now());
            }
            wait_and_ready(&mut proxy, &mut udp, &mut output);
            proxy.poll(Instant::now(), &mut output);
            device.input.append(&mut output);
        }
        assert_eq!(received, b"hello through the proxy");
        echo.join().unwrap();
        // both ends closed: the connection goes
        for _ in 0..100 {
            iface.poll(smoltcp::time::Instant::now(), &mut device, &mut sockets);
            for packet in device.output.drain(..) {
                let Some(packet::Parsed::Tcp(syn)) = packet::parse(&packet) else {
                    panic!("not TCP");
                };
                proxy.input(packet, syn, NODE, &unbound, Instant::now());
            }
            proxy.poll(Instant::now(), &mut output);
            device.input.append(&mut output);
            if proxy.connections() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.connections(), 0);
    }

    #[test]
    fn tcp_refused_resets_the_peer() {
        // nobody listens there
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let from: SocketAddr = "10.42.0.2:40000".parse().unwrap();
        let to: SocketAddr = SocketAddr::from(([127, 0, 0, 1], port));
        let syn = tcp_segment(from, to, 0x02);
        let mut proxy = tcp::Proxy::new(1400, 1);
        let mut udp = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let Some(packet::Parsed::Tcp(parsed)) = packet::parse(&syn) else {
            panic!("not TCP");
        };
        proxy.input(syn, parsed, NODE, &unbound, Instant::now());
        let mut reset = false;
        for _ in 0..200 {
            wait_and_ready(&mut proxy, &mut udp, &mut output);
            proxy.poll(Instant::now(), &mut output);
            for packet in output.drain(..) {
                let ip = smoltcp::wire::Ipv4Packet::new_checked(&packet).unwrap();
                let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
                reset |= tcp.rst();
            }
            if reset {
                break;
            }
        }
        assert!(reset);
        assert_eq!(proxy.connections(), 0);
    }

    #[test]
    fn tcp_without_a_socket_resets_the_peer() {
        let from: SocketAddr = "10.42.0.2:40000".parse().unwrap();
        let to: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let syn = tcp_segment(from, to, 0x02);
        let Some(packet::Parsed::Tcp(parsed)) = packet::parse(&syn) else {
            panic!("not TCP");
        };
        let mut proxy = tcp::Proxy::new(1400, 1);
        let none = PrefixSet::default();
        proxy.input(
            syn,
            parsed,
            NODE,
            &|k, a| open(k, a, &none, &Own::default(), &Networks::default()),
            Instant::now(),
        );
        assert_eq!(proxy.connections(), 0);
        let mut output = VecDeque::new();
        proxy.poll(Instant::now(), &mut output);
        let packet = output.pop_front().unwrap();
        let ip = smoltcp::wire::Ipv4Packet::new_checked(&packet).unwrap();
        assert!(
            smoltcp::wire::TcpPacket::new_checked(ip.payload())
                .unwrap()
                .rst()
        );
    }

    /// A TCP segment with `flags` and no data.
    fn tcp_segment(from: SocketAddr, to: SocketAddr, flags: u8) -> Vec<u8> {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (from.ip(), to.ip()) else {
            unreachable!()
        };
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
        p.extend(src.octets());
        p.extend(dst.octets());
        p.extend(from.port().to_be_bytes());
        p.extend(to.port().to_be_bytes());
        p.extend(1000u32.to_be_bytes());
        p.extend(0u32.to_be_bytes());
        p.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let ip = smoltcp::wire::Ipv4Packet::new_unchecked(&mut p);
        let mut ip = ip;
        ip.fill_checksum();
        let (s, d) = (IpAddress::Ipv4(src), IpAddress::Ipv4(dst));
        let mut tcp = smoltcp::wire::TcpPacket::new_unchecked(&mut p[20..]);
        tcp.fill_checksum(&s, &d);
        p
    }

    #[test]
    fn udp_through_the_proxy() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        let from: SocketAddr = "10.42.0.2:5000".parse().unwrap();
        let mut tcp = tcp::Proxy::new(1400, 1);
        let mut proxy = udp::Proxy::new(1400);
        let mut output = VecDeque::new();
        let datagram = packet::Datagram {
            from,
            to,
            payload: b"query",
        };
        // the second one uses the first one's socket
        proxy.input(&datagram, NODE, &unbound, Instant::now());
        proxy.input(
            &datagram,
            NODE,
            &|_, _| panic!("a second socket for a flow"),
            Instant::now(),
        );
        let mut buf = [0; 64];
        for _ in 0..2 {
            let (n, back) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"query");
            server.send_to(b"answer", back).unwrap();
        }
        for _ in 0..100 {
            wait_and_ready(&mut tcp, &mut proxy, &mut output);
            if output.len() == 2 {
                break;
            }
        }
        assert_eq!(output.len(), 2);
        let reply = output.pop_front().unwrap();
        assert_eq!(
            packet::parse(&reply),
            Some(packet::Parsed::Udp(packet::Datagram {
                from: to,
                to: from,
                payload: b"answer"
            }))
        );
    }

    /// A peer that fills the queue has its share of it, and the others'
    /// packets all go on; a queue with room is taken as it is.
    #[test]
    fn a_full_queue_is_shared() {
        let other = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9);
        let (tx, rx) = crossbeam_channel::bounded(QUEUE);
        let mut taken = HashMap::new();
        let fill = |others: usize| {
            for i in 0..QUEUE {
                let peer = if i >= QUEUE - others { other } else { NODE };
                tx.try_send((peer, vec![0])).unwrap();
            }
        };
        fill(3);
        let peers: Vec<Ipv6Addr> = waiting(&rx, &mut taken).map(|(peer, _)| peer).collect();
        assert_eq!(peers.iter().filter(|&&p| p == NODE).count(), PER_PEER);
        assert_eq!(peers.iter().filter(|&&p| p == other).count(), 3);
        assert!(rx.is_empty());
        // not full: all of it, whoever sent it
        fill(0);
        rx.try_recv().unwrap();
        assert_eq!(waiting(&rx, &mut taken).count(), QUEUE - 1);
        // never more in one go than the queue holds
        fill(0);
        let mut more = waiting(&rx, &mut taken);
        for _ in 0..PER_PEER {
            assert!(more.next().is_some());
            tx.try_send((other, vec![0])).unwrap();
        }
        assert_eq!(more.count(), 0);
        assert_eq!(rx.len(), PER_PEER);
    }

    #[test]
    fn udp_flows_have_limits() {
        let mut proxy = udp::Proxy::new(1400);
        let to: SocketAddr = "192.168.1.7:53".parse().unwrap();
        let opened = std::cell::Cell::new(0);
        let open = |_, _| {
            opened.set(opened.get() + 1);
            unbound(Kind::Udp, "127.0.0.1:9".parse().unwrap())
        };
        let start = Instant::now();
        // a peer's limit is the same whatever addresses it sends from
        let datagram = |address: u8, port: u16| packet::Datagram {
            from: SocketAddr::from(([10, 42, address, 2], 1000 + port)),
            to,
            payload: b"",
        };
        for port in 0..udp::PER_PEER as u16 + 10 {
            proxy.input(&datagram(port as u8, port), NODE, &open, start);
        }
        assert_eq!(opened.get(), udp::PER_PEER);
        // another peer still may
        proxy.input(&datagram(200, 0), OTHER, &open, start);
        assert_eq!(opened.get(), udp::PER_PEER + 1);
        // once a flow has been idle for a while, a new one takes its place:
        // the peer's own, and the one idle the longest
        let later = start + udp::REPLACEABLE;
        proxy.input(&datagram(1, 1), NODE, &open, later - Duration::from_secs(1));
        proxy.input(&datagram(0, 500), NODE, &open, later);
        assert_eq!(opened.get(), udp::PER_PEER + 2);
        // the other peer's is still there, and so is the one just used
        let none = |_, _| panic!("a second socket for a flow");
        proxy.input(&datagram(200, 0), OTHER, &none, later);
        proxy.input(&datagram(1, 1), NODE, &none, later);
        // idle flows end
        proxy.poll(later + Duration::from_secs(61));
        proxy.input(&datagram(200, 0), OTHER, &open, later);
        assert_eq!(opened.get(), udp::PER_PEER + 3);
    }

    #[test]
    fn tcp_connections_have_limits_per_peer() {
        // takes the connections, and leaves them alone
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        let mut proxy = tcp::Proxy::new(1400, 1);
        let open = |kind, _| unbound(kind, to);
        let input = |proxy: &mut tcp::Proxy, peer, address: u8, port: u16| {
            let from = SocketAddr::from(([10, 42, address, 2], 40000 + port));
            let syn = tcp_segment(from, to, 0x02);
            let Some(packet::Parsed::Tcp(parsed)) = packet::parse(&syn) else {
                panic!("not TCP");
            };
            proxy.input(syn, parsed, peer, &open, Instant::now());
        };
        // whatever addresses the peer sends from
        for port in 0..tcp::PER_PEER as u16 + 10 {
            input(&mut proxy, NODE, port as u8, port);
        }
        assert_eq!(proxy.connections(), tcp::PER_PEER);
        // another peer still may
        input(&mut proxy, OTHER, 200, 0);
        assert_eq!(proxy.connections(), tcp::PER_PEER + 1);
    }
}
