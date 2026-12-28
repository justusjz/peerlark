//! The resolver's queries to zones' servers in the overlay: a small IP
//! stack (smoltcp) of its own on our overlay addresses, whose packets go
//! into the send path like an application's, and whose replies the receive
//! path takes out for it (see `dataplane::resolver`). With several networks,
//! there's a stack for each.
//!
//! The ports it uses are reserved with real sockets bound to them (never
//! listening, never read), so that the system gives them to no application,
//! and replies to them are nobody else's. On every address, not only ours:
//! so they're reserved on those a reload adds, too, when the sandbox
//! doesn't let us bind sockets anymore.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    socket::{tcp as smol_tcp, udp},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint},
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::{stack::Packets, tcp};
use crate::{dataplane::resolver::Ports, util::prefix::Prefix};

/// TCP ports reserved: queries over TCP at once at most, per address of
/// ours. A port is free again once its connection is gone, 10 s after we
/// closed it (TIME-WAIT).
const TCP_PORTS: usize = 64;
/// Datagrams the UDP buffers hold at most, and their bytes.
const UDP_PACKETS: usize = 64;
const UDP_BYTES: usize = 64 * 1024;
/// A TCP connection's buffers in the stack: replies are put together in
/// our own.
const TCP_RX: usize = 8 * 1024;
const TCP_TX: usize = 2 * 1024;
/// Packets waiting for the stack at most.
const MAX_INPUT: usize = 256;

/// The ports to ask from, on each of our addresses: one for UDP, the others
/// for TCP; reserved as long as this lives.
pub struct Reserved {
    udp: u16,
    tcp: Vec<u16>,
    _sockets: Vec<Socket>,
}

impl Reserved {
    pub fn new() -> io::Result<Reserved> {
        Reserved::with(TCP_PORTS).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("can't reserve ports for the DNS resolver: {e}"),
            )
        })
    }

    /// Reserve ports of the system's choice, `tcp_ports` of them for TCP.
    fn with(tcp_ports: usize) -> io::Result<Reserved> {
        let (udp_socket, udp) = bind(Type::DGRAM, Protocol::UDP)?;
        // what others send there stays unread: next to no room for it
        // (the system may insist on a minimum)
        let _ = udp_socket.set_recv_buffer_size(0);
        let mut sockets = vec![udp_socket];
        let mut tcp = Vec::with_capacity(tcp_ports);
        for _ in 0..tcp_ports {
            let (socket, port) = bind(Type::STREAM, Protocol::TCP)?;
            sockets.push(socket);
            tcp.push(port);
        }
        Ok(Reserved {
            udp,
            tcp,
            _sockets: sockets,
        })
    }

    /// The ports, for the receive path.
    pub fn ports(&self) -> Ports {
        let mut ports = Ports::default();
        ports.insert(false, self.udp);
        for &port in &self.tcp {
            ports.insert(true, port);
        }
        ports
    }
}

/// A socket on a port of the system's choice, on all addresses, IPv6 and
/// IPv4 (without IPv6, only IPv4).
fn bind(kind: Type, protocol: Protocol) -> io::Result<(Socket, u16)> {
    let bind = |address: IpAddr| {
        let address = SocketAddr::new(address, 0);
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        if address.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        // or others could still have the port on one of the addresses
        #[cfg(windows)]
        socket.set_exclusive_address(true)?;
        socket.bind(&SockAddr::from(address))?;
        let port = socket.local_addr()?.as_socket().map_or(0, |a| a.port());
        Ok((socket, port))
    };
    bind(Ipv6Addr::UNSPECIFIED.into()).or_else(|_: io::Error| bind(Ipv4Addr::UNSPECIFIED.into()))
}

/// Our addresses that queries to zones' servers in a network come from: the
/// first of each family of `addresses`, ours there.
fn sources(addresses: &[Prefix]) -> Vec<IpAddr> {
    let mut sources: Vec<IpAddr> = Vec::new();
    for address in addresses.iter().map(|a| a.addr()) {
        if !sources.iter().any(|s| s.is_ipv6() == address.is_ipv6()) {
            sources.push(address);
        }
    }
    sources
}

/// A stack per network, so that each server gets its queries from our
/// address in its own network: others' are dropped on the way.
pub struct Clients {
    /// With our addresses in the network, the first network's first.
    clients: Vec<(Vec<Prefix>, Client)>,
    /// The ports they use, each on its own addresses.
    reserved: Reserved,
    mtu: u16,
    /// For the next stack.
    seed: u64,
}

impl Clients {
    /// For no network yet (see `set_networks`), and a device with `mtu`.
    pub fn new(reserved: Reserved, mtu: u16, seed: u64) -> Clients {
        Clients {
            clients: Vec::new(),
            reserved,
            mtu,
            seed,
        }
    }

    /// Our addresses in each network from now on, the first network's first.
    /// Queries in a network that's gone get no answer.
    pub fn set_networks(&mut self, networks: &[Vec<Prefix>]) {
        let mut old = std::mem::take(&mut self.clients);
        for addresses in networks {
            let kept = old.iter().position(|(a, _)| a == addresses);
            let client = match kept {
                Some(i) => old.swap_remove(i).1,
                None => {
                    self.seed = self.seed.wrapping_add(1);
                    Client::new(&sources(addresses), &self.reserved, self.mtu, self.seed)
                }
            };
            self.clients.push((addresses.clone(), client));
        }
    }

    /// The one that asks `server`: its network's. Behind a gateway, any does
    /// where we have an address of its family: the packets get the right
    /// one on their way (see `dataplane::translate`).
    fn of(&mut self, server: IpAddr) -> Option<&mut Client> {
        let mut networks = self.clients.iter();
        let i = networks.position(|(addresses, _)| addresses.iter().any(|a| a.contains(server)));
        let mut clients = self.clients.iter();
        let i = i.or_else(|| {
            let same = |a: &Prefix| a.addr().is_ipv6() == server.is_ipv6();
            clients.position(|(addresses, _)| addresses.iter().any(same))
        })?;
        Some(&mut self.clients[i].1)
    }

    /// Take a packet from the receive path; `false` if it's dropped: too
    /// many wait.
    pub fn input(&mut self, packet: Vec<u8>) -> bool {
        let Some(dst) = destination(&packet) else {
            return false;
        };
        let mut clients = self.clients.iter_mut().map(|(_, client)| client);
        clients
            .find(|c| c.udp.iter().any(|(ours, _)| *ours == dst))
            .is_some_and(|c| c.input(packet))
    }

    /// See `Client::send_udp`.
    pub fn send_udp(&mut self, server: SocketAddr, msg: &[u8]) -> bool {
        let client = self.of(server.ip());
        client.is_some_and(|c| c.send_udp(server, msg))
    }

    /// See `Client::send_tcp`.
    pub fn send_tcp(&mut self, job: tcp::Job, now: std::time::Instant) -> bool {
        let client = self.of(job.server.ip());
        client.is_some_and(|c| c.send_tcp(job, now))
    }

    /// See `Client::poll`.
    pub fn poll(&mut self, now: Instant) -> Vec<Event> {
        let clients = self.clients.iter_mut();
        clients.flat_map(|(_, c)| c.poll(now)).collect()
    }

    /// See `Client::output`.
    pub fn output(&mut self) -> Vec<Vec<u8>> {
        let clients = self.clients.iter_mut();
        clients.flat_map(|(_, c)| c.output()).collect()
    }

    /// See `Client::poll_delay`.
    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        let clients = self.clients.iter_mut();
        clients.filter_map(|(_, c)| c.poll_delay(now)).min()
    }
}

/// An IP packet's destination.
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(dst.into())
        }
        6 => {
            let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(dst.into())
        }
        _ => None,
    }
}

/// What came back from a server.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A datagram.
    Udp { from: SocketAddr, msg: Vec<u8> },
    /// A reply over TCP, or a failed connection.
    Tcp(tcp::Done),
}

/// A query over TCP, on its connection.
struct TcpQuery {
    key: u64,
    id: u16,
    server: SocketAddr,
    until: Instant,
    handle: SocketHandle,
    local: (IpAddr, u16),
    /// The query with its length prefix, and how much of it went.
    framed: Vec<u8>,
    sent: usize,
    /// What came in, until it's the reply.
    input: Vec<u8>,
    /// Whether the resolver has its outcome (the connection may still be
    /// closing).
    done: bool,
}

/// A network's stack, with a UDP socket per address, and connections for
/// queries over TCP.
struct Client {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Packets,
    /// Our addresses, with their UDP sockets and TCP ports.
    udp: Vec<(IpAddr, SocketHandle)>,
    tcp_ports: Vec<(IpAddr, u16)>,
    queries: Vec<TcpQuery>,
}

impl Client {
    /// A stack on `addresses` (at most one per family), with the
    /// `reserved` ports on each, for a device with `mtu`.
    fn new(addresses: &[IpAddr], reserved: &Reserved, mtu: u16, seed: u64) -> Client {
        let mut device = Packets::new(mtu, true);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for &address in addresses {
                let len = if address.is_ipv6() { 128 } else { 32 };
                let _ = addrs.push(IpCidr::new(address.into(), len));
            }
        });
        // everything goes into the send path, which routes it: the gateway
        // is only a formality
        for &address in addresses {
            let _ = match IpAddress::from(address) {
                IpAddress::Ipv4(v4) => iface.routes_mut().add_default_ipv4_route(v4),
                IpAddress::Ipv6(v6) => iface.routes_mut().add_default_ipv6_route(v6),
            };
        }
        let mut sockets = SocketSet::new(Vec::new());
        let mut udp = Vec::new();
        for &address in addresses {
            let buffer = || {
                udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
                    vec![0; UDP_BYTES],
                )
            };
            let mut socket = udp::Socket::new(buffer(), buffer());
            let endpoint = IpListenEndpoint {
                addr: Some(address.into()),
                port: reserved.udp,
            };
            socket.bind(endpoint).expect("a fresh socket binds");
            udp.push((address, sockets.add(socket)));
        }
        let tcp_ports = addresses
            .iter()
            .flat_map(|&address| reserved.tcp.iter().map(move |&port| (address, port)))
            .collect();
        Client {
            iface,
            sockets,
            device,
            udp,
            tcp_ports,
            queries: Vec::new(),
        }
    }

    /// Take a packet from the receive path; `false` if too many wait.
    fn input(&mut self, packet: Vec<u8>) -> bool {
        if self.device.input.len() >= MAX_INPUT {
            return false;
        }
        self.device.input.push_back(packet);
        true
    }

    /// Send `msg` to `server` over UDP; `false` if it can't go (no address
    /// of the family, or the buffer is full).
    fn send_udp(&mut self, server: SocketAddr, msg: &[u8]) -> bool {
        let Some(&(_, handle)) = self
            .udp
            .iter()
            .find(|(ours, _)| ours.is_ipv6() == server.is_ipv6())
        else {
            return false;
        };
        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        socket.send_slice(msg, IpEndpoint::from(server)).is_ok()
    }

    /// Send `job` over TCP, on a connection of its own; `false` if it can't
    /// go (no address of the family, or no free port).
    fn send_tcp(&mut self, job: tcp::Job, now: std::time::Instant) -> bool {
        let Ok(len) = u16::try_from(job.msg.len()) else {
            return false;
        };
        let queries = &self.queries;
        let Some(&local) = self.tcp_ports.iter().find(|&&(ours, port)| {
            ours.is_ipv6() == job.server.is_ipv6()
                && !queries.iter().any(|q| q.local == (ours, port))
        }) else {
            return false;
        };
        let mut socket = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; TCP_RX]),
            smol_tcp::SocketBuffer::new(vec![0; TCP_TX]),
        );
        let remote = IpEndpoint::from(job.server);
        let local_endpoint = IpListenEndpoint {
            addr: Some(local.0.into()),
            port: local.1,
        };
        if socket
            .connect(self.iface.context(), remote, local_endpoint)
            .is_err()
        {
            return false;
        }
        let handle = self.sockets.add(socket);
        let mut framed = Vec::with_capacity(2 + job.msg.len());
        framed.extend(len.to_be_bytes());
        framed.extend(&job.msg);
        let left = job.until.saturating_duration_since(now);
        self.queries.push(TcpQuery {
            key: job.key,
            id: job.id,
            server: job.server,
            until: Instant::now() + Duration::from(left),
            handle,
            local,
            framed,
            sent: 0,
            input: Vec::new(),
            done: false,
        });
        true
    }

    /// Process the packets that came in, and send what's ready to go out
    /// (see `output`); returns what came back.
    fn poll(&mut self, now: Instant) -> Vec<Event> {
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        let mut events = Vec::new();
        for &(_, handle) in &self.udp {
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            while let Ok((msg, meta)) = socket.recv() {
                let from = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                events.push(Event::Udp {
                    from,
                    msg: msg.to_vec(),
                });
            }
        }
        for q in &mut self.queries {
            let socket = self.sockets.get_mut::<smol_tcp::Socket>(q.handle);
            if q.done {
                continue;
            }
            if now >= q.until {
                // the resolver has moved on
                socket.abort();
                q.done = true;
                continue;
            }
            if socket.can_send() && q.sent < q.framed.len() {
                q.sent += socket.send_slice(&q.framed[q.sent..]).unwrap_or(0);
            }
            while socket.can_recv() {
                let input = &mut q.input;
                let received = socket.recv(|data| {
                    input.extend_from_slice(data);
                    (data.len(), data.len())
                });
                if !matches!(received, Ok(n) if n > 0) {
                    break;
                }
            }
            if let Some(reply) = reply(&q.input) {
                events.push(Event::Tcp(tcp::Done {
                    key: q.key,
                    id: q.id,
                    server: q.server,
                    reply: Some(reply),
                }));
                socket.close();
                q.done = true;
            } else if !socket.is_open()
                || (!socket.may_recv() && socket.state() != smol_tcp::State::SynSent)
            {
                // reset, or closed before the whole reply
                events.push(Event::Tcp(tcp::Done {
                    key: q.key,
                    id: q.id,
                    server: q.server,
                    reply: None,
                }));
                socket.abort();
                q.done = true;
            }
        }
        // connections that are gone free their ports
        let sockets = &mut self.sockets;
        self.queries.retain(|q| {
            let closed = q.done
                && sockets.get::<smol_tcp::Socket>(q.handle).state() == smol_tcp::State::Closed;
            if closed {
                sockets.remove(q.handle);
            }
            !closed
        });
        while self
            .iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
        events
    }

    /// The packets that are ready to go out (into the send path).
    fn output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.device.output)
    }

    /// How soon `poll` needs to run again (`None`: only once a packet
    /// comes in).
    fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        let stack = self.iface.poll_delay(now, &self.sockets);
        let until = self
            .queries
            .iter()
            .filter(|q| !q.done)
            .map(|q| q.until - now.min(q.until))
            .min();
        match (stack, until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// The reply in `input` (length prefix and message), once it's complete.
fn reply(input: &[u8]) -> Option<Vec<u8>> {
    let &[high, low] = input.first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes([high, low]));
    input.get(2..2 + len).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::resolver::stack::{From, Incoming, Stack};

    const US: &str = "fd00::1";
    const SERVER: &str = "[fd00::53]:53";

    /// A client on `US` with `tcp_ports`, and a server (the resolver's own
    /// stack, which answers on port 53).
    fn setup(tcp_ports: usize) -> (Client, Stack) {
        let reserved = Reserved {
            udp: 40000,
            tcp: (0..tcp_ports).map(|i| 41000 + i as u16).collect(),
            _sockets: Vec::new(),
        };
        let server: SocketAddr = SERVER.parse().unwrap();
        (
            Client::new(&[US.parse().unwrap()], &reserved, 1280, 1),
            Stack::new(&[server.ip()], 1280, 2),
        )
    }

    /// Pass packets between the two until nothing moves; what came out.
    fn pump(c: &mut Client, s: &mut Stack, now: Instant) -> (Vec<Event>, Vec<Incoming>) {
        let (mut events, mut queries) = (Vec::new(), Vec::new());
        for _ in 0..16 {
            events.extend(c.poll(now));
            for p in c.output() {
                s.input(p);
            }
            queries.extend(s.poll(now));
            let back = s.output();
            if back.is_empty() && c.device.input.is_empty() {
                break;
            }
            for p in back {
                c.input(p);
            }
        }
        events.extend(c.poll(now));
        (events, queries)
    }

    fn job(port: u16, msg: &[u8], until: std::time::Instant) -> tcp::Job {
        tcp::Job {
            key: 7,
            id: 9,
            server: SocketAddr::new(SERVER.parse::<SocketAddr>().unwrap().ip(), port),
            msg: msg.to_vec(),
            until,
        }
    }

    #[test]
    fn reserves_ports() {
        let reserved = Reserved::new().unwrap();
        assert_eq!(reserved.tcp.len(), TCP_PORTS);
        let mut tcp = reserved.tcp.clone();
        tcp.sort();
        tcp.dedup();
        assert_eq!(tcp.len(), TCP_PORTS);
        assert!(reserved.udp != 0 && !tcp.contains(&0));
        // nobody else gets them
        let port = reserved.udp;
        assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_err());
        // (without SO_REUSEADDR, which `TcpListener` sets: on the BSDs and
        // macOS, that takes a port on one address from who has it on all)
        let other = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], tcp[0]));
        assert!(other.bind(&address.into()).is_err());
    }

    #[test]
    fn a_source_per_family() {
        let ours = ["fd42::2/64", "10.42.0.2/24", "fd43::2/64"].map(|a| a.parse().unwrap());
        let expected: [IpAddr; 2] = ["fd42::2", "10.42.0.2"].map(|a| a.parse().unwrap());
        assert_eq!(sources(&ours), expected);
    }

    /// Each server is asked from our address in its network, one that's in
    /// none (behind a gateway) from the first network's; and the replies
    /// find the way back.
    #[test]
    fn asks_from_the_servers_network() {
        let reserved = Reserved {
            udp: 40000,
            tcp: vec![41000],
            _sockets: Vec::new(),
        };
        let mut c = Clients::new(reserved, 1280, 1);
        let network = |address: &str| vec![address.parse::<Prefix>().unwrap()];
        // the second one comes later, and takes nothing from the first
        c.set_networks(&[network("fd0a::2/64")]);
        assert!(c.send_udp("[fd0a::53]:53".parse().unwrap(), b"first"));
        c.set_networks(&[network("fd0a::2/64"), network("fd0b::2/64")]);
        c.poll(Instant::now());
        assert_eq!(c.output().len(), 1);
        let now = Instant::now();
        for (server, us) in [
            ("fd0a::53", "fd0a::2"),
            ("fd0b::53", "fd0b::2"),
            ("fd77::53", "fd0a::2"),
        ] {
            let ip: IpAddr = server.parse().unwrap();
            let server = SocketAddr::new(ip, 53);
            let mut s = Stack::new(&[ip], 1280, 2);
            assert!(c.send_udp(server, b"query"));
            assert!(c.poll(now).is_empty());
            for p in c.output() {
                assert_eq!(
                    IpAddr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap()),
                    us.parse::<IpAddr>().unwrap()
                );
                s.input(p);
            }
            let queries = s.poll(now);
            let [Incoming { from, .. }] = &queries[..] else {
                panic!("{}", queries.len())
            };
            assert!(matches!(from, From::Udp(meta) if meta.endpoint.port == 40000));
            s.reply(b"answer", *from);
            s.poll(now);
            for p in s.output() {
                assert!(c.input(p));
            }
            let expected = Event::Udp {
                from: server,
                msg: b"answer".to_vec(),
            };
            assert_eq!(c.poll(now), vec![expected]);
            // over TCP, too
            let until = std::time::Instant::now() + tcp::TRY;
            let job = tcp::Job {
                key: 1,
                id: 1,
                server,
                msg: b"query".to_vec(),
                until,
            };
            if ip != "fd77::53".parse::<IpAddr>().unwrap() {
                assert!(c.send_tcp(job, std::time::Instant::now()));
                c.poll(now);
                let syn = c.output().remove(0);
                assert_eq!(
                    IpAddr::from(<[u8; 16]>::try_from(&syn[8..24]).unwrap()),
                    us.parse::<IpAddr>().unwrap()
                );
            }
        }
        // for nobody
        assert!(!c.input(vec![0x60; 48]));
        assert!(!c.input(vec![]));
        // the first network goes: the second is the first one now
        c.set_networks(&[network("fd0b::2/64")]);
        assert!(c.send_udp("[fd77::53]:53".parse().unwrap(), b"query"));
        c.poll(now);
        let us = Ipv6Addr::from(<[u8; 16]>::try_from(&c.output()[0][8..24]).unwrap());
        assert_eq!(us, "fd0b::2".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn asks_over_udp() {
        let (mut c, mut s) = setup(1);
        let now = Instant::now();
        let server: SocketAddr = SERVER.parse().unwrap();
        assert!(c.send_udp(server, b"query"));
        // no IPv4 address: nothing goes
        assert!(!c.send_udp("10.0.0.53:53".parse().unwrap(), b"query"));
        let (events, queries) = pump(&mut c, &mut s, now);
        assert!(events.is_empty());
        let [Incoming { msg, from, .. }] = &queries[..] else {
            panic!("{}", queries.len())
        };
        assert_eq!(msg, b"query");
        assert!(matches!(from, From::Udp(meta) if meta.endpoint.port == 40000));
        s.reply(b"answer", *from);
        let (events, _) = pump(&mut c, &mut s, now);
        let expected = Event::Udp {
            from: server,
            msg: b"answer".to_vec(),
        };
        assert_eq!(events, vec![expected]);
    }

    #[test]
    fn asks_over_tcp() {
        let (mut c, mut s) = setup(1);
        let start = Instant::now();
        let until = std::time::Instant::now() + tcp::TRY;
        assert!(c.send_tcp(job(53, b"query", until), std::time::Instant::now()));
        // its one port is taken
        assert!(!c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
        let (events, queries) = pump(&mut c, &mut s, start);
        assert!(events.is_empty());
        let [Incoming { msg, from, .. }] = &queries[..] else {
            panic!("{}", queries.len())
        };
        assert_eq!(msg, b"query");
        let answer = vec![0xaa; 3000];
        s.reply(&answer, *from);
        let (events, _) = pump(&mut c, &mut s, start);
        let expected = tcp::Done {
            key: 7,
            id: 9,
            server: SERVER.parse().unwrap(),
            reply: Some(answer),
        };
        assert_eq!(events, vec![Event::Tcp(expected)]);
        // the port is free once the connection is gone (after TIME-WAIT)
        assert!(!c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
        pump(&mut c, &mut s, start + Duration::from_secs(11));
        assert!(c.send_tcp(job(53, b"again", until), std::time::Instant::now()));
    }

    #[test]
    fn tcp_failures() {
        let (mut c, mut s) = setup(2);
        let now = Instant::now();
        let until = std::time::Instant::now() + tcp::TRY;
        // the server resets connections to other ports
        assert!(c.send_tcp(job(54, b"query", until), std::time::Instant::now()));
        let (events, _) = pump(&mut c, &mut s, now);
        let failed = tcp::Done {
            key: 7,
            id: 9,
            server: SocketAddr::new(SERVER.parse::<SocketAddr>().unwrap().ip(), 54),
            reply: None,
        };
        assert_eq!(events, vec![Event::Tcp(failed)]);
        // an answer that doesn't come in time: given up quietly
        assert!(c.send_tcp(job(53, b"query", until), std::time::Instant::now()));
        pump(&mut c, &mut s, now);
        let later = now + Duration::from(tcp::TRY) + Duration::from_secs(1);
        let (events, _) = pump(&mut c, &mut s, later);
        assert!(events.is_empty());
        assert!(c.queries.iter().all(|q| q.done));
    }
}
