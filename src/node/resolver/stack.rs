//! The resolver's own small IP stack (smoltcp): the applications' packets
//! to the resolver addresses go in, and what it answers comes out, both as
//! plain IP packets.
//!
//! It takes DNS over UDP and TCP on port 53. Other ports get a reset and
//! Port Unreachable, so that a probe for DNS over TLS (port 853), as
//! Android sends, fails right away.

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use smoltcp::{
    iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet},
    phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Packet},
};

/// The DNS port.
const PORT: u16 = 53;
/// Datagrams the UDP receive buffer holds at most, and their bytes.
const UDP_PACKETS: usize = 64;
const UDP_BYTES: usize = 64 * 1024;
/// The same for the send buffer: room for a reply to every query that
/// may be waiting (see `resolver::MAX_WAITING`), which can all fail at once.
const UDP_SEND_PACKETS: usize = 256;
const UDP_SEND_BYTES: usize = 256 * 1024;
/// Packets waiting for the stack at most (the send path's queue holds
/// more anyway).
const MAX_INPUT: usize = 256;
/// TCP connections at most (listening included): more get a reset.
pub const MAX_CONNECTIONS: usize = 64;
/// Queries per connection waiting for their answers at most: the
/// connection's further queries wait in its buffers until there's room.
pub const MAX_IN_FLIGHT: usize = 16;
/// How long a connection may sit idle (no query waiting, nothing to send)
/// before we close it (RFC 7766 suggests seconds).
pub const IDLE: Duration = Duration::from_secs(10);
/// A connection's buffers in the stack; messages are put together, and
/// replies wait, in our own (see `Connection`).
const TCP_RX: usize = 4096;
const TCP_TX: usize = 16 * 1024;
/// The length prefix of DNS messages over TCP.
const PREFIX: usize = 2;
/// Replies waiting for a connection's socket at most, in bytes, before we
/// stop reading its queries: a client that sends queries but doesn't take
/// the replies would otherwise have us keep them all. (Those in flight
/// still come on top.)
const MAX_OUTPUT: usize = TCP_TX;
/// How long a connection's replies may wait without any of them going into
/// the socket before we reset it: the client doesn't take them, though it
/// may well go on sending (which keeps the socket's own timeout away).
pub const STALLED: Duration = Duration::from_secs(30);
/// TCP connections from one address at most, in a stack for peers (see
/// `Stack::for_peers`): more get a reset, so that one peer can't have them
/// all.
pub const MAX_PER_SOURCE: usize = 8;
/// And from one peer, whatever addresses it sends from (a gateway's routed
/// networks have many).
pub const MAX_PER_PEER: usize = 16;
/// Of the packets waiting for a stack for peers, one peer's at most, and
/// their bytes: half the datagrams the UDP receive buffer holds, and a
/// quarter of their bytes, so that a peer that sends faster than we answer
/// leaves room for the others' queries. (They're taken in with every
/// `poll`, see `node::serve`: no peer asks that much at once.)
pub const PEER_INPUT: usize = UDP_PACKETS / 2;
pub const PEER_INPUT_BYTES: usize = UDP_BYTES / 4;

/// The smallest MTU IPv6 allows.
const MIN_MTU: u16 = 1280;
/// Addresses for `Stack::for_peers`, only for its interface to route from:
/// they never appear in a packet.
const DUMMY_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DUMMY_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// Where a query came from, for its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    Udp(udp::UdpMetadata),
    /// A TCP connection, by our ID for it (never reused, unlike socket
    /// handles, so that a late reply can't go to another connection).
    Tcp(u64),
}

/// A query that came in, and where it came from.
pub struct Incoming {
    pub msg: Vec<u8>,
    pub from: From,
    /// The address it was sent to.
    pub to: Option<IpAddr>,
}

/// A TCP connection (or a socket listening for one).
struct Connection {
    id: u64,
    handle: SocketHandle,
    /// What came in, until it's a complete message.
    input: Vec<u8>,
    /// Replies, with their length prefixes, that don't fit into the
    /// socket's buffer yet.
    output: VecDeque<u8>,
    /// Queries waiting for their replies.
    in_flight: usize,
    /// When it last had something to do.
    active: Instant,
    /// When `output` was last empty, or some of it went into the socket.
    drained: Instant,
    /// Whether a client has connected (it's no longer listening).
    connected: bool,
    /// The client's address, once it has connected.
    source: Option<IpAddress>,
    /// The peer it came from, in a stack for peers.
    peer: Option<Ipv6Addr>,
}

impl Connection {
    fn idle(&self) -> bool {
        self.in_flight == 0 && self.output.is_empty()
    }

    /// The next complete message that came in, if there is one.
    fn message(&mut self) -> Option<Vec<u8>> {
        let &[high, low] = self.input.first_chunk::<PREFIX>()?;
        let len = usize::from(u16::from_be_bytes([high, low]));
        let msg = self.input.get(PREFIX..PREFIX + len)?.to_vec();
        self.input.drain(..PREFIX + len);
        Some(msg)
    }
}

/// The stack, with its UDP socket and TCP connections.
pub struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    udp: SocketHandle,
    tcp: Vec<Connection>,
    next_id: u64,
    device: Packets,
    /// TCP connections from one address at most, if there's a limit.
    per_source: Option<usize>,
    /// The packets waiting from each peer, and their bytes (see
    /// `PEER_INPUT`), and the peer each of their sources belongs to: until
    /// `poll` has taken them.
    shares: HashMap<Ipv6Addr, (usize, usize)>,
    origins: HashMap<IpAddr, Ipv6Addr>,
}

impl Stack {
    /// A stack on the resolver's `addresses`, for a device with `mtu`.
    pub fn new(addresses: &[IpAddr], mtu: u16, seed: u64) -> Stack {
        Stack::with(addresses, Packets::new(mtu, false), seed)
    }

    /// A stack for peers' queries to our own addresses, whichever a packet
    /// is for (the receive path only hands over those for ours). What it
    /// sends fits into the smallest MTU, as it learns no path's.
    pub fn for_peers(seed: u64) -> Stack {
        let mut stack = Stack::with(
            &[DUMMY_V6.into(), DUMMY_V4.into()],
            Packets::new(MIN_MTU, true),
            seed,
        );
        stack.iface.set_any_ip(true);
        stack.per_source = Some(MAX_PER_SOURCE);
        stack
    }

    fn with(addresses: &[IpAddr], mut device: Packets, seed: u64) -> Stack {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for &address in addresses {
                let len = if address.is_ipv6() { 128 } else { 32 };
                // at most one per family: there's room
                let _ = addrs.push(IpCidr::new(address.into(), len));
            }
        });
        // replies go back to wherever the queries came from: on a device
        // without link layer, the gateway is only a formality
        for &address in addresses {
            let _ = match IpAddress::from(address) {
                IpAddress::Ipv4(v4) => iface.routes_mut().add_default_ipv4_route(v4),
                IpAddress::Ipv6(v6) => iface.routes_mut().add_default_ipv6_route(v6),
            };
        }
        let buffer = |packets, bytes| {
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; packets], vec![0; bytes])
        };
        let mut socket = udp::Socket::new(
            buffer(UDP_PACKETS, UDP_BYTES),
            buffer(UDP_SEND_PACKETS, UDP_SEND_BYTES),
        );
        socket
            .bind(listen_endpoint())
            .expect("a fresh socket binds");
        let mut sockets = SocketSet::new(Vec::new());
        let udp = sockets.add(socket);
        Stack {
            iface,
            sockets,
            udp,
            tcp: Vec::new(),
            next_id: 0,
            device,
            per_source: None,
            shares: HashMap::new(),
            origins: HashMap::new(),
        }
    }

    /// Take a packet from an application; `false` if too many wait already.
    pub fn input(&mut self, packet: Vec<u8>) -> bool {
        if self.device.input.len() >= MAX_INPUT {
            return false;
        }
        self.device.input.push_back(packet);
        true
    }

    /// Whether `input` takes no more for now.
    pub fn is_full(&self) -> bool {
        self.device.input.len() >= MAX_INPUT
    }

    /// `input`, for a packet that came from `peer`: `false` as well if
    /// that peer's share of the waiting packets is used up.
    pub fn input_from(&mut self, packet: Vec<u8>, peer: Ipv6Addr) -> bool {
        if self.is_full() {
            return false;
        }
        let (packets, bytes) = self.shares.entry(peer).or_default();
        if *packets >= PEER_INPUT || *bytes + packet.len() > PEER_INPUT_BYTES {
            return false;
        }
        *packets += 1;
        *bytes += packet.len();
        if let Some(source) = source(&packet) {
            self.origins.insert(source, peer);
        }
        self.input(packet)
    }

    /// Process the packets that came in, and send what's ready to go out
    /// (see `output`); returns the queries that came in.
    pub fn poll(&mut self, now: Instant) -> Vec<Incoming> {
        self.iface.poll_maintenance(now);
        // a packet at a time, each with a socket listening: every
        // connection (up to the limit) finds one
        loop {
            self.listen(now);
            let ingress = self
                .iface
                .poll_ingress_single(now, &mut self.device, &mut self.sockets);
            if ingress == PollIngressSingleResult::None {
                break;
            }
        }
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        let mut queries = Vec::new();
        while let Ok((msg, meta)) = socket.recv() {
            queries.push(Incoming {
                msg: msg.to_vec(),
                from: From::Udp(meta),
                to: meta.local_address.map(IpAddr::from),
            });
        }
        self.tcp_queries(now, &mut queries);
        // all taken: every peer's share is free again
        self.shares.clear();
        self.origins.clear();
        self.flush(now);
        queries
    }

    /// Send what's ready to go out (see `output`), e.g. the replies given
    /// since `poll`, without taking anything in: queries nobody asked for
    /// here would be lost.
    pub fn flush(&mut self, now: Instant) {
        self.tcp_replies(now);
        while self
            .iface
            .poll_egress(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
    }

    /// Keep a socket listening, within the limit.
    fn listen(&mut self, now: Instant) {
        let sockets = &self.sockets;
        let listening = self
            .tcp
            .iter()
            .any(|c| sockets.get::<tcp::Socket>(c.handle).is_listening());
        if listening || self.tcp.len() >= MAX_CONNECTIONS {
            return;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RX]),
            tcp::SocketBuffer::new(vec![0; TCP_TX]),
        );
        socket
            .listen(listen_endpoint())
            .expect("a fresh socket listens");
        // a client that stops taking our replies, or doesn't answer our
        // FIN; longer than IDLE, or closing an idle connection (the client
        // silent as long) would time out at once
        socket.set_timeout(Some(IDLE * 3));
        socket.set_nagle_enabled(false);
        let handle = self.sockets.add(socket);
        self.tcp.push(Connection {
            id: self.next_id,
            handle,
            input: Vec::new(),
            output: VecDeque::new(),
            in_flight: 0,
            active: now,
            drained: now,
            connected: false,
            source: None,
            peer: None,
        });
        self.next_id += 1;
    }

    /// The TCP connections' queries, into `queries`.
    fn tcp_queries(&mut self, now: Instant, queries: &mut Vec<Incoming>) {
        for i in 0..self.tcp.len() {
            let socket = self.sockets.get_mut::<tcp::Socket>(self.tcp[i].handle);
            if socket.is_listening() {
                continue;
            }
            if !self.tcp[i].connected {
                let source = socket.remote_endpoint().map(|e| e.addr);
                // its SYN came with this poll's packets
                let peer = source.and_then(|s| self.origins.get(&IpAddr::from(s)).copied());
                let others = self.tcp.iter().filter(|c| c.connected);
                let same_source = others.clone().filter(|c| c.source == source).count();
                let same_peer = others.filter(|c| c.peer == peer).count();
                if self.per_source.is_some_and(|max| same_source >= max)
                    || peer.is_some() && same_peer >= MAX_PER_PEER
                {
                    socket.abort();
                }
                let c = &mut self.tcp[i];
                // idle from now on, not since it started listening
                (c.connected, c.source, c.peer) = (true, source, peer);
                (c.active, c.drained) = (now, now);
            }
            let c = &mut self.tcp[i];
            // complete messages, while there's room for their replies: not
            // while the client leaves the earlier ones with us
            while c.in_flight < MAX_IN_FLIGHT && c.output.len() < MAX_OUTPUT {
                if let Some(msg) = c.message() {
                    c.in_flight += 1;
                    queries.push(Incoming {
                        msg,
                        from: From::Tcp(c.id),
                        to: socket.local_endpoint().map(|e| e.addr.into()),
                    });
                    continue;
                }
                let mut chunk = [0; TCP_RX];
                match socket.recv_slice(&mut chunk) {
                    Ok(n) if n > 0 => {
                        c.input.extend_from_slice(&chunk[..n]);
                        c.active = now;
                    }
                    _ => break,
                }
            }
        }
    }

    /// The TCP connections' replies, and the end of those that are done.
    fn tcp_replies(&mut self, now: Instant) {
        let sockets = &mut self.sockets;
        self.tcp.retain_mut(|c| {
            let socket = sockets.get_mut::<tcp::Socket>(c.handle);
            if socket.is_listening() || !c.connected {
                return true;
            }
            if c.output.is_empty() {
                c.drained = now;
            } else if socket.can_send() {
                let (front, back) = c.output.as_slices();
                let sent = socket.send_slice(front).unwrap_or(0);
                let sent = match sent == front.len() {
                    true => sent + socket.send_slice(back).unwrap_or(0),
                    false => sent,
                };
                c.output.drain(..sent);
                if sent > 0 {
                    c.active = now;
                    c.drained = now;
                }
            }
            // the client doesn't take its replies
            if !c.output.is_empty() && now >= c.drained + STALLED {
                socket.abort();
            }
            // closed by the client, or idle for too long: close our side
            // once everything is answered
            let done = socket.state() == tcp::State::CloseWait || now >= c.active + IDLE;
            if c.idle() && done {
                socket.close();
            }
            // one we reset stays until the reset went (the stack sends it
            // after this, and forgets the client then)
            let closed = match socket.state() {
                tcp::State::Closed => socket.remote_endpoint().is_none(),
                state => state == tcp::State::TimeWait,
            };
            if closed {
                sockets.remove(c.handle);
            }
            !closed
        });
    }

    /// Send the reply to a query from `from`; it goes out with the next
    /// `poll`. `false` if it's dropped: the UDP send buffer is full, or the
    /// connection is gone.
    pub fn reply(&mut self, msg: &[u8], from: From) -> bool {
        match from {
            From::Udp(meta) => {
                let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
                socket.send_slice(msg, meta).is_ok()
            }
            From::Tcp(id) => {
                let Some(c) = self.tcp.iter_mut().find(|c| c.id == id) else {
                    return false;
                };
                c.in_flight = c.in_flight.saturating_sub(1);
                let Ok(len) = u16::try_from(msg.len()) else {
                    return false;
                };
                c.output.extend(len.to_be_bytes());
                c.output.extend(msg);
                true
            }
        }
    }

    /// A query from `from` that gets no reply (it wasn't one).
    pub fn forget(&mut self, from: From) {
        if let From::Tcp(id) = from
            && let Some(c) = self.tcp.iter_mut().find(|c| c.id == id)
        {
            c.in_flight = c.in_flight.saturating_sub(1);
        }
    }

    /// The packets that are ready to go out (to the applications).
    pub fn output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.device.output)
    }

    /// How soon `poll` needs to run again (`None`: only once a packet
    /// comes in).
    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        let stack = self.iface.poll_delay(now, &self.sockets);
        let idle = self
            .tcp
            .iter()
            .filter(|c| c.idle() && !self.sockets.get::<tcp::Socket>(c.handle).is_listening())
            .map(|c| (c.active + IDLE) - now.min(c.active + IDLE))
            .min();
        let stalled = self
            .tcp
            .iter()
            .filter(|c| !c.output.is_empty())
            .map(|c| (c.drained + STALLED) - now.min(c.drained + STALLED))
            .min();
        [stack, idle, stalled].into_iter().flatten().min()
    }
}

/// An IP packet's source address.
fn source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => Some(Ipv4Addr::from(*packet.get(12..16)?.first_chunk::<4>()?).into()),
        6 => Some(Ipv6Addr::from(*packet.get(8..24)?.first_chunk::<16>()?).into()),
        _ => None,
    }
}

/// Port 53 on any of the resolver's addresses.
fn listen_endpoint() -> IpListenEndpoint {
    IpListenEndpoint {
        addr: None,
        port: PORT,
    }
}

/// Let an IPv4 packet be fragmented (clear Don't Fragment, which smoltcp
/// sets on all of them): the tunnel then fragments what's too big for the
/// path, rather than answer us that it is, which our stacks can't take in.
/// We sent it, so it's ours to decide; IPv6 packets stay as they are.
pub(crate) fn allow_fragments(packet: &mut [u8]) {
    let Ok(mut ip) = Ipv4Packet::new_checked(packet) else {
        return;
    };
    if ip.version() == 4 && ip.dont_frag() {
        ip.set_dont_frag(false);
        ip.fill_checksum();
    }
}

/// A stack's device: packets in a queue each way.
pub(crate) struct Packets {
    pub input: VecDeque<Vec<u8>>,
    pub output: Vec<Vec<u8>>,
    mtu: usize,
    /// Whether packets that come in were authenticated: then their TCP and
    /// UDP checksums aren't checked (they may be partial, see `rx`).
    authenticated: bool,
}

impl Packets {
    pub fn new(mtu: u16, authenticated: bool) -> Packets {
        Packets {
            input: VecDeque::new(),
            output: Vec::new(),
            mtu: usize::from(mtu),
            authenticated,
        }
    }
}

pub(crate) struct Rx(Vec<u8>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub(crate) struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Packets {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.input.pop_front()?;
        Some((Rx(packet), Tx(&mut self.output)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        if self.authenticated {
            caps.checksum.tcp = Checksum::Tx;
            caps.checksum.udp = Checksum::Tx;
        }
        caps
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dataplane::segment::{checksum, pseudo_header_sum};
    use std::net::Ipv6Addr;

    const RESOLVER: Ipv6Addr = super::super::IPV6;
    const APP: Ipv6Addr = Ipv6Addr::new(0xfd42, 0, 0, 0, 0, 0, 0, 2);

    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const FIN: u8 = 0x01;
    const ACK: u8 = 0x10;

    /// An IPv6 packet from the application to the resolver (for TCP, a
    /// SYN).
    pub fn packet(proto: u8, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let header = match proto {
            17 => {
                let mut udp = (8 + payload.len() as u16).to_be_bytes().to_vec();
                udp.extend_from_slice(&[0, 0]);
                udp
            }
            _ => tcp_header(SYN, 1, 0),
        };
        ip_packet(proto, src_port, dst_port, &header, payload)
    }

    /// A TCP header after the ports.
    fn tcp_header(flags: u8, seq: u32, ack: u32) -> Vec<u8> {
        let mut h = seq.to_be_bytes().to_vec();
        h.extend_from_slice(&ack.to_be_bytes());
        h.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        h
    }

    /// A TCP segment from the application's `port` to port 53.
    fn segment(port: u16, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        ip_packet(6, port, 53, &tcp_header(flags, seq, ack), payload)
    }

    fn ip_packet(
        proto: u8,
        src_port: u16,
        dst_port: u16,
        header: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut transport = src_port.to_be_bytes().to_vec();
        transport.extend_from_slice(&dst_port.to_be_bytes());
        transport.extend_from_slice(header);
        transport.extend_from_slice(payload);
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(transport.len() as u16).to_be_bytes());
        p.extend_from_slice(&[proto, 64]);
        p.extend_from_slice(&APP.octets());
        p.extend_from_slice(&RESOLVER.octets());
        p.extend_from_slice(&transport);
        let at = if proto == 17 { 46 } else { 56 };
        let sum = checksum(
            &p[40..],
            u64::from(pseudo_header_sum(&p, proto, transport.len())),
        );
        p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        p
    }

    fn stack() -> Stack {
        Stack::new(&[RESOLVER.into()], 1280, 1)
    }

    #[test]
    fn answers_udp_queries() {
        let mut s = stack();
        assert!(s.input(packet(17, 4000, 53, b"query")));
        let now = Instant::now();
        let queries = s.poll(now);
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].msg, b"query");
        assert!(s.output().is_empty());
        assert!(s.reply(b"reply", queries[0].from));
        assert!(s.poll(now).is_empty());
        let out = s.output();
        assert_eq!(out.len(), 1);
        let reply = &out[0];
        // from the resolver's port 53 to the application's port
        assert_eq!(&reply[8..24], &RESOLVER.octets());
        assert_eq!(&reply[24..40], &APP.octets());
        assert_eq!(reply[6], 17);
        assert_eq!(&reply[40..44], &[0, 53, 0x0f, 0xa0]);
        assert_eq!(&reply[48..], b"reply");
    }

    #[test]
    fn refuses_everything_else() {
        let mut s = stack();
        // DNS over TLS: reset
        s.input(packet(6, 4000, 853, b""));
        // another UDP port: Port Unreachable
        s.input(packet(17, 4000, 54, b"x"));
        // a broken checksum: nothing
        let mut broken = packet(17, 4000, 53, b"query");
        broken[46] ^= 1;
        s.input(broken);
        assert!(s.poll(Instant::now()).is_empty());
        let out = s.output();
        assert_eq!(out.len(), 2);
        let tcp = &out[0];
        assert_eq!(tcp[6], 6);
        assert_ne!(tcp[40 + 13] & 0x04, 0, "RST");
        let icmp = &out[1];
        assert_eq!((icmp[6], icmp[40], icmp[41]), (58, 1, 4));
    }

    /// A TCP segment the resolver sent: (flags, seq, ack, payload).
    fn parse_segment(p: &[u8]) -> (u8, u32, u32, Vec<u8>) {
        assert_eq!(p[6], 6);
        let t = &p[40..];
        let seq = u32::from_be_bytes(t[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(t[8..12].try_into().unwrap());
        let offset = usize::from(t[12] >> 4) * 4;
        (t[13], seq, ack, t[offset..].to_vec())
    }

    /// Connect from `port`: the resolver's next sequence number.
    fn connect(s: &mut Stack, port: u16) -> u32 {
        s.input(segment(port, SYN, 1000, 0, b""));
        s.poll(Instant::now());
        let out = s.output();
        let (flags, seq, ack, _) = parse_segment(&out[0]);
        assert_eq!((flags & (SYN | ACK), ack), (SYN | ACK, 1001));
        seq + 1
    }

    /// DNS messages, framed for TCP.
    fn framed(msgs: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for msg in msgs {
            out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            out.extend_from_slice(msg);
        }
        out
    }

    #[test]
    fn answers_over_tcp() {
        let mut s = stack();
        let ours = connect(&mut s, 5000);
        // a message in two segments, then another one
        let data = framed(&[b"first query", b"second"]);
        s.input(segment(5000, ACK, 1001, ours, &data[..5]));
        assert!(s.poll(Instant::now()).is_empty());
        s.input(segment(5000, ACK, 1006, ours, &data[5..]));
        let queries = s.poll(Instant::now());
        let msgs: Vec<&[u8]> = queries.iter().map(|q| &q.msg[..]).collect();
        assert_eq!(msgs, [&b"first query"[..], b"second"]);
        let From::Tcp(id) = queries[0].from else {
            panic!("not over TCP");
        };
        assert_eq!(queries[1].from, From::Tcp(id));
        s.output();
        // the replies, in the order they come
        assert!(s.reply(b"two", queries[1].from));
        assert!(s.reply(b"one", queries[0].from));
        s.poll(Instant::now());
        let replies: Vec<u8> = s.output().iter().flat_map(|p| parse_segment(p).3).collect();
        assert_eq!(replies, framed(&[b"two", b"one"]));
        // the client closes: so do we, everything being answered
        let client_seq = 1001 + data.len() as u32;
        s.input(segment(
            5000,
            FIN | ACK,
            client_seq,
            ours + replies.len() as u32,
            b"",
        ));
        s.poll(Instant::now());
        let out = s.output();
        assert!(out.iter().any(|p| parse_segment(p).0 & FIN != 0));
        // once the client has our FIN, it's gone: a late reply goes nowhere
        let our_fin = ours + replies.len() as u32;
        s.input(segment(5000, ACK, client_seq + 1, our_fin + 1, b""));
        s.poll(Instant::now());
        assert!(!s.reply(b"late", From::Tcp(id)));
    }

    #[test]
    fn tcp_limits() {
        let mut s = stack();
        let ours = connect(&mut s, 5000);
        let queries: Vec<Vec<u8>> = (0..=MAX_IN_FLIGHT).map(|i| vec![i as u8; 12]).collect();
        let refs: Vec<&[u8]> = queries.iter().map(|q| &q[..]).collect();
        s.input(segment(5000, ACK, 1001, ours, &framed(&refs)));
        let first = s.poll(Instant::now());
        // the last one waits until a reply leaves room
        assert_eq!(first.len(), MAX_IN_FLIGHT);
        assert!(s.poll(Instant::now()).is_empty());
        s.reply(b"r", first[0].from);
        let next = s.poll(Instant::now());
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].msg, queries[MAX_IN_FLIGHT]);
        // more connections than the limit: the last gets a reset
        let mut s = stack();
        for port in 0..=MAX_CONNECTIONS as u16 {
            s.input(segment(6000 + port, SYN, 1000, 0, b""));
        }
        s.poll(Instant::now());
        let out = s.output();
        let resets = out.iter().filter(|p| parse_segment(p).0 & RST != 0).count();
        assert_eq!((out.len(), resets), (MAX_CONNECTIONS + 1, 1));
    }

    #[test]
    fn a_flush_takes_no_queries() {
        let mut s = stack();
        let ours = connect(&mut s, 5000);
        // one more than may wait at once
        let queries: Vec<Vec<u8>> = (0..=MAX_IN_FLIGHT).map(|i| vec![i as u8; 12]).collect();
        let refs: Vec<&[u8]> = queries.iter().map(|q| &q[..]).collect();
        s.input(segment(5000, ACK, 1001, ours, &framed(&refs)));
        let now = Instant::now();
        let first = s.poll(now);
        assert_eq!(first.len(), MAX_IN_FLIGHT);
        for query in &first {
            s.reply(b"r", query.from);
        }
        // sending the replies leaves the last query for whoever asks
        s.flush(now);
        assert!(!s.output().is_empty());
        let next = s.poll(now);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].msg, queries[MAX_IN_FLIGHT]);
    }

    /// A segment like `segment`, from a client with no room for replies.
    fn segment_without_room(port: u16, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let mut header = tcp_header(ACK, seq, ack);
        header[10..12].fill(0);
        ip_packet(6, port, 53, &header, payload)
    }

    #[test]
    fn a_client_that_takes_no_replies() {
        let mut s = stack();
        let ours = connect(&mut s, 5000);
        let start = Instant::now();
        let reply = [0; 1000];
        let (mut seq, mut taken, mut from) = (1001, 0, None);
        for i in 0..200 {
            let query = framed(&[&[i as u8; 100]]);
            s.input(segment_without_room(5000, seq, ours, &query));
            seq += query.len() as u32;
            for query in s.poll(start) {
                taken += 1;
                from = Some(query.from);
                assert!(s.reply(&reply, query.from));
            }
            s.flush(start);
            s.output();
        }
        // only as many as the socket's buffer and ours hold replies for
        assert!(taken > 0);
        assert!(taken * reply.len() <= 2 * TCP_TX + reply.len());
        // it goes on sending, so the socket doesn't give up on it: we do
        assert!(s.poll_delay(start).unwrap() <= STALLED);
        let later = start + STALLED - Duration::from_secs(1);
        s.input(segment_without_room(5000, seq, ours, b""));
        s.poll(later);
        s.output();
        assert!(s.reply(b"still there", from.unwrap()));
        s.poll(start + STALLED);
        let out = s.output();
        assert!(out.iter().any(|p| parse_segment(p).0 & RST != 0));
        s.poll(start + STALLED);
        assert!(!s.reply(b"gone", from.unwrap()));
    }

    #[test]
    fn peers_have_a_limit_each() {
        let mut s = Stack::for_peers(1);
        let resets = |s: &mut Stack| {
            let out = s.output();
            out.iter().filter(|p| parse_segment(p).0 & RST != 0).count()
        };
        for port in 0..MAX_PER_SOURCE as u16 {
            s.input(segment(6000 + port, SYN, 1000, 0, b""));
            s.poll(Instant::now());
        }
        assert_eq!(resets(&mut s), 0);
        s.input(segment(7000, SYN, 1000, 0, b""));
        s.poll(Instant::now());
        assert_eq!(resets(&mut s), 1);
        // the resolver's applications all come from our own address
        let mut s = stack();
        for port in 0..=MAX_PER_SOURCE as u16 {
            s.input(segment(6000 + port, SYN, 1000, 0, b""));
            s.poll(Instant::now());
        }
        assert_eq!(resets(&mut s), 0);
    }

    #[test]
    fn closes_idle_connections() {
        let mut s = stack();
        let ours = connect(&mut s, 5000);
        s.input(segment(5000, ACK, 1001, ours, b""));
        let start = Instant::now();
        s.poll(start);
        s.output();
        assert!(s.poll_delay(start).unwrap() <= IDLE);
        s.poll(start + IDLE);
        let out = s.output();
        assert!(out.iter().any(|p| parse_segment(p).0 & FIN != 0));
    }

    #[test]
    fn a_late_first_client_is_answered() {
        let mut s = stack();
        // listening for a long time before anyone connects
        let start = Instant::now();
        s.poll(start);
        let later = start + IDLE * 2;
        s.input(segment(5000, SYN, 1000, 0, b""));
        s.poll(later);
        let (_, seq, _, _) = parse_segment(&s.output()[0]);
        s.input(segment(5000, ACK, 1001, seq + 1, b""));
        s.poll(later);
        s.input(segment(5000, ACK, 1001, seq + 1, &framed(&[b"query"])));
        let queries = s.poll(later);
        assert_eq!(queries.len(), 1);
        // the reply goes out
        assert!(s.reply(b"answer", queries[0].from));
        s.poll(later);
        let replies: Vec<u8> = s.output().iter().flat_map(|p| parse_segment(p).3).collect();
        assert_eq!(replies, framed(&[b"answer"]));
    }

    #[test]
    fn keeps_a_limit() {
        let mut s = stack();
        for _ in 0..MAX_INPUT {
            assert!(s.input(packet(17, 4000, 53, b"q")));
        }
        assert!(!s.input(packet(17, 4000, 53, b"q")));
    }

    /// `packet`, from the `n`th address in a network.
    fn from_address(mut packet: Vec<u8>, n: u16) -> Vec<u8> {
        packet[22..24].copy_from_slice(&n.to_be_bytes());
        packet
    }

    fn peer(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd42, 0, 0, 0, 0, 0, 1, n)
    }

    #[test]
    fn a_peer_leaves_room_for_the_others_queries() {
        let mut s = Stack::for_peers(1);
        // from ever new addresses and ports, as a gateway may
        let taken = (0..MAX_INPUT as u16)
            .filter(|&n| s.input_from(from_address(packet(17, 4000 + n, 53, b"flood"), n), peer(1)))
            .count();
        assert_eq!(taken, PEER_INPUT);
        assert!(s.input_from(from_address(packet(17, 4000, 53, b"query"), 500), peer(2)));
        let queries = s.poll(Instant::now());
        assert_eq!(queries.len(), PEER_INPUT + 1);
        assert_eq!(queries.last().unwrap().msg, b"query");
        // with the next packets, its share is free again
        assert!(s.input_from(packet(17, 4000, 53, b"flood"), peer(1)));
        assert_eq!(s.poll(Instant::now()).len(), 1);
        // large packets: fewer of them, and the buffer has room for others
        let large = vec![0; PEER_INPUT_BYTES / 4];
        let taken = (0..8)
            .filter(|_| s.input_from(packet(17, 4000, 53, &large), peer(1)))
            .count();
        assert_eq!(taken, 3);
        for n in 0..PEER_INPUT as u16 {
            assert!(s.input_from(packet(17, 5000 + n, 53, b"query"), peer(2)));
        }
        assert_eq!(s.poll(Instant::now()).len(), 3 + PEER_INPUT);
    }

    #[test]
    fn peers_together_keep_the_limits() {
        let mut s = Stack::for_peers(1);
        let mut taken = 0;
        for p in 0..64 {
            for n in 0..PEER_INPUT as u16 {
                taken += usize::from(s.input_from(packet(17, 4000 + n, 53, b"q"), peer(p)));
            }
        }
        assert_eq!(taken, MAX_INPUT);
        assert!(s.is_full());
        assert_eq!(s.poll(Instant::now()).len(), UDP_PACKETS);
    }

    #[test]
    fn a_peer_with_many_addresses_leaves_connections_for_others() {
        let mut s = Stack::for_peers(1);
        let resets = |s: &mut Stack| {
            let out = s.output();
            out.iter().filter(|p| parse_segment(p).0 & RST != 0).count()
        };
        let syn = |n: u16| from_address(segment(6000, SYN, 1000, 0, b""), n);
        for n in 0..MAX_PER_PEER as u16 {
            assert!(s.input_from(syn(n), peer(1)));
            s.poll(Instant::now());
        }
        assert_eq!(resets(&mut s), 0);
        // one more, from yet another address
        assert!(s.input_from(syn(100), peer(1)));
        s.poll(Instant::now());
        assert_eq!(resets(&mut s), 1);
        // other peers' still connect, up to the limit for all
        for n in 0..(MAX_CONNECTIONS - MAX_PER_PEER) as u16 {
            assert!(s.input_from(syn(200 + n), peer(2 + n)));
            s.poll(Instant::now());
        }
        assert_eq!(resets(&mut s), 0);
        assert!(s.input_from(syn(300), peer(300)));
        s.poll(Instant::now());
        assert_eq!(resets(&mut s), 1);
    }
}
