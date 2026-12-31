//! Weft's own DNS resolver (`[dns] resolver`): where it answers.
//!
//! The resolver has fixed addresses outside the overlay, one per address
//! family, which the system gets as its DNS servers, with host routes into
//! the TUN device. Applications only reach the resolver over a family the
//! device has an address of (the source of their queries), so it only
//! answers on the families of our own addresses; either answers queries for
//! any record type.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::{Receiver, Sender, TrySendError, after, bounded, never, select};

use crate::{
    dataplane::{resolver::Injector, stream::Doorbell, tun::TunDevice},
    sys::stream::{entry, readable, wait},
    util::{prefix::Prefix, stop::Stop},
};

mod compose;
pub mod overlay;
pub(crate) mod query;
pub(crate) mod stack;
mod tcp;
pub use crate::weft_enroll::zones;
pub use compose::{Question, Record};

use super::dns::{self, ServerCase};
use query::{NotForwarded, Query, RCODE_SERVFAIL};
use stack::{From, Incoming, Stack};
use zones::{Forward, Routes};

use crate::controlplane::status::{
    DnsCounters, DnsStatus, LeftOutZone, ZoneServerStatus, ZoneStatus,
};

pub use crate::weft_enroll::zones::{IPV4, IPV6};

/// The resolver's addresses, for the families of `addresses` (ours, from
/// the certificate), IPv6 first; or an error if an overlay network or a
/// route (`routes`) covers one of them: the resolver takes its packets
/// before they're routed, so a node there would be out of reach. A default
/// route (a full tunnel) covers everything, and doesn't count.
pub fn addresses(addresses: &[Prefix], routes: &[Prefix]) -> Result<Vec<IpAddr>, String> {
    let mut resolvers = Vec::new();
    for resolver in [IpAddr::V6(IPV6), IpAddr::V4(IPV4)] {
        if !addresses
            .iter()
            .any(|a| a.addr().is_ipv6() == resolver.is_ipv6())
        {
            continue;
        }
        let networks = addresses.iter().map(|a| a.network());
        let routes = routes.iter().copied().filter(|r| r.len() > 0);
        if let Some(prefix) = networks.chain(routes).find(|p| p.contains(resolver)) {
            return Err(format!(
                "the DNS resolver's address {resolver} is in {prefix}, which goes to the \
                 overlay: [dns] resolver can't be used with it"
            ));
        }
        resolvers.push(resolver);
    }
    Ok(resolvers)
}

/// The same with our addresses in each network, for a node with a TUN device
/// for each: the system reaches the resolver through the first one, so only
/// that one's families count.
pub fn first_addresses(
    per_network: &[Vec<Prefix>],
    routes: &[Prefix],
) -> Result<Vec<IpAddr>, String> {
    let mut resolvers = addresses(&per_network.concat(), routes)?;
    if let Some(first) = per_network.first() {
        let reaches = |r: &IpAddr| first.iter().any(|a| a.addr().is_ipv6() == r.is_ipv6());
        resolvers.retain(reaches);
    }
    Ok(resolvers)
}

/// Our networks' zones, as the resolver uses them (see `Zones::new`): its
/// at the start, and again on a reload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zones {
    pub forwards: Vec<Forward>,
    /// For each of `forwards`, the network whose it is; empty with a
    /// single network.
    networks: Vec<String>,
    /// Those of the servers that go through the overlay, like an
    /// application's packets to them: in one of our overlay networks or a
    /// route (a default route included). The others are asked from the
    /// node's own sockets, outside the VPN.
    overlay_servers: Vec<IpAddr>,
    /// Zones of a network that aren't used.
    left_out: Vec<LeftOutZone>,
    /// Ours in each network, the first one's first.
    addresses: Vec<Vec<Prefix>>,
}

/// One of our networks, for its zones.
pub struct ZoneNetwork<'a> {
    pub name: Option<&'a str>,
    /// Its `[[dns.forward]]`, the bundle's accepted ones included.
    pub forwards: &'a [Forward],
    /// Ours in it.
    pub addresses: &'a [Prefix],
}

impl Zones {
    /// The zones of `networks`, the first one first, with our `routes` and
    /// a gateway of each. A zone several networks have is the first one's
    /// among them. A network can't send the names' queries into another
    /// one: its zones whose servers are there, or behind a gateway there,
    /// are left out (but for a default route, which all else goes through,
    /// too). An error if a server is our own address, or we have no address
    /// of its family to ask it from.
    pub fn new(networks: &[ZoneNetwork], routes: &[(Prefix, IpAddr)]) -> Result<Zones, String> {
        let mut zones = Zones {
            addresses: networks.iter().map(|n| n.addresses.to_vec()).collect(),
            ..Zones::default()
        };
        let several = networks.len() > 1;
        let name = |i: usize| networks[i].name.unwrap_or("at the top").to_string();
        let prefixes: Vec<Prefix> = routes.iter().map(|&(r, _)| r).collect();
        let ours: Vec<Prefix> = networks.iter().flat_map(|n| n.addresses).copied().collect();
        let mut taken: HashMap<&String, usize> = HashMap::new();
        for (i, network) in networks.iter().enumerate() {
            for forward in network.forwards {
                let elsewhere = elsewhere(forward, i, &zones.addresses, routes, name);
                let mut used = Vec::new();
                for zone in &forward.zones {
                    let reason = match (&elsewhere, taken.get(zone)) {
                        (Some(reason), _) => reason.clone(),
                        (None, Some(&other)) => format!("the network {} has it", name(other)),
                        (None, None) => {
                            taken.insert(zone, i);
                            used.push(zone.clone());
                            continue;
                        }
                    };
                    zones.left_out.push(LeftOutZone {
                        zone: zone.clone(),
                        network: name(i),
                        reason,
                    });
                }
                if used.is_empty() {
                    continue;
                }
                for &server in &forward.servers {
                    if in_overlay(server, network.addresses, &ours, &prefixes)?
                        && !zones.overlay_servers.contains(&server)
                    {
                        zones.overlay_servers.push(server);
                    }
                }
                zones.forwards.push(Forward {
                    zones: used,
                    ..forward.clone()
                });
                if several {
                    zones.networks.push(name(i));
                }
            }
        }
        Ok(zones)
    }

    /// Say which zones aren't used.
    pub fn log(&self) {
        for z in &self.left_out {
            log::warn!(
                zone = z.zone.as_str(), network = z.network.as_str(), reason = z.reason.as_str();
                "a network's DNS zone is left out"
            );
        }
    }
}

/// Why `forward`, zones of the network `at`, can't be asked for: one of the
/// servers is in another network, or behind a gateway there (see
/// `Zones::new`, also for `routes`). `addresses` are ours in each network.
fn elsewhere(
    forward: &Forward,
    at: usize,
    addresses: &[Vec<Prefix>],
    routes: &[(Prefix, IpAddr)],
    name: impl Fn(usize) -> String,
) -> Option<String> {
    let contains = |i: usize, addr| addresses[i].iter().any(|a| a.contains(addr));
    let find = |addr| (0..addresses.len()).find(|&i| contains(i, addr));
    let gateway = |server| {
        let routes = routes.iter().filter(|(r, _)| r.contains(server));
        let (route, via) = routes.max_by_key(|(r, _)| r.len())?;
        (route.len() > 0).then_some(*via)
    };
    forward.servers.iter().find_map(|&server| {
        if contains(at, server) {
            return None;
        }
        if let Some(other) = find(server) {
            let name = name(other);
            return Some(format!("its server {server} is in the network {name}"));
        }
        let other = find(gateway(server)?).filter(|&other| other != at)?;
        let name = name(other);
        Some(format!(
            "its server {server} is behind a gateway in the network {name}"
        ))
    })
}

/// Whether `forward`, zones of the network `at`, can be used at all (see
/// `elsewhere` for the arguments), or why not: see `Zones::new`.
pub fn check_servers(
    forward: &Forward,
    at: usize,
    addresses: &[Vec<Prefix>],
    routes: &[(Prefix, IpAddr)],
    name: impl Fn(usize) -> String,
) -> Result<(), String> {
    if let Some(reason) = elsewhere(forward, at, addresses, routes, name) {
        return Err(reason);
    }
    let prefixes: Vec<Prefix> = routes.iter().map(|&(r, _)| r).collect();
    let ours = addresses.concat();
    let mut servers = forward.servers.iter();
    servers.try_for_each(|&s| in_overlay(s, &addresses[at], &ours, &prefixes).map(|_| ()))
}

/// Whether a zone's `server` is asked through the overlay: it's in a
/// network of `addresses`, ours in the zone's, or in one of `routes`. An
/// error if it's our own address, or there's none of its family among
/// `all` of ours to ask it from.
fn in_overlay(
    server: IpAddr,
    addresses: &[Prefix],
    all: &[Prefix],
    routes: &[Prefix],
) -> Result<bool, String> {
    if addresses.iter().any(|a| a.addr() == server) {
        return Err(format!(
            "[[dns.forward]] server {server} is our own address"
        ));
    }
    if addresses.iter().any(|a| a.contains(server)) {
        return Ok(true);
    }
    let Some(route) = routes.iter().find(|r| r.contains(server)) else {
        return Ok(false);
    };
    let mut all = all.iter().map(|a| a.addr());
    if !all.any(|a| a.is_ipv6() == server.is_ipv6()) {
        return Err(format!(
            "[[dns.forward]] server {server} is in {route}, which goes to the overlay, but we \
             have no address of its family to ask it from"
        ));
    }
    Ok(true)
}

/// Whether the resolver can run here, or why not: something must send the
/// system's queries to it. On Android and iOS, the app does; elsewhere, we
/// set up the system's DNS ourselves (see `sys::dns`).
pub fn check() -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return Ok(());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::sys::dns::check()
}

/// `servers` (the system's, or `dns_servers`) without those that would ask
/// us again: the resolver itself, and systemd-resolved, which sends the
/// zones' names here.
pub fn usual_servers(servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let asks_us: [IpAddr; 4] = [
        IPV6.into(),
        IPV4.into(),
        Ipv4Addr::new(127, 0, 0, 53).into(),
        Ipv4Addr::new(127, 0, 0, 54).into(),
    ];
    let usual = servers.iter().filter(|s| !asks_us.contains(&s.ip()));
    usual.copied().collect()
}

/// New zones on their way to the resolver at most.
pub const ZONES_QUEUE: usize = 4;

/// Queries waiting for upstream at most; more get SERVFAIL.
pub const MAX_WAITING: usize = 256;
/// How long a query waits for upstream at most: the application has given
/// up long before (Android's resolver tries each server for 5 s at most).
const WAIT: Duration = Duration::from_secs(10);

/// A query for the underlying network's resolvers, as the application
/// sent it, under an ID for its answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: u64,
    pub msg: Vec<u8>,
}

/// The answer to an `Ask` with its ID: the reply as it came, or `None` if
/// there's none (the resolvers failed, or none could be reached).
type Answer = (u64, Option<Vec<u8>>);

/// The resolver's upstream, for whoever asks the underlying network's
/// resolvers for it (on Android, the app, with `DnsResolver.rawQuery`; on
/// iOS, its extension, with `DNSServiceQueryRecord`, see `compose`): it takes the queries, and hands back the answers.
#[derive(Clone)]
pub struct Upstream {
    queries: Receiver<Ask>,
    answers: Sender<Answer>,
}

impl Upstream {
    /// The next query to ask; blocks until there is one. `None` once the
    /// resolver has stopped.
    pub fn next(&self) -> Option<Ask> {
        self.queries.recv().ok()
    }

    /// The answer to a query (`None`: failed).
    pub fn answer(&self, id: u64, reply: Option<Vec<u8>>) {
        // too many: that query waits until it's given up
        let _ = self.answers.try_send((id, reply));
    }
}

/// The resolver's side of its upstream.
pub struct Asking {
    queries: Sender<Ask>,
    answers: Receiver<Answer>,
}

/// How the resolver asks servers itself.
pub struct Own {
    /// The underlying network's resolvers, if we ask them, instead of
    /// whoever has the `Upstream`: everywhere but in the apps, which ask
    /// the system.
    pub servers: Option<Vec<SocketAddr>>,
    /// Others, once the network changed.
    pub new_servers: Receiver<Vec<SocketAddr>>,
}

/// A new upstream: the resolver's side, and the other.
pub fn upstream() -> (Asking, Upstream) {
    let (queries_tx, queries) = bounded(MAX_WAITING);
    let (answers, answers_rx) = bounded(MAX_WAITING);
    let asking = Asking {
        queries: queries_tx,
        answers: answers_rx,
    };
    (asking, Upstream { queries, answers })
}

/// How long each of a zone's servers gets to answer, before the next one
/// is asked (or the underlying network's resolvers); over TCP, `tcp::TRY`.
const ZONE_TRY: Duration = Duration::from_secs(1);

/// How long each of the underlying network's resolvers gets, if we ask
/// them: they may have to ask others first.
const USUAL_TRY: Duration = Duration::from_secs(2);

/// How long clients may keep an answer the fallback gave, in seconds: the
/// zone's servers may know the name soon. A device that was off comes back,
/// while the public DNS lets clients keep "no such name" for a day.
const FALLBACK_TTL: u32 = 10;

/// A query waiting for its answer.
struct Waiting {
    query: Query,
    from: From,
    since: Instant,
    stage: Stage,
    /// The last reply from a zone's server that didn't know the name, for
    /// the client if nobody else answers.
    last: Option<Vec<u8>>,
    /// Asked upstream because its zone's servers don't know the name.
    fell_back: bool,
    /// The question as we spelled it for the server we ask, if the reply
    /// must have the same upper and lower case (see `spell`).
    spelled: Option<Vec<u8>>,
}

/// Who a waiting query waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The underlying network's resolvers.
    Upstream,
    /// The `server`th server of the `forward`th forward (or, one past the
    /// last, of the underlying network's, see `Own`), under our `id`,
    /// until `until`; over TCP if `tcp` (as the client asked). The query
    /// started at the `first`th.
    Zone {
        forward: usize,
        server: usize,
        first: usize,
        id: u16,
        until: Instant,
        tcp: bool,
    },
}

/// What tells replies over UDP apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ZoneId {
    /// Whether the server was asked through the overlay: its reply must
    /// come back that way, or anyone in the local network could send one
    /// from its address, past the tunnel (and the other way round).
    overlay: bool,
    server: SocketAddr,
    id: u16,
}

/// A query for a zone's server, to send.
struct Out {
    /// The waiting query's.
    key: u64,
    /// Whose socket it goes out from, if from one of the node's own (see
    /// `ZoneSockets`): this query's.
    socket: Option<Owner>,
    server: SocketAddr,
    id: u16,
    msg: Vec<u8>,
    until: Instant,
    tcp: bool,
    /// Through the overlay (see `overlay`), or from the node's own sockets.
    overlay: bool,
}

/// The resolver's way to zones' servers in the overlay: its stack, the way
/// into the send path, and the replies the receive path took out.
pub struct Overlay<'n, 'a> {
    pub client: overlay::Clients,
    pub injector: Injector<'n, 'a>,
    pub replies: Receiver<Vec<u8>>,
}

impl<'n, 'a> Overlay<'n, 'a> {
    /// The way into the overlay, from the `reserved` ports on our
    /// addresses, for a device with `mtu`.
    pub fn new(
        injector: Injector<'n, 'a>,
        replies: Receiver<Vec<u8>>,
        reserved: overlay::Reserved,
        mtu: u16,
    ) -> Overlay<'n, 'a> {
        let mut seed = [0; 8];
        // only for TCP's initial sequence numbers
        let _ = SystemRandom::new().fill(&mut seed);
        Overlay {
            client: overlay::Clients::new(reserved, mtu, u64::from_ne_bytes(seed)),
            injector,
            replies,
        }
    }

    /// Hand the stack's packets to the send path; those that don't fit
    /// are dropped (the stack sends again, or the next server is asked).
    fn inject(&mut self) {
        let packets = self.client.output();
        let mut rest = &packets[..];
        while !rest.is_empty() {
            let sent = self.injector.send(rest);
            if sent == 0 {
                break;
            }
            rest = &rest[sent..];
        }
    }
}

/// Queries to zones' servers outside the overlay that wait for a reply
/// over UDP at once, at most: each has a socket of its own, out of the
/// descriptors left for everything but connections (see
/// `websocket::max_connections`). More can't go, as over TCP (see
/// `tcp::WORKERS`).
pub const MAX_ZONE_SOCKETS: usize = 64;

/// The largest datagram taken from a zone's server (what we offer with
/// EDNS, as `dns::receive` takes).
const RECEIVE_SIZE: usize = query::EDNS_UDP_SIZE as usize;

/// How long the receiving thread waits at most before it looks again: the
/// stop and the doorbell wake it anyway.
const RECEIVE_WAIT: Duration = Duration::from_secs(60);

/// The query a socket was opened for: its server (see `sender`) and ID.
type Owner = (SocketAddr, u16);

/// A datagram that came to one of the node's own sockets for the zones'
/// servers: to the socket of the query `own`, or to a shared one.
#[derive(Debug)]
pub struct ZoneReply {
    own: Option<Owner>,
    from: SocketAddr,
    msg: Vec<u8>,
}

impl ZoneReply {
    fn via(&self) -> Via {
        self.own.map_or(Via::Shared, Via::Own)
    }
}

/// How a query went to its zone's server, and how a datagram from one
/// came: a reply only counts the way its query went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// Through the overlay: anyone in the local network could send one from
    /// the server's address, past the tunnel (and the other way round).
    Overlay,
    /// A socket opened for this query alone, connected to its server.
    Own(Owner),
    /// A socket all such queries share, where they can't have their own.
    Shared,
}

/// How `ZoneSockets::send` sent a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Own,
    Shared,
}

/// The queries' own sockets, and a count of the changes to them, for the
/// receiving thread to notice.
#[derive(Default)]
struct Open {
    sockets: Vec<(Owner, Arc<UdpSocket>)>,
    changes: u64,
}

/// The sockets for the zones' servers (see `zones`) outside the overlay.
/// Each query gets a new one, connected to its server and closed once the
/// query is done with it: the system gives it a port nobody can tell
/// beforehand, and only passes on what comes from the server's address.
/// That takes no `bind`, which the sandbox forbids. Where the system
/// refuses even that, queries share one socket per address family, made
/// at startup, whose port stays.
pub struct ZoneSockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    /// Wakes the receiving thread when `open` changed. None: no socket is
    /// opened, as nobody could wait for it.
    bell: Option<Doorbell>,
    open: Mutex<Open>,
    /// Opens a query's socket (`connected`; tests have others).
    connect: fn(SocketAddr) -> io::Result<UdpSocket>,
    /// Whether we said that queries share a port.
    warned: AtomicBool,
}

/// A new non-blocking UDP socket of the family of `server`, connected to
/// it and kept out of the tunnel like our other connections: all of it
/// allowed in the sandbox (no `bind`, the port comes with `connect`).
fn connected(server: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(
        Domain::for_address(server),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    crate::sys::underlay::exempt(&socket, server);
    socket.set_nonblocking(true)?;
    socket.connect(&server.into())?;
    Ok(socket.into())
}

impl ZoneSockets {
    /// The shared sockets for both families, on random ports (either may
    /// fail, e.g. without IPv6), and what the queries' own need:
    /// non-blocking, for `receive`, which drains them and then waits for
    /// them or the stop. Before the sandbox.
    pub fn new() -> ZoneSockets {
        let bind = |addr: &str| {
            let socket = UdpSocket::bind(addr).ok()?;
            socket.set_nonblocking(true).ok()?;
            let socket = Arc::new(socket);
            crate::sys::underlay::follow(&socket);
            Some(socket)
        };
        let bell = Doorbell::new()
            .inspect_err(|e| {
                log::warn!(
                    error:% = e;
                    "DNS queries to zones' servers outside the overlay all leave from the same \
                     port: nothing to wake their receiving thread with"
                );
            })
            .ok();
        ZoneSockets {
            v4: bind("0.0.0.0:0"),
            v6: bind("[::]:0"),
            bell,
            ..ZoneSockets::none()
        }
    }

    /// No sockets: for a node without the resolver.
    pub fn none() -> ZoneSockets {
        ZoneSockets {
            v4: None,
            v6: None,
            bell: None,
            open: Mutex::default(),
            connect: connected,
            warned: AtomicBool::new(false),
        }
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The receiving thread has other sockets to wait for now.
    fn changed(&self, mut open: MutexGuard<'_, Open>) {
        open.changes += 1;
        drop(open);
        if let Some(bell) = &self.bell {
            bell.ring();
        }
    }

    /// Send a query to a zone's server, from a new socket for `owner`
    /// alone, or from the shared one if that can't be opened. None if it
    /// can't go: the server is out of reach, or too many wait already.
    fn send(&self, owner: Owner, server: SocketAddr, msg: &[u8]) -> Option<Sent> {
        let mut failed = None;
        if self.bell.is_some() {
            // not from the shared one instead: whoever can make us ask
            // could choose the port that way
            if self.open().sockets.len() >= MAX_ZONE_SOCKETS {
                return None;
            }
            let socket = (self.connect)(server).and_then(|s| s.send(msg).map(|_| s));
            match socket {
                Ok(socket) => {
                    let mut open = self.open();
                    open.sockets.push((owner, Arc::new(socket)));
                    self.changed(open);
                    return Some(Sent::Own);
                }
                Err(e) => failed = Some(e),
            }
        }
        let shared = match server {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => &self.v6,
        };
        // a server out of reach fails here too, and isn't the sockets' fault
        shared.as_ref()?.send_to(msg, server).ok()?;
        if let Some(e) = failed
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            log::warn!(
                error:% = e;
                "can't open a socket for a DNS query: while that lasts, queries to zones' \
                 servers outside the overlay all leave from the same port"
            );
        }
        Some(Sent::Shared)
    }

    /// Close the sockets of `owners`, whose queries are done with them, and
    /// forget those.
    fn close(&self, owners: &mut Vec<Owner>) {
        if owners.is_empty() {
            return;
        }
        let mut open = self.open();
        open.sockets.retain(|(owner, _)| !owners.contains(owner));
        owners.clear();
        // the receiving thread still holds them, until it looks
        self.changed(open);
    }
}

/// Pass the datagrams arriving on the zones' sockets on to the resolver,
/// each with the socket it came to, until stopped (in a thread of its
/// own). Never blocks on the resolver: if it's behind, datagrams are
/// dropped, like lost ones.
pub fn receive(sockets: &ZoneSockets, replies: &Sender<ZoneReply>, stop: &Stop) {
    let mut buf = vec![0; RECEIVE_SIZE];
    let shared = sockets.v4.iter().chain(&sockets.v6);
    let shared: Vec<_> = shared.map(|s| (None, s.clone())).collect();
    while !stop.is_stopped() {
        let (changes, mut all) = {
            let open = sockets.open();
            let own = open.sockets.iter();
            let own: Vec<_> = own.map(|(o, s)| (Some(*o), s.clone())).collect();
            (open.changes, own)
        };
        all.extend(shared.iter().cloned());
        if let Some(bell) = &sockets.bell {
            bell.sleep();
        }
        // unless they changed since: the doorbell only rings for a sleeper
        if sockets.open().changes == changes {
            let mut entries = vec![entry(stop.event(), true, false)];
            entries.extend(sockets.bell.iter().map(|b| entry(b.socket(), true, false)));
            entries.extend(all.iter().map(|(_, s)| entry(&**s, true, false)));
            let waited = wait(&mut entries, RECEIVE_WAIT);
            // the sockets come last
            let first = entries.len() - all.len();
            let ready: Vec<bool> = entries[first..].iter().map(readable).collect();
            drop(entries);
            let ready = all.into_iter().zip(ready).filter(|(_, ready)| *ready);
            all = match waited {
                Ok(()) => ready.map(|(socket, _)| socket).collect(),
                Err(_) => Vec::new(),
            };
        }
        if let Some(bell) = &sockets.bell {
            bell.awake();
        }
        for (own, socket) in &all {
            // an error (e.g. nobody at the server's port) ends it as well
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                let reply = ZoneReply {
                    own: *own,
                    from,
                    msg: buf[..len].to_vec(),
                };
                if let Err(TrySendError::Disconnected(_)) = replies.try_send(reply) {
                    return;
                }
            }
        }
    }
}

/// The resolver's thread: takes its packets from the send path (see
/// `dataplane::resolver`) into its stack, on its `addresses`, sends their
/// queries to the zones' servers (`zones`, and later those from
/// `new_zones`: in the overlay through `overlay`, the others through
/// `zone_sockets`, whose datagrams come in on `zone_replies`) or upstream,
/// and writes what it answers into `device` (with `mtu`), until `quit`
/// closes.
#[allow(clippy::too_many_arguments)]
pub fn run(
    addresses: &[IpAddr],
    mtu: u16,
    device: &TunDevice,
    packets: Receiver<Vec<u8>>,
    upstream: Asking,
    zones: Zones,
    new_zones: Receiver<Zones>,
    zone_sockets: &ZoneSockets,
    zone_replies: Receiver<ZoneReply>,
    mut own: Own,
    mut overlay: Option<Overlay>,
    status: Receiver<Sender<DnsStatus>>,
    quit: Receiver<()>,
) {
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers and ports
    let _ = SystemRandom::new().fill(&mut seed);
    let mut stack = Stack::new(addresses, mtu, u64::from_ne_bytes(seed));
    if let Some(o) = &mut overlay {
        o.client.set_networks(&zones.addresses);
    }
    let mut resolver = Resolver::new(upstream, zones);
    resolver.usual = own.servers.take();
    let mut tcp = tcp::Pool::new();
    let overlay_replies = overlay.as_ref().map_or_else(never, |o| o.replies.clone());
    loop {
        let now = Instant::now();
        let smol = smoltcp::time::Instant::now();
        for query in stack.poll(smol) {
            resolver.ask(&mut stack, query, now);
        }
        if let Some(o) = &mut overlay {
            resolver.overlay_events(&mut stack, o.client.poll(smol), now);
        }
        while let Ok(answer) = resolver.upstream.answers.try_recv() {
            resolver.answer(&mut stack, answer);
        }
        while let Ok(reply) = zone_replies.try_recv() {
            resolver.zone_reply(&mut stack, reply.via(), reply.from, &reply.msg, now);
        }
        while let Ok(done) = tcp.done.try_recv() {
            resolver.tcp_reply(&mut stack, done, now);
        }
        resolver.expire(&mut stack, now);
        // what can't go fails over to the next at once
        while !resolver.zone_out.is_empty() {
            // first: a new query may be the next owner of a closed socket
            zone_sockets.close(&mut resolver.closed);
            for out in std::mem::take(&mut resolver.zone_out) {
                let job = |out: Out| tcp::Job {
                    key: out.key,
                    id: out.id,
                    server: out.server,
                    msg: out.msg,
                    until: out.until,
                };
                let key = out.key;
                let sent = match (&mut overlay, out.overlay, out.tcp) {
                    (Some(o), true, true) => o.client.send_tcp(job(out), now),
                    (Some(o), true, false) => o.client.send_udp(out.server, &out.msg),
                    (None, true, _) => false,
                    (_, false, true) => tcp.send(job(out)),
                    (_, false, false) => resolver.send(zone_sockets, &out),
                };
                if !sent {
                    resolver.silent(&mut stack, key, now);
                }
            }
        }
        zone_sockets.close(&mut resolver.closed);
        // send the queries into the overlay (it only answers packets that
        // came in, and those were all taken above)
        if let Some(o) = &mut overlay {
            let events = o.client.poll(smol);
            resolver.overlay_events(&mut stack, events, now);
            o.inject();
        }
        // send the replies
        stack.flush(smol);
        for packet in stack.output() {
            // e.g. the system's queue is full: the application asks again
            device.write_packet(&packet);
        }
        let delay = stack
            .poll_delay(smoltcp::time::Instant::now())
            .map(Duration::from);
        let overlay_delay = overlay.as_mut().and_then(|o| {
            o.client
                .poll_delay(smoltcp::time::Instant::now())
                .map(Duration::from)
        });
        // queries that came up since they were sent: at once
        let queued = (!resolver.zone_out.is_empty()).then_some(Duration::ZERO);
        let delay = [
            delay,
            resolver.next_deadline(Instant::now()),
            overlay_delay,
            queued,
        ]
        .into_iter()
        .flatten()
        .min();
        let timer = delay.map_or_else(never, after);
        select! {
            recv(packets) -> packet => {
                let Ok(packet) = packet else { return };
                stack.input(packet);
                // and whatever else is there
                while let Ok(packet) = packets.try_recv() {
                    if !stack.input(packet) {
                        break;
                    }
                }
            }
            recv(resolver.upstream.answers) -> answer => {
                // sent with the next poll
                if let Ok(answer) = answer {
                    resolver.answer(&mut stack, answer);
                }
            }
            recv(zone_replies) -> reply => {
                if let Ok(reply) = reply {
                    let (via, now) = (reply.via(), Instant::now());
                    resolver.zone_reply(&mut stack, via, reply.from, &reply.msg, now);
                }
            }
            recv(overlay_replies) -> packet => {
                // handled with the next poll
                if let (Ok(packet), Some(o)) = (packet, &mut overlay) {
                    o.client.input(packet);
                    while let Ok(packet) = o.replies.try_recv() {
                        if !o.client.input(packet) {
                            break;
                        }
                    }
                }
            }
            recv(own.new_servers) -> servers => {
                match servers {
                    Ok(servers) => resolver.new_usual(&mut stack, servers, Instant::now()),
                    Err(_) => own.new_servers = never(),
                }
            }
            recv(tcp.done) -> done => {
                if let Ok(done) = done {
                    resolver.tcp_reply(&mut stack, done, Instant::now());
                }
            }
            recv(status) -> answer => {
                if let Ok(answer) = answer {
                    let _ = answer.try_send(resolver.status());
                }
            }
            recv(new_zones) -> zones => {
                // the queries go out with the next round
                if let Ok(zones) = zones {
                    if let Some(o) = &mut overlay {
                        o.client.set_networks(&zones.addresses);
                    }
                    resolver.update(&mut stack, zones, Instant::now());
                }
            }
            recv(quit) -> _ => return,
            recv(timer) -> _ => {}
        }
    }
}

/// The queries on their way to their answers.
struct Resolver {
    upstream: Asking,
    zones: Zones,
    /// For each forward, the server that queries start at: the first one,
    /// until it stays silent, then the next one, and so on. So a server
    /// that's gone only delays the queries on their way by then. The last
    /// one is for `usual`.
    current: Vec<usize>,
    /// The underlying network's resolvers, if we ask them (see `Own`):
    /// like the servers of one more forward, after the others.
    usual: Option<Vec<SocketAddr>>,
    routes: Routes,
    waiting: HashMap<u64, Waiting>,
    next_id: u64,
    /// Queries waiting for zones' servers over UDP, and the way each went.
    zone_ids: HashMap<ZoneId, (u64, Via)>,
    /// The queries that are done with their own sockets (see
    /// `ZoneSockets`), to close.
    closed: Vec<Owner>,
    /// The servers outside the overlay that changed the case of names (see
    /// `spell`).
    case: HashMap<SocketAddr, ServerCase>,
    /// Queries to send to zones' servers.
    zone_out: Vec<Out>,
    counters: DnsCounters,
    random: SystemRandom,
}

impl Resolver {
    fn new(upstream: Asking, zones: Zones) -> Resolver {
        Resolver {
            upstream,
            routes: Routes::new(&zones.forwards),
            current: vec![0; zones.forwards.len() + 1],
            zones,
            usual: None,
            waiting: HashMap::new(),
            next_id: 0,
            zone_ids: HashMap::new(),
            closed: Vec::new(),
            case: HashMap::new(),
            zone_out: Vec::new(),
            counters: DnsCounters::default(),
            random: SystemRandom::new(),
        }
    }

    /// New zones (if they are): the queries waiting for zones' servers
    /// start over under them (those waiting for upstream keep waiting).
    fn update(&mut self, stack: &mut Stack, zones: Zones, now: Instant) {
        let old = std::mem::replace(&mut self.zones, zones);
        if old.forwards == self.zones.forwards
            && old.overlay_servers == self.zones.overlay_servers
            && old.addresses == self.zones.addresses
        {
            return;
        }
        self.routes = Routes::new(&self.zones.forwards);
        self.current = vec![0; self.zones.forwards.len() + 1];
        self.start_over(stack, now);
    }

    /// Other resolvers of the underlying network, if we ask them.
    fn new_usual(&mut self, stack: &mut Stack, servers: Vec<SocketAddr>, now: Instant) {
        if self.usual.as_ref() == Some(&servers) {
            return;
        }
        self.usual = Some(servers);
        self.current[self.zones.forwards.len()] = 0;
        self.start_over(stack, now);
    }

    /// Route the queries that wait for a server again: there are others
    /// now.
    fn start_over(&mut self, stack: &mut Stack, now: Instant) {
        // late replies to the old queries are dropped
        for (_, (_, via)) in self.zone_ids.drain() {
            if let Via::Own(owner) = via {
                self.closed.push(owner);
            }
        }
        let mut keys: Vec<u64> = self
            .waiting
            .iter()
            .filter(|(_, w)| w.stage != Stage::Upstream)
            .map(|(&key, _)| key)
            .collect();
        keys.sort_unstable();
        for key in keys {
            let Some(waiting) = self.waiting.get_mut(&key) else {
                continue;
            };
            waiting.last = None;
            // until routed again: nothing refers to the old zones
            waiting.stage = Stage::Upstream;
            waiting.fell_back = false;
            match self.routes.route(&waiting.query.name, waiting.query.qtype) {
                Some(forward) => self.try_first(stack, key, forward, now),
                None => self.ask_upstream(stack, key, now),
            }
        }
    }

    /// The zones and counters, for `weft status`.
    fn status(&self) -> DnsStatus {
        let forwards = self.zones.forwards.iter().enumerate();
        let zones = forwards
            .map(|(i, f)| ZoneStatus {
                network: self.zones.networks.get(i).cloned(),
                zones: f.zones.clone(),
                servers: f
                    .servers
                    .iter()
                    .map(|s| ZoneServerStatus {
                        address: s.to_string(),
                        overlay: self.zones.overlay_servers.contains(s),
                    })
                    .collect(),
                fallback: f.fallback,
            })
            .collect();
        DnsStatus {
            zones,
            left_out: self.zones.left_out.clone(),
            counters: self.counters,
        }
    }

    /// A query that came in: to its zone's servers or upstream, or an
    /// answer of our own.
    fn ask(&mut self, stack: &mut Stack, Incoming { msg, from, .. }: Incoming, now: Instant) {
        let query = match Query::parse(&msg) {
            Ok(query) => query,
            Err(NotForwarded::Reply(reply)) => {
                stack.reply(&reply, from);
                return;
            }
            Err(NotForwarded::Drop) => {
                stack.forget(from);
                return;
            }
        };
        self.counters.queries += 1;
        if self.waiting.len() >= MAX_WAITING {
            self.counters.servfail += 1;
            stack.reply(&query.error(RCODE_SERVFAIL), from);
            return;
        }
        let key = self.next_id;
        self.next_id += 1;
        let forward = self.routes.route(&query.name, query.qtype);
        self.waiting.insert(
            key,
            Waiting {
                query,
                from,
                since: now,
                stage: Stage::Upstream,
                last: None,
                fell_back: false,
                spelled: None,
            },
        );
        match forward {
            Some(forward) => self.try_first(stack, key, forward, now),
            None => self.ask_upstream(stack, key, now),
        }
    }

    /// Ask the underlying network's resolvers.
    fn ask_upstream(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        match &self.usual {
            // a network without any, or no network
            Some(servers) if servers.is_empty() => {
                self.finish(stack, key, None);
                return;
            }
            Some(_) => {
                self.try_first(stack, key, self.zones.forwards.len(), now);
                return;
            }
            None => {}
        }
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        waiting.stage = Stage::Upstream;
        let ask = Ask {
            id: key,
            msg: waiting.query.msg.clone(),
        };
        if self.upstream.queries.try_send(ask).is_err() {
            self.answer(stack, (key, None));
        }
    }

    /// Ask the `forward`th forward's servers, from the current one on.
    fn try_first(&mut self, stack: &mut Stack, key: u64, forward: usize, now: Instant) {
        let first = self.current[forward];
        self.try_server(stack, key, forward, first, first, now);
    }

    /// Ask the `server`th server of the `forward`th forward, for a query
    /// that started at the `first`th.
    fn try_server(
        &mut self,
        stack: &mut Stack,
        key: u64,
        forward: usize,
        server: usize,
        first: usize,
        now: Instant,
    ) {
        let address = self.server_address(forward, server);
        let overlay = self.in_overlay(forward, address);
        let Some(id) = self.random_id(address, overlay) else {
            self.answer(stack, (key, None));
            return;
        };
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        // a reply over TCP comes on its own connection: no ID to look up
        let tcp = matches!(waiting.from, From::Tcp(_));
        let mut msg = waiting.query.upstream(id);
        // nobody else gets to answer in the overlay, or over TCP
        waiting.spelled = None;
        let same_case = self
            .case
            .get(&sender(address))
            .is_some_and(|c| c.lowercase(now));
        if !tcp && !overlay && !same_case {
            let question = query::HEADER_LEN..waiting.query.question_end();
            spell(&mut msg[question.clone()], &self.random);
            waiting.spelled = Some(msg[question].to_vec());
        }
        let until = now
            + match (tcp, forward == self.zones.forwards.len()) {
                (true, _) => tcp::TRY,
                (false, true) => USUAL_TRY,
                (false, false) => ZONE_TRY,
            };
        waiting.stage = Stage::Zone {
            forward,
            server,
            first,
            id,
            until,
            tcp,
        };
        // a socket of its own, unless it turns out that there's none
        let owner = (sender(address), id);
        let via = match overlay {
            true => Via::Overlay,
            false => Via::Own(owner),
        };
        if !tcp {
            self.zone_ids
                .insert(zone_id(overlay, address, id), (key, via));
        }
        self.zone_out.push(Out {
            key,
            socket: (!tcp && !overlay).then_some(owner),
            server: address,
            id,
            msg,
            until,
            tcp,
            overlay,
        });
    }

    /// Ask the same server again over TCP: its reply didn't keep the
    /// question's case (see `spell`), so it could be anyone's.
    fn ask_over_tcp(&mut self, key: u64, now: Instant) {
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            id,
            until,
            tcp,
            ..
        } = &mut waiting.stage
        else {
            return;
        };
        (*until, *tcp) = (now + tcp::TRY, true);
        let (forward, server, id, until) = (*forward, *server, *id, *until);
        waiting.spelled = None;
        let msg = waiting.query.upstream(id);
        let address = self.server_address(forward, server);
        let overlay = self.in_overlay(forward, address);
        self.forget(key, forward, server, id);
        self.zone_out.push(Out {
            key,
            socket: None,
            server: address,
            id,
            msg,
            until,
            tcp: true,
            overlay,
        });
    }

    /// Whether `address`, one of the `forward`th forward's servers, is asked
    /// through the overlay: the usual ones go wherever the system's routes
    /// lead.
    fn in_overlay(&self, forward: usize, address: SocketAddr) -> bool {
        forward < self.zones.forwards.len() && self.zones.overlay_servers.contains(&address.ip())
    }

    /// The waiting query `key` doesn't wait for this server anymore.
    fn forget(&mut self, key: u64, forward: usize, server: usize, id: u16) {
        let address = self.server_address(forward, server);
        let id = zone_id(self.in_overlay(forward, address), address, id);
        // over TCP, another query may have the ID
        if self.zone_ids.get(&id).is_some_and(|&(k, _)| k == key)
            && let Some((_, Via::Own(owner))) = self.zone_ids.remove(&id)
        {
            self.closed.push(owner);
        }
    }

    /// The address of the `server`th server of the `forward`th forward.
    fn server_address(&self, forward: usize, server: usize) -> SocketAddr {
        match self.zones.forwards.get(forward) {
            Some(forward) => SocketAddr::new(forward.servers[server], 53),
            None => self.usual()[server],
        }
    }

    /// How many servers the `forward`th forward has.
    fn server_count(&self, forward: usize) -> usize {
        self.zones
            .forwards
            .get(forward)
            .map_or(self.usual().len(), |f| f.servers.len())
    }

    fn usual(&self) -> &[SocketAddr] {
        self.usual.as_deref().unwrap_or_default()
    }

    /// A query ID for `server` that no waiting query has.
    fn random_id(&self, server: SocketAddr, overlay: bool) -> Option<u16> {
        for _ in 0..16 {
            let mut id = [0; 2];
            self.random.fill(&mut id).ok()?;
            let id = u16::from_ne_bytes(id);
            if !self.zone_ids.contains_key(&zone_id(overlay, server, id)) {
                return Some(id);
            }
        }
        None
    }

    /// Send `out`, a query for a zone's server outside the overlay over
    /// UDP, from a socket of its own or the shared one; `false` if it can't
    /// go.
    fn send(&mut self, sockets: &ZoneSockets, out: &Out) -> bool {
        let Some(owner) = out.socket else {
            return false;
        };
        // nobody waits for the reply anymore (the zones changed since): no
        // socket that nobody would close
        let id = zone_id(false, out.server, out.id);
        let Some(entry) = self.zone_ids.get_mut(&id) else {
            return true;
        };
        if *entry != (out.key, Via::Own(owner)) {
            return true;
        }
        match sockets.send(owner, out.server, &out.msg) {
            Some(Sent::Own) => true,
            Some(Sent::Shared) => {
                entry.1 = Via::Shared;
                true
            }
            None => false,
        }
    }

    /// A zone's server stayed silent (or can't be asked): later queries
    /// start at the next one, and this one goes on.
    fn silent(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        if let Some(&Waiting {
            stage: Stage::Zone {
                forward, server, ..
            },
            ..
        }) = self.waiting.get(&key)
        {
            if forward < self.zones.forwards.len() {
                self.counters.silent += 1;
            }
            // not if another query found out already
            if self.current[forward] == server {
                self.current[forward] = (server + 1) % self.server_count(forward);
            }
        }
        self.next(stack, key, now);
    }

    /// After a zone's server didn't know the name (or stayed silent):
    /// the next server, or the underlying network's resolvers, or the last
    /// reply (or SERVFAIL).
    fn next(&mut self, stack: &mut Stack, key: u64, now: Instant) {
        let Some(waiting) = self.waiting.get(&key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            first,
            id,
            ..
        } = waiting.stage
        else {
            return;
        };
        let last = waiting.last.clone();
        self.forget(key, forward, server, id);
        let next = (server + 1) % self.server_count(forward);
        let fallback = self.zones.forwards.get(forward).is_some_and(|f| f.fallback);
        if next != first {
            self.try_server(stack, key, forward, next, first, now);
        } else if fallback {
            self.counters.fallbacks += 1;
            if let Some(waiting) = self.waiting.get_mut(&key) {
                waiting.fell_back = true;
            }
            self.ask_upstream(stack, key, now);
        } else {
            self.finish(stack, key, last);
        }
    }

    /// A datagram from a zone's server, which came through the overlay or
    /// to one of our own sockets (`via`).
    fn zone_reply(
        &mut self,
        stack: &mut Stack,
        via: Via,
        from: SocketAddr,
        msg: &[u8],
        now: Instant,
    ) {
        let Some(&[high, low]) = msg.first_chunk::<2>() else {
            return;
        };
        let id = u16::from_be_bytes([high, low]);
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let overlay = via == Via::Overlay;
        let Some(&(key, sent)) = self.zone_ids.get(&zone_id(overlay, from, id)) else {
            return;
        };
        // not on the socket the query left from: forged (its sender doesn't
        // know the port), and the server still has its time
        if sent != via {
            return;
        }
        let Some(waiting) = self.waiting.get_mut(&key) else {
            return;
        };
        // forged, or broken: the server still has its time
        let Some(reply) = waiting.query.reply(msg, id) else {
            return;
        };
        let question = msg.get(query::HEADER_LEN..waiting.query.question_end());
        if let Some(spelled) = &waiting.spelled {
            if question != Some(spelled) {
                self.case.entry(from).or_default().strike(now);
                self.ask_over_tcp(key, now);
                return;
            }
            // it keeps the case
            self.case.remove(&from);
        }
        self.server_reply(stack, key, reply, now);
    }

    /// What came back from zones' servers in the overlay.
    fn overlay_events(&mut self, stack: &mut Stack, events: Vec<overlay::Event>, now: Instant) {
        for event in events {
            match event {
                overlay::Event::Udp { from, msg } => {
                    self.zone_reply(stack, Via::Overlay, from, &msg, now)
                }
                overlay::Event::Tcp(done) => self.tcp_reply(stack, done, now),
            }
        }
    }

    /// A zone's server's reply over TCP (`None`: it failed), if the query
    /// still waits for it.
    fn tcp_reply(&mut self, stack: &mut Stack, done: tcp::Done, now: Instant) {
        let Some(waiting) = self.waiting.get(&done.key) else {
            return;
        };
        let Stage::Zone {
            forward,
            server,
            id,
            tcp: true,
            ..
        } = waiting.stage
        else {
            return;
        };
        // or a late reply to an earlier attempt
        if (self.server_address(forward, server), id) != (done.server, done.id) {
            return;
        }
        // a broken reply ends the connection, like a failure
        match done
            .reply
            .and_then(|msg| waiting.query.reply(&msg, done.id))
        {
            Some(reply) => self.server_reply(stack, done.key, reply, now),
            None => {
                self.silent(stack, done.key, now);
            }
        }
    }

    /// A zone's server's reply to the waiting query `key`: the answer, or
    /// on to the next.
    fn server_reply(&mut self, stack: &mut Stack, key: u64, reply: query::Reply, now: Instant) {
        match reply.fallback {
            None => self.finish(stack, key, Some(reply.msg)),
            Some(_) => {
                if let Some(waiting) = self.waiting.get_mut(&key) {
                    if matches!(waiting.stage, Stage::Zone { forward, .. }
                        if forward < self.zones.forwards.len())
                    {
                        self.counters.passed_on += 1;
                    }
                    waiting.last = Some(reply.msg);
                }
                self.next(stack, key, now);
            }
        }
    }

    /// An answer from upstream, for its waiting query (if it still waits
    /// for upstream).
    fn answer(&mut self, stack: &mut Stack, (key, reply): Answer) {
        if self
            .waiting
            .get(&key)
            .is_some_and(|w| w.stage == Stage::Upstream)
        {
            self.finish(stack, key, reply);
        }
    }

    /// The end of a waiting query: `reply` (`None`: SERVFAIL) goes to the
    /// client with its ID; over UDP, cut down to an empty truncated one if
    /// it doesn't fit (the client asks again over TCP).
    fn finish(&mut self, stack: &mut Stack, key: u64, reply: Option<Vec<u8>>) {
        let Some(Waiting {
            query,
            from,
            stage,
            fell_back,
            ..
        }) = self.waiting.remove(&key)
        else {
            return;
        };
        if let Stage::Zone {
            forward,
            server,
            id,
            ..
        } = stage
        {
            self.forget(key, forward, server, id);
        }
        let reply = match reply {
            Some(mut reply) if reply.len() >= query::HEADER_LEN => {
                match stage {
                    Stage::Zone { forward, .. } if forward < self.zones.forwards.len() => {
                        self.counters.zone_answers += 1;
                    }
                    _ => self.counters.upstream_answers += 1,
                }
                reply[..2].copy_from_slice(&query.id());
                if fell_back {
                    query::cap_ttls(&mut reply, FALLBACK_TTL);
                }
                match from {
                    From::Udp(_) if reply.len() > query.udp_size() => query.truncated(&reply),
                    _ => reply,
                }
            }
            _ => {
                self.counters.servfail += 1;
                query.error(RCODE_SERVFAIL)
            }
        };
        stack.reply(&reply, from);
    }

    /// Fail the queries that waited too long (SERVFAIL), and pass those
    /// whose zone's server stayed silent on.
    fn expire(&mut self, stack: &mut Stack, now: Instant) {
        let mut silent = Vec::new();
        let mut expired = Vec::new();
        for (&key, waiting) in &self.waiting {
            if now.duration_since(waiting.since) >= WAIT {
                expired.push(key);
            } else if let Stage::Zone { until, .. } = waiting.stage
                && now >= until
            {
                silent.push(key);
            }
        }
        for key in expired {
            self.finish(stack, key, None);
        }
        for key in silent {
            self.silent(stack, key, now);
        }
    }

    /// How soon `expire` has something to do.
    fn next_deadline(&self, now: Instant) -> Option<Duration> {
        self.waiting
            .values()
            .map(|w| match w.stage {
                Stage::Zone { until, .. } => until.min(w.since + WAIT),
                Stage::Upstream => w.since + WAIT,
            })
            .min()
            .map(|deadline| deadline.saturating_duration_since(now))
    }
}

/// A server's address as its datagrams' sender: without the interface of a
/// link-local one.
fn sender(server: SocketAddr) -> SocketAddr {
    SocketAddr::new(server.ip(), server.port())
}

fn zone_id(overlay: bool, server: SocketAddr, id: u16) -> ZoneId {
    ZoneId {
        overlay,
        server: sender(server),
        id,
    }
}

/// Choose the case of the letters in `question` (as in a message) at
/// random, like `dns::randomize_case`: an attacker who forges a reply must
/// guess them besides the ID and the port.
/// The lengths in it are smaller than any letter, and the type and class
/// stay as they are.
fn spell(question: &mut [u8], random: &SystemRandom) {
    let len = question.len().saturating_sub(4);
    let mut bits = [0; dns::MAX_NAME_LEN + 2];
    let (name, bits) = match (question.get_mut(..len), bits.get_mut(..len)) {
        (Some(name), Some(bits)) => (name, bits),
        _ => return,
    };
    if random.fill(bits).is_err() {
        return;
    }
    for (b, bit) in name.iter_mut().zip(bits) {
        if b.is_ascii_alphabetic() {
            *b ^= *bit & 0x20;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use query::tests::query;
    use stack::tests::packet;

    /// A stack with a resolver, and the upstream's other side.
    fn resolver() -> (Stack, Resolver, Upstream) {
        with_forwards(&[])
    }

    fn with_forwards(forwards: &[Forward]) -> (Stack, Resolver, Upstream) {
        let (asking, upstream) = super::upstream();
        let zones = Zones {
            forwards: forwards.to_vec(),
            ..Zones::default()
        };
        let resolver = Resolver::new(asking, zones);
        (Stack::new(&[IPV6.into()], 1280, 1), resolver, upstream)
    }

    /// As the reply `msg` from `server` comes to its query's own socket.
    fn own(server: SocketAddr, msg: &[u8]) -> Via {
        let id = msg.first_chunk().map_or(0, |id| u16::from_be_bytes(*id));
        Via::Own((sender(server), id))
    }

    fn via(overlay: bool, server: SocketAddr, msg: &[u8]) -> Via {
        match overlay {
            true => Via::Overlay,
            false => own(server, msg),
        }
    }

    /// Run `packets` through the stack and the resolver, with `answers`
    /// from upstream; the DNS messages that come out.
    fn exchange(
        stack: &mut Stack,
        resolver: &mut Resolver,
        packets: Vec<Vec<u8>>,
        answers: Vec<Answer>,
    ) -> Vec<Vec<u8>> {
        for p in packets {
            stack.input(p);
        }
        let now = smoltcp::time::Instant::now();
        for query in stack.poll(now) {
            resolver.ask(stack, query, Instant::now());
        }
        for answer in answers {
            resolver.answer(stack, answer);
        }
        stack.poll(now);
        // IPv6 and UDP headers
        stack.output().iter().map(|p| p[48..].to_vec()).collect()
    }

    #[test]
    fn forwards_queries() {
        let (mut stack, mut r, upstream) = resolver();
        let q = query(0x1234, "example.com", Some(1232));
        let out = exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        assert!(out.is_empty());
        let ask = upstream.queries.try_recv().unwrap();
        assert_eq!(ask.msg, q);
        // the answer gets the client's ID (Android's might have another)
        let mut reply = q.clone();
        reply[..2].copy_from_slice(&[9, 9]);
        reply[2] |= 0x80;
        let out = exchange(
            &mut stack,
            &mut r,
            vec![],
            vec![(ask.id, Some(reply.clone()))],
        );
        reply[..2].copy_from_slice(&[0x12, 0x34]);
        assert_eq!(out, vec![reply.clone()]);
        // only once
        assert!(exchange(&mut stack, &mut r, vec![], vec![(ask.id, Some(reply))]).is_empty());
    }

    #[test]
    fn fails_and_truncates() {
        let (mut stack, mut r, upstream) = resolver();
        let small = query(1, "example.com", None);
        let big = query(2, "example.com", Some(4096));
        let broken = query(3, "", None)[..5].to_vec();
        let packets = [&small, &big, &broken]
            .iter()
            .map(|q| packet(17, 4000, 53, q))
            .collect();
        let out = exchange(&mut stack, &mut r, packets, vec![]);
        // too short to be a query: dropped
        assert!(out.is_empty());
        let (a, b) = (upstream.next().unwrap(), upstream.next().unwrap());
        let mut long = big.clone();
        long[2] |= 0x80;
        long.resize(1300, 0);
        let out = exchange(
            &mut stack,
            &mut r,
            vec![],
            vec![(a.id, None), (b.id, Some(long))],
        );
        let small_q = Query::parse(&small).unwrap();
        let big_q = Query::parse(&big).unwrap();
        assert_eq!(out[0], small_q.error(RCODE_SERVFAIL));
        // more than the client's 1232 bytes: truncated, empty
        assert_eq!(out[1][2] & 0x02, 0x02);
        assert_eq!(out[1].len(), big.len());
        assert_eq!(out[1][..2], big_q.id());
    }

    #[test]
    fn keeps_limits() {
        let (mut stack, mut r, upstream) = resolver();
        let packets = (0..=MAX_WAITING as u16)
            .map(|id| packet(17, 4000, 53, &query(id, "example.com", None)))
            .collect::<Vec<_>>();
        // the stack takes a few at a time
        let mut out = Vec::new();
        for chunk in packets.chunks(32) {
            out.extend(exchange(&mut stack, &mut r, chunk.to_vec(), vec![]));
        }
        assert_eq!(r.waiting.len(), MAX_WAITING);
        // the last one: SERVFAIL
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][3] & 0xf, RCODE_SERVFAIL as u8);
        // queries waiting too long fail
        r.expire(&mut stack, Instant::now() + WAIT);
        assert!(r.waiting.is_empty());
        stack.poll(smoltcp::time::Instant::now());
        let failed = stack.output();
        assert_eq!(failed.len(), MAX_WAITING);
        assert!(
            failed
                .iter()
                .all(|p| p[48 + 3] & 0xf == RCODE_SERVFAIL as u8)
        );
        let first = upstream.next().unwrap();
        assert!(exchange(&mut stack, &mut r, vec![], vec![(first.id, None)]).is_empty());
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| p.parse().unwrap()).collect()
    }

    #[test]
    fn follows_our_families() {
        let v6 = prefixes(&["fd42::2/64"]);
        assert_eq!(addresses(&v6, &[]), Ok(vec![IpAddr::V6(IPV6)]));
        let v4 = prefixes(&["10.42.0.2/24"]);
        assert_eq!(addresses(&v4, &[]), Ok(vec![IpAddr::V4(IPV4)]));
        let both = prefixes(&["10.42.0.2/24", "fd42::2/64"]);
        assert_eq!(
            addresses(&both, &[]),
            Ok(vec![IpAddr::V6(IPV6), IpAddr::V4(IPV4)])
        );
    }

    #[test]
    fn not_inside_the_overlay() {
        let ours = prefixes(&["fd42::2/64", "100.64.0.2/10"]);
        let error = addresses(&ours, &[]).unwrap_err();
        assert!(error.contains("100.64.0.0/10"), "{error}");
        let ours = prefixes(&["fd42::2/64"]);
        assert!(addresses(&ours, &prefixes(&["fd98::/16"])).is_err());
        // a full tunnel, or a route of the other family, doesn't matter
        assert!(addresses(&ours, &prefixes(&["::/0", "100.64.0.0/10"])).is_ok());
    }

    const ZONE_SERVER: &str = "192.0.2.53:53";
    const OTHER_SERVER: &str = "192.0.2.54:53";

    fn forward(zones: &[&str], servers: &[&str], fallback: bool) -> Forward {
        Forward {
            zones: zones.iter().map(|z| z.to_string()).collect(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            fallback,
        }
    }

    /// A zone's server's reply to `up` (as it was sent) with `rcode`, and
    /// NS records in the authority section if `referral`.
    fn zone_answer(up: &[u8], rcode: u8, referral: bool) -> Vec<u8> {
        let mut msg = up.to_vec();
        msg[2] |= 0x80;
        msg[3] = 0x80 | rcode;
        if referral {
            msg[9] = 1;
            msg.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 60, 0, 1, 0]);
        }
        msg
    }

    /// What the resolver sends the zones' servers: (server, message).
    fn sent(r: &mut Resolver) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut r.zone_out)
            .into_iter()
            .map(|out| {
                assert!(!out.tcp);
                (out.server, out.msg)
            })
            .collect()
    }

    /// The DNS messages the stack sends the applications.
    fn replies(stack: &mut Stack) -> Vec<Vec<u8>> {
        stack.poll(smoltcp::time::Instant::now());
        stack.output().iter().map(|p| p[48..].to_vec()).collect()
    }

    #[test]
    fn zones_go_to_their_servers() {
        let forwards = [forward(&["internal"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(0x1234, "Host.Internal", None);
        assert!(exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]).is_empty());
        let out = sent(&mut r);
        assert_eq!(out.len(), 1);
        let (server, up) = &out[0];
        assert_eq!(*server, ZONE_SERVER.parse().unwrap());
        assert!(up[2..].eq_ignore_ascii_case(&q[2..]));
        assert!(upstream.queries.try_recv().is_err());
        // another source, or a broken reply: ignored
        let now = Instant::now();
        let answer = zone_answer(up, 0, false);
        r.zone_reply(
            &mut stack,
            own(OTHER_SERVER.parse().unwrap(), &answer),
            OTHER_SERVER.parse().unwrap(),
            &answer,
            now,
        );
        r.zone_reply(
            &mut stack,
            own(*server, &answer[..20]),
            *server,
            &answer[..20],
            now,
        );
        assert!(replies(&mut stack).is_empty());
        r.zone_reply(&mut stack, own(*server, &answer), *server, &answer, now);
        // the client's ID and spelling
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        assert!(r.waiting.is_empty() && r.zone_ids.is_empty());
        // names outside the zones go upstream
        let q = query(7, "example.com", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        assert!(sent(&mut r).is_empty());
        assert_eq!(upstream.queries.try_recv().unwrap().msg, q);
    }

    /// Replies must have the question as we spelled it: others are asked
    /// again over TCP, and a server that never keeps the case gets the
    /// question as the client spelled it.
    #[test]
    fn replies_keep_the_case() {
        let forwards = [forward(&["internal"], &["192.0.2.53"], false)];
        let (mut stack, mut r, _upstream) = with_forwards(&forwards);
        let q = query(1, "a-long-enough-host-name.internal", None);
        let now = Instant::now();
        for _ in 0..3 {
            exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
            let (server, up) = sent(&mut r).remove(0);
            // spelled at random (the same by chance once in 2^28)
            assert_ne!(up[2..], q[2..]);
            assert!(up[2..].eq_ignore_ascii_case(&q[2..]));
            let mut lower = q.clone();
            lower[..2].copy_from_slice(&up[..2]);
            let answer = zone_answer(&lower, 0, false);
            r.zone_reply(&mut stack, own(server, &answer), server, &answer, now);
            assert!(replies(&mut stack).is_empty() && r.zone_ids.is_empty());
            let out = r.zone_out.remove(0);
            assert!(out.tcp && out.server == server && r.zone_out.is_empty());
            // the client gets what comes over TCP
            let done = tcp::Done {
                key: out.key,
                id: out.id,
                server,
                reply: Some(zone_answer(&out.msg, 0, false)),
            };
            r.tcp_reply(&mut stack, done, now);
            assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        }
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(up[2..], q[2..]);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 0, false)),
            server,
            &zone_answer(&up, 0, false),
            now,
        );
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
        assert!(r.waiting.is_empty());
    }

    /// A server in the overlay only answers through it, and others only
    /// outside.
    #[test]
    fn replies_come_the_way_the_query_went() {
        for overlay in [true, false] {
            let forwards = [forward(&["internal"], &["192.0.2.53"], false)];
            let (mut stack, mut r, _upstream) = with_forwards(&forwards);
            if overlay {
                r.zones.overlay_servers = vec!["192.0.2.53".parse().unwrap()];
            }
            let q = query(1, "host.internal", None);
            exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
            let (server, up) = sent(&mut r).remove(0);
            let answer = zone_answer(&up, 0, false);
            let now = Instant::now();
            r.zone_reply(
                &mut stack,
                via(!overlay, server, &answer),
                server,
                &answer,
                now,
            );
            assert!(replies(&mut stack).is_empty());
            r.zone_reply(
                &mut stack,
                via(overlay, server, &answer),
                server,
                &answer,
                now,
            );
            assert_eq!(replies(&mut stack), vec![zone_answer(&q, 0, false)]);
            assert!(r.zone_ids.is_empty());
        }
    }

    #[test]
    fn falls_back() {
        let forwards = [forward(
            &["example.com"],
            &["192.0.2.53", "192.0.2.54"],
            true,
        )];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(1, "www.example.com", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        // the first sends us to the public servers, the second is silent
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 0, true)),
            server,
            &zone_answer(&up, 0, true),
            now,
        );
        let (second, _) = sent(&mut r).remove(0);
        assert_eq!(second, OTHER_SERVER.parse().unwrap());
        assert_eq!(r.next_deadline(now), Some(ZONE_TRY));
        r.expire(&mut stack, now + ZONE_TRY);
        assert!(sent(&mut r).is_empty());
        // then the underlying network's resolvers
        let ask = upstream.queries.try_recv().unwrap();
        assert_eq!(ask.msg, q);
        let answer = zone_answer(&q, 0, false);
        r.answer(&mut stack, (ask.id, Some(answer.clone())));
        assert_eq!(replies(&mut stack), vec![answer]);
    }

    #[test]
    fn stays_with_the_server_that_replies() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let first: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let second: SocketAddr = OTHER_SERVER.parse().unwrap();
        let ask = |stack: &mut Stack, r: &mut Resolver, port| {
            let q = query(port, "x.corp", None);
            exchange(stack, r, vec![packet(17, port, 53, &q)], vec![]);
        };
        // refused: the server is there, and stays the first
        ask(&mut stack, &mut r, 4000);
        let now = Instant::now();
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, first);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 5, false)),
            server,
            &zone_answer(&up, 5, false),
            now,
        );
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, second);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 0, false)),
            server,
            &zone_answer(&up, 0, false),
            now,
        );
        // silent, for two queries at once: both go on to the second
        ask(&mut stack, &mut r, 4001);
        ask(&mut stack, &mut r, 4002);
        let asked = sent(&mut r);
        assert!(asked.len() == 2 && asked.iter().all(|(s, _)| *s == first));
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        for (server, up) in sent(&mut r) {
            assert_eq!(server, second);
            r.zone_reply(
                &mut stack,
                own(server, &zone_answer(&up, 0, false)),
                server,
                &zone_answer(&up, 0, false),
                now,
            );
        }
        assert!(r.waiting.is_empty());
        // later ones start there, and still ask the first one after it
        ask(&mut stack, &mut r, 4003);
        let (server, up) = sent(&mut r).remove(0);
        assert_eq!(server, second);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 5, false)),
            server,
            &zone_answer(&up, 5, false),
            now,
        );
        assert_eq!(sent(&mut r).remove(0).0, first);
        assert!(upstream.queries.try_recv().is_err());
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        // each once, then the fallback
        assert!(sent(&mut r).is_empty());
        assert!(upstream.queries.try_recv().is_ok());
        // the first's silence, asked second, changes nothing
        ask(&mut stack, &mut r, 4004);
        assert_eq!(sent(&mut r).remove(0).0, second);
        // new zones start over
        let forwards = vec![forward(&["corp"], &["192.0.2.53", "192.0.2.54"], false)];
        let zones = Zones {
            forwards,
            ..Zones::default()
        };
        r.update(&mut stack, zones, now);
        assert_eq!(sent(&mut r).remove(0).0, first);
    }

    #[test]
    fn tcp_queries_go_over_tcp() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(0x1234, "x.corp", None);
        let now = Instant::now();
        let incoming = |msg: &[u8]| Incoming {
            msg: msg.to_vec(),
            from: From::Tcp(1),
            to: None,
        };
        r.ask(&mut stack, incoming(&q), now);
        let first = r.zone_out.remove(0);
        assert!(first.tcp && r.zone_ids.is_empty());
        assert_eq!(first.until, now + tcp::TRY);
        // the first fails: the second at once
        let failed = tcp::Done {
            key: first.key,
            id: first.id,
            server: first.server,
            reply: None,
        };
        r.tcp_reply(&mut stack, failed, now);
        let second = r.zone_out.remove(0);
        assert_eq!(second.server, OTHER_SERVER.parse().unwrap());
        // a late reply from the first doesn't count
        let late = tcp::Done {
            key: first.key,
            id: second.id,
            server: first.server,
            reply: Some(zone_answer(&second.msg, 0, false)),
        };
        r.tcp_reply(&mut stack, late, now);
        assert_eq!(r.waiting.len(), 1);
        // the second's answer is the answer (large, and not truncated)
        let mut answer = zone_answer(&second.msg, 0, false);
        answer.extend([0; 1000]);
        let done = tcp::Done {
            key: second.key,
            id: second.id,
            server: second.server,
            reply: Some(answer),
        };
        r.tcp_reply(&mut stack, done, now);
        assert!(r.waiting.is_empty());
        assert!(upstream.queries.try_recv().is_err());
        // silence over TCP: the next after tcp::TRY (it starts at the second,
        // since the first failed)
        r.ask(&mut stack, incoming(&q), now);
        r.zone_out.clear();
        r.expire(&mut stack, now + ZONE_TRY);
        assert!(r.zone_out.is_empty());
        r.expire(&mut stack, now + tcp::TRY);
        assert_eq!(
            r.zone_out.remove(0).server,
            "192.0.2.53:53".parse().unwrap()
        );
    }

    /// Start the thread that receives on `sockets`; it must end within
    /// `finish` (not scoped: a thread that doesn't stop fails the test,
    /// rather than keeping it from ending).
    fn receiving(sockets: &Arc<ZoneSockets>) -> (Receiver<ZoneReply>, impl FnOnce() + use<>) {
        let stop = Arc::new(Stop::new().unwrap());
        let (tx, rx) = bounded(4);
        let (theirs, stopping) = (sockets.clone(), stop.clone());
        let thread = std::thread::spawn(move || receive(&theirs, &tx, &stopping));
        let finish = move || {
            stop.stop();
            let until = Instant::now() + LONG;
            while !thread.is_finished() {
                assert!(Instant::now() < until, "still receiving");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        (rx, finish)
    }

    /// Longer than anything here takes.
    const LONG: Duration = Duration::from_secs(5);

    /// A DNS server here, as far as its socket goes.
    fn server() -> UdpSocket {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(LONG)).unwrap();
        server
    }

    /// A resolver that asks `servers` for every name, as the underlying
    /// network's (zones' servers are at port 53).
    fn asking(servers: &[&UdpSocket]) -> (Stack, Resolver, Upstream) {
        let (stack, mut r, upstream) = resolver();
        let servers = servers.iter().map(|s| s.local_addr().unwrap());
        r.usual = Some(servers.collect());
        (stack, r, upstream)
    }

    /// A query from an application's `port`.
    fn lookup(stack: &mut Stack, r: &mut Resolver, port: u16) {
        let q = query(port, "example.com", None);
        exchange(stack, r, vec![packet(17, port, 53, &q)], vec![]);
    }

    /// What the resolver's thread does with the queries to send, and the
    /// sockets to close: whether each query went.
    fn send_all(r: &mut Resolver, sockets: &ZoneSockets) -> Vec<bool> {
        sockets.close(&mut r.closed);
        let out = std::mem::take(&mut r.zone_out);
        let sent = out.iter().map(|out| r.send(sockets, out)).collect();
        sockets.close(&mut r.closed);
        sent
    }

    /// How many of the queries' own sockets are open.
    fn open(sockets: &ZoneSockets) -> usize {
        sockets.open().sockets.len()
    }

    fn shared_port(sockets: &ZoneSockets) -> u16 {
        sockets.v4.as_ref().unwrap().local_addr().unwrap().port()
    }

    /// One query to `server` and its answer, on a socket of the query's
    /// own, which is closed then: the port the query left from. With
    /// `forged`, replies that don't count come first.
    fn answered(
        stack: &mut Stack,
        r: &mut Resolver,
        sockets: &ZoneSockets,
        server: &UdpSocket,
        rx: &Receiver<ZoneReply>,
        forged: Option<&UdpSocket>,
    ) -> u16 {
        let here = server.local_addr().unwrap();
        let now = Instant::now();
        lookup(stack, r, 4000);
        assert_eq!(send_all(r, sockets), [true]);
        assert_eq!(open(sockets), 1);
        let mut buf = [0; 512];
        let (len, from) = server.recv_from(&mut buf).unwrap();
        assert_ne!(from.port(), shared_port(sockets));
        let answer = zone_answer(&buf[..len], 0, false);
        if let Some(other) = forged {
            // the right answer from another port than the server's: the
            // system keeps it from the socket
            other.send_to(&answer, from).unwrap();
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
            // to the shared socket, even from the server: not taken
            let shared = ("127.0.0.1", shared_port(sockets));
            server.send_to(&answer, shared).unwrap();
            let reply = rx.recv_timeout(LONG).unwrap();
            assert_eq!((reply.via(), reply.from), (Via::Shared, here));
            r.zone_reply(stack, reply.via(), reply.from, &reply.msg, now);
            // nor on another query's socket
            let id = u16::from_be_bytes([answer[0], answer[1]]);
            let another = Via::Own((here, id.wrapping_add(1)));
            r.zone_reply(stack, another, here, &answer, now);
            let another = Via::Own((other.local_addr().unwrap(), id));
            r.zone_reply(stack, another, here, &answer, now);
            assert!(replies(stack).is_empty());
            assert_eq!(r.waiting.len(), 1);
        }
        let socket = Arc::downgrade(&sockets.open().sockets[0].1);
        server.send_to(&answer, from).unwrap();
        let reply = rx.recv_timeout(LONG).unwrap();
        assert_eq!((reply.via(), reply.from), (own(here, &answer), here));
        r.zone_reply(stack, reply.via(), reply.from, &reply.msg, now);
        assert_eq!(replies(stack).len(), 1);
        assert!(r.waiting.is_empty() && r.zone_ids.is_empty());
        // closed with the answer: for good once the receiving thread, which
        // the doorbell wakes, lets go of it
        assert!(send_all(r, sockets).is_empty());
        assert_eq!(open(sockets), 0);
        let until = Instant::now() + LONG;
        while socket.strong_count() > 0 {
            assert!(Instant::now() < until, "still open");
            std::thread::sleep(Duration::from_millis(1));
        }
        from.port()
    }

    #[test]
    fn zone_sockets_stop_after_replies() {
        let sockets = Arc::new(ZoneSockets::new());
        let (rx, finish) = receiving(&sockets);
        let server = server();
        let shared = ("127.0.0.1", shared_port(&sockets));
        server.send_to(b"reply", shared).unwrap();
        let reply = rx.recv_timeout(LONG).unwrap();
        assert_eq!(reply.msg, b"reply");
        assert_eq!(reply.from, server.local_addr().unwrap());
        assert_eq!(reply.via(), Via::Shared);
        // the thread waits for more, or the stop
        finish();
        // without sockets, it still waits for the stop
        let (rx, finish) = receiving(&Arc::new(ZoneSockets::none()));
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        finish();
    }

    /// Every query leaves from a socket of its own, on a port of its own,
    /// and only what comes to that socket from its server is its reply.
    #[test]
    fn each_query_has_a_socket_of_its_own() {
        let sockets = Arc::new(ZoneSockets::new());
        let (rx, finish) = receiving(&sockets);
        let (server, other) = (server(), server());
        let (mut stack, mut r, _upstream) = asking(&[&server]);
        let mut ports = std::collections::HashSet::new();
        for i in 0..32 {
            let forged = (i < 3).then_some(&other);
            let port = answered(&mut stack, &mut r, &sockets, &server, &rx, forged);
            ports.insert(port);
        }
        // the system chooses them: not one for all, at least
        assert!(ports.len() > 1, "{ports:?}");
        assert!(!sockets.warned.load(Ordering::Relaxed));
        finish();
    }

    /// A query's socket is closed when the query gives up on its server, or
    /// starts over.
    #[test]
    fn sockets_close_without_an_answer() {
        let sockets = ZoneSockets::new();
        let (first, second) = (server(), server());
        let (mut stack, mut r, _upstream) = asking(&[&first, &second]);
        lookup(&mut stack, &mut r, 4000);
        assert_eq!(send_all(&mut r, &sockets), [true]);
        assert_eq!(open(&sockets), 1);
        let mut buf = [0; 512];
        first.recv_from(&mut buf).unwrap();
        let owner = sockets.open().sockets[0].0;
        // silence: the next server, from a new socket
        r.expire(&mut stack, Instant::now() + USUAL_TRY);
        assert_eq!(send_all(&mut r, &sockets), [true]);
        assert_eq!(open(&sockets), 1);
        assert_ne!(sockets.open().sockets[0].0, owner);
        second.recv_from(&mut buf).unwrap();
        // and from it as well: nothing is left open
        r.expire(&mut stack, Instant::now() + 2 * USUAL_TRY);
        assert!(send_all(&mut r, &sockets).is_empty());
        assert_eq!(open(&sockets), 0);
        assert_eq!(replies(&mut stack).len(), 1);
        // other servers: the waiting query starts over, from a new socket
        lookup(&mut stack, &mut r, 4001);
        assert_eq!(send_all(&mut r, &sockets), [true]);
        let owner = sockets.open().sockets[0].0;
        let servers = vec![second.local_addr().unwrap()];
        r.new_usual(&mut stack, servers, Instant::now());
        assert_eq!(send_all(&mut r, &sockets), [true]);
        assert_eq!(open(&sockets), 1);
        assert_ne!(sockets.open().sockets[0].0, owner);
    }

    /// More queries than may have sockets at once don't go, not even from
    /// the shared socket.
    #[test]
    fn open_sockets_are_bounded() {
        let sockets = ZoneSockets::new();
        let server = server();
        let (mut stack, mut r, _upstream) = asking(&[&server]);
        for i in 0..=MAX_ZONE_SOCKETS as u16 {
            lookup(&mut stack, &mut r, 4000 + i);
        }
        let sent = send_all(&mut r, &sockets);
        assert_eq!(sent.len(), MAX_ZONE_SOCKETS + 1);
        assert!(sent[..MAX_ZONE_SOCKETS].iter().all(|sent| *sent));
        assert!(!sent[MAX_ZONE_SOCKETS]);
        assert_eq!(open(&sockets), MAX_ZONE_SOCKETS);
        let mut ports = std::collections::HashSet::new();
        let mut buf = [0; 512];
        for _ in 0..MAX_ZONE_SOCKETS {
            ports.insert(server.recv_from(&mut buf).unwrap().1.port());
        }
        assert_eq!(ports.len(), MAX_ZONE_SOCKETS);
        assert!(!ports.contains(&shared_port(&sockets)));
        server.set_nonblocking(true).unwrap();
        assert!(server.recv_from(&mut buf).is_err());
        assert!(!sockets.warned.load(Ordering::Relaxed));
    }

    /// Where a query can't have a socket of its own, it leaves from the
    /// shared one, and its reply counts there, and only there.
    #[test]
    fn queries_share_a_socket_without_their_own() {
        let mut sockets = ZoneSockets::new();
        sockets.connect = |_| Err(io::ErrorKind::PermissionDenied.into());
        let sockets = Arc::new(sockets);
        let (rx, finish) = receiving(&sockets);
        let server = server();
        let here = server.local_addr().unwrap();
        let (mut stack, mut r, _upstream) = asking(&[&server]);
        let now = Instant::now();
        for i in 0..2 {
            lookup(&mut stack, &mut r, 4000 + i);
            assert_eq!(send_all(&mut r, &sockets), [true]);
            assert_eq!(open(&sockets), 0);
            assert!(sockets.warned.load(Ordering::Relaxed));
            let mut buf = [0; 512];
            let (len, from) = server.recv_from(&mut buf).unwrap();
            assert_eq!(from.port(), shared_port(&sockets));
            let answer = zone_answer(&buf[..len], 0, false);
            r.zone_reply(&mut stack, own(here, &answer), here, &answer, now);
            assert!(replies(&mut stack).is_empty());
            server.send_to(&answer, from).unwrap();
            let reply = rx.recv_timeout(LONG).unwrap();
            assert_eq!((reply.via(), reply.from), (Via::Shared, here));
            r.zone_reply(&mut stack, reply.via(), reply.from, &reply.msg, now);
            assert_eq!(replies(&mut stack).len(), 1);
            assert!(r.waiting.is_empty() && r.zone_ids.is_empty() && r.closed.is_empty());
        }
        finish();
        // a server out of reach isn't the sockets' fault: no word of it
        let mut sockets = ZoneSockets::new();
        sockets.connect = |_| Err(io::ErrorKind::NetworkUnreachable.into());
        sockets.v4 = None;
        let owner = (here, 1);
        assert_eq!(sockets.send(owner, here, b"query"), None);
        assert!(!sockets.warned.load(Ordering::Relaxed));
    }

    #[cfg(target_os = "linux")]
    const SANDBOX_CHILD: &str = "WEFT_RESOLVER_SANDBOX_TEST";

    /// Runs in a child process (the sandbox applies to the whole process):
    /// in the node's sandbox as it is with the resolver, queries still get
    /// sockets of their own, which nothing in it has to allow for them.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_query_child() {
        if std::env::var_os(SANDBOX_CHILD).is_none() {
            return;
        }
        // what the node has from before
        let sockets = Arc::new(ZoneSockets::new());
        let server = server();
        let (mut stack, mut r, _upstream) = asking(&[&server]);
        crate::node::sandbox::enter(false, false, true, true).unwrap();
        eprintln!("entered");
        let (rx, finish) = receiving(&sockets);
        for _ in 0..3 {
            answered(&mut stack, &mut r, &sockets, &server, &rx, None);
        }
        assert!(!sockets.warned.load(Ordering::Relaxed));
        // elsewhere, and over IPv6: there may be no route, or no IPv6, only
        // the sandbox would kill us
        for server in ["192.0.2.53:53", "[2001:db8::53]:53"] {
            let _ = connected(server.parse().unwrap());
        }
        finish();
        eprintln!("checks passed");
        std::process::exit(0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_allows_a_socket_per_query() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "node::resolver::tests::sandbox_query_child",
                "--nocapture",
            ])
            .env(SANDBOX_CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("checks passed"), "{stderr}");
        assert!(output.status.success(), "{:?}: {stderr}", output.status);
    }

    #[test]
    fn servers_in_the_overlay() {
        let ours = prefixes(&["fd42::2/64", "10.42.0.2/24"]);
        let forwards = [
            forward(&["a"], &["fd42::53", "192.0.2.53", "10.0.0.53"], true),
            forward(&["b"], &["fd42::53", "2001:db8::53"], true),
        ];
        // our networks, and the routes
        let routes = prefixes(&["10.0.0.0/8"]);
        let zones = |ours: &[Prefix], forwards: &[Forward], routes: &[Prefix]| {
            let network = ZoneNetwork {
                name: None,
                forwards,
                addresses: ours,
            };
            let via: IpAddr = "fd42::1".parse().unwrap();
            let routes: Vec<_> = routes.iter().map(|&r| (r, via)).collect();
            Zones::new(&[network], &routes)
        };
        let used = zones(&ours, &forwards, &routes).unwrap();
        let expected: Vec<IpAddr> = vec!["fd42::53".parse().unwrap(), "10.0.0.53".parse().unwrap()];
        assert_eq!(used.overlay_servers, expected);
        assert_eq!(used.forwards, forwards);
        assert!(used.networks.is_empty() && used.left_out.is_empty());
        // a full tunnel takes them all
        let all = zones(&ours, &forwards, &prefixes(&["::/0", "0.0.0.0/0"])).unwrap();
        assert_eq!(all.overlay_servers.len(), 4);
        // without an IPv4 address of ours, an IPv4 server in a route
        let v6 = prefixes(&["fd42::2/64"]);
        let error = zones(&v6, &forwards, &routes).unwrap_err();
        assert!(error.contains("10.0.0.53"), "{error}");
        // or our own address
        let own = [forward(&["c"], &["fd42::2"], true)];
        assert!(zones(&ours, &own, &[]).is_err());
    }

    #[test]
    fn zones_of_several_networks() {
        let (home, work) = (
            prefixes(&["fd0a::2/64"]),
            prefixes(&["fd0b::2/64", "10.2.0.2/16"]),
        );
        let routes = [("192.168.0.0/16", "fd0a::1"), ("0.0.0.0/0", "fd0a::1")]
            .map(|(r, via)| (r.parse().unwrap(), via.parse().unwrap()));
        let zones_with = |first: &[Forward], second: &[Forward], routes: &[_]| {
            let network = |name, forwards, addresses| ZoneNetwork {
                name: Some(name),
                forwards,
                addresses,
            };
            let networks = [
                network("home", first, &home),
                network("work", second, &work),
            ];
            Zones::new(&networks, routes)
        };
        let zones = |first: &[Forward], second: &[Forward]| zones_with(first, second, &routes[..1]);
        let first = [forward(&["internal", "lan"], &["fd0a::53"], true)];
        let second = [
            forward(&["internal", "corp"], &["fd0b::53", "192.0.2.53"], false),
            forward(&["lan"], &["10.2.0.53"], true),
        ];
        // each with its own servers; the first one's of a zone both have
        let both = zones(&first, &second).unwrap();
        assert_eq!(
            both.forwards,
            [
                first[0].clone(),
                forward(&["corp"], &["fd0b::53", "192.0.2.53"], false)
            ]
        );
        assert_eq!(both.networks, ["home", "work"]);
        let expected: Vec<IpAddr> = vec!["fd0a::53".parse().unwrap(), "fd0b::53".parse().unwrap()];
        assert_eq!(both.overlay_servers, expected);
        let left_out = |zones: &Zones| -> Vec<String> {
            let left_out = zones.left_out.iter();
            left_out
                .map(|z| format!("{} of {}: {}", z.zone, z.network, z.reason))
                .collect()
        };
        assert_eq!(
            left_out(&both),
            [
                "internal of work: the network home has it",
                "lan of work: the network home has it"
            ]
        );
        // the status says so
        let (asking, _upstream) = super::upstream();
        let status = Resolver::new(asking, both.clone()).status();
        assert_eq!(status.zones[1].network.as_deref(), Some("work"));
        assert_eq!(status.left_out, both.left_out);
        // servers in the other network, our own address there included: left
        // out, so the other's zone is used
        for server in ["fd0b::53", "fd0b::2"] {
            let first = [forward(&["internal"], &["fd0a::53", server], true)];
            let swapped = zones(&first, &second[..1]).unwrap();
            assert_eq!(swapped.forwards, second[..1]);
            let expected = format!("internal of home: its server {server} is in the network work");
            assert_eq!(left_out(&swapped), [expected]);
        }
        // behind a gateway in the other network, too, but not where all else
        // goes
        let behind = [forward(&["corp"], &["192.168.1.53"], true)];
        let left = zones(&[], &behind).unwrap();
        let expected =
            "corp of work: its server 192.168.1.53 is behind a gateway in the network home";
        assert_eq!(left_out(&left), [expected]);
        let public = [forward(&["corp"], &["192.0.2.53"], true)];
        let used = zones_with(&[], &public, &routes).unwrap();
        assert_eq!(used.overlay_servers.len(), 1);
        assert!(used.left_out.is_empty());
        // our own
        let used = zones(&behind, &[]).unwrap();
        assert_eq!(used.overlay_servers.len(), 1);
    }

    #[test]
    fn overlay_servers_are_marked() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "fd42::53"], true)];
        let (asking, _upstream) = super::upstream();
        let zones = Zones {
            forwards: forwards.to_vec(),
            overlay_servers: vec!["fd42::53".parse().unwrap()],
            ..Zones::default()
        };
        let mut r = Resolver::new(asking, zones);
        let mut stack = Stack::new(&[IPV6.into()], 1280, 1);
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        let first = r.zone_out.remove(0);
        assert!(!first.overlay);
        r.expire(&mut stack, now + ZONE_TRY);
        let second = r.zone_out.remove(0);
        assert!(second.overlay && !second.tcp);
        assert_eq!(second.server, "[fd42::53]:53".parse().unwrap());
    }

    #[test]
    fn asks_the_usual_servers_itself() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let scoped = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 7);
        r.usual = Some(vec!["192.0.2.1:53".parse().unwrap(), scoped.into()]);
        let now = Instant::now();
        let ask = |stack: &mut Stack, r: &mut Resolver, port, name| {
            let q = query(port, name, None);
            exchange(stack, r, vec![packet(17, port, 53, &q)], vec![]);
        };
        // refused by the zone's server: on to the first usual one, whose
        // "no such name" is the answer
        ask(&mut stack, &mut r, 4000, "x.corp");
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 5, false)),
            server,
            &zone_answer(&up, 5, false),
            now,
        );
        let (usual, up) = sent(&mut r).remove(0);
        assert_eq!(usual, "192.0.2.1:53".parse().unwrap());
        r.zone_reply(
            &mut stack,
            own(usual, &zone_answer(&up, 3, false)),
            usual,
            &zone_answer(&up, 3, false),
            now,
        );
        assert!(r.waiting.is_empty() && r.zone_ids.is_empty());
        assert_eq!((r.counters.fallbacks, r.counters.passed_on), (1, 1));
        assert_eq!(
            (r.counters.upstream_answers, r.counters.zone_answers),
            (1, 0)
        );
        // silent: the next one, which has an interface that its datagrams'
        // sender doesn't show
        ask(&mut stack, &mut r, 4001, "example.com");
        assert_eq!(sent(&mut r).remove(0).0, usual);
        r.expire(&mut stack, now + USUAL_TRY + Duration::from_secs(1));
        let (second, up) = sent(&mut r).remove(0);
        assert_eq!(second, scoped.into());
        r.zone_reply(
            &mut stack,
            own(sender(second), &zone_answer(&up, 0, false)),
            sender(second),
            &zone_answer(&up, 0, false),
            now,
        );
        assert!(r.waiting.is_empty());
        assert_eq!(r.counters.silent, 0);
        // another network, with fewer servers: the waiting query asks there
        ask(&mut stack, &mut r, 4002, "example.com");
        assert_eq!(sent(&mut r).remove(0).0, scoped.into());
        let new: SocketAddr = "198.51.100.1:53".parse().unwrap();
        r.new_usual(&mut stack, vec![new], now);
        assert_eq!(sent(&mut r).remove(0).0, new);
        // and none
        r.new_usual(&mut stack, vec![], now);
        assert!(r.waiting.is_empty());
        assert_eq!(r.counters.servfail, 1);
        // the app isn't asked
        assert!(upstream.queries.try_recv().is_err());
        // no zone's server is one of these
        assert_eq!(r.status().zones.len(), 1);
    }

    #[test]
    fn usual_servers_never_ask_us() {
        let servers = [
            "192.0.2.1:53",
            "100.100.100.53:53",
            "[fd98:fb49:5e44::53]:53",
            "127.0.0.53:53",
        ]
        .map(|s| s.parse().unwrap());
        assert_eq!(usual_servers(&servers), [servers[0]]);
    }

    #[test]
    fn new_zones_route_waiting_queries_again() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let now = Instant::now();
        let q = query(1, "x.corp", None);
        let other = query(2, "example.com", None);
        exchange(
            &mut stack,
            &mut r,
            vec![packet(17, 4000, 53, &q), packet(17, 4001, 53, &other)],
            vec![],
        );
        let (server, up) = sent(&mut r).remove(0);
        // the same zones: nothing happens
        let same = Zones {
            forwards: forwards.to_vec(),
            ..Zones::default()
        };
        r.update(&mut stack, same, now);
        assert!(r.zone_out.is_empty());
        // x.corp moves to a server in the overlay
        let zones = Zones {
            forwards: vec![forward(&["x.corp"], &["fd42::53"], false)],
            overlay_servers: vec!["fd42::53".parse().unwrap()],
            ..Zones::default()
        };
        r.update(&mut stack, zones, now);
        let moved = r.zone_out.remove(0);
        assert!(moved.overlay);
        assert_eq!(moved.server, "[fd42::53]:53".parse().unwrap());
        // the old server's late reply doesn't count
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 0, false)),
            server,
            &zone_answer(&up, 0, false),
            now,
        );
        assert_eq!(r.waiting.len(), 2);
        // the new one's does
        r.zone_reply(
            &mut stack,
            Via::Overlay,
            moved.server,
            &zone_answer(&moved.msg, 0, false),
            now,
        );
        assert_eq!(r.waiting.len(), 1);
        // without zones, it goes upstream; the query already there stays
        exchange(&mut stack, &mut r, vec![packet(17, 4002, 53, &q)], vec![]);
        r.zone_out.clear();
        r.update(&mut stack, Zones::default(), now);
        assert!(r.zone_out.is_empty() && r.zone_ids.is_empty());
        let asked: Vec<Ask> = upstream.queries.try_iter().collect();
        assert_eq!(asked.len(), 2);
        assert_eq!(&asked[0].msg[2..], &other[2..]);
        assert_eq!(&asked[1].msg[2..], &q[2..]);
    }

    #[test]
    fn counters_and_status() {
        let forwards = [forward(&["corp"], &["192.0.2.53"], true)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let now = Instant::now();
        // REFUSED, then the fallback answers
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 5, false)),
            server,
            &zone_answer(&up, 5, false),
            now,
        );
        let ask = upstream.queries.try_recv().unwrap();
        // which the client may only keep for a short time
        let with_soa = |ttl: u32| {
            let mut msg = zone_answer(&ask.msg, 3, false);
            msg[9] = 1;
            msg.extend([0, 0, 6, 0, 1]);
            msg.extend(ttl.to_be_bytes());
            msg.extend([0, 0]);
            msg
        };
        replies(&mut stack);
        r.answer(&mut stack, (ask.id, Some(with_soa(86400))));
        assert_eq!(replies(&mut stack), [with_soa(FALLBACK_TTL)]);
        // silent, and upstream fails too
        exchange(&mut stack, &mut r, vec![packet(17, 4001, 53, &q)], vec![]);
        sent(&mut r);
        r.expire(&mut stack, Instant::now() + ZONE_TRY);
        let ask = upstream.queries.try_recv().unwrap();
        r.answer(&mut stack, (ask.id, None));
        // the zone's server answers
        exchange(&mut stack, &mut r, vec![packet(17, 4002, 53, &q)], vec![]);
        let (server, up) = sent(&mut r).remove(0);
        r.zone_reply(
            &mut stack,
            own(server, &zone_answer(&up, 0, false)),
            server,
            &zone_answer(&up, 0, false),
            now,
        );
        let status = r.status();
        assert_eq!(
            status.counters,
            DnsCounters {
                queries: 3,
                zone_answers: 1,
                upstream_answers: 1,
                servfail: 1,
                passed_on: 1,
                silent: 1,
                fallbacks: 2,
            }
        );
        assert_eq!(status.zones[0].zones, ["corp"]);
        assert_eq!(status.zones[0].servers[0].address, "192.0.2.53");
        assert!(!status.zones[0].servers[0].overlay && status.zones[0].fallback);
    }

    #[test]
    fn without_fallback_the_last_reply() {
        let forwards = [forward(&["corp"], &["192.0.2.53", "192.0.2.54"], false)];
        let (mut stack, mut r, upstream) = with_forwards(&forwards);
        let q = query(1, "x.corp", None);
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        let (server, up) = sent(&mut r).remove(0);
        let refused = zone_answer(&up, 5, false);
        r.zone_reply(&mut stack, own(server, &refused), server, &refused, now);
        // the second is silent: the first's REFUSED
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY);
        assert_eq!(replies(&mut stack), vec![zone_answer(&q, 5, false)]);
        assert!(upstream.queries.try_recv().is_err());
        // both silent: SERVFAIL
        exchange(&mut stack, &mut r, vec![packet(17, 4000, 53, &q)], vec![]);
        let now = Instant::now();
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY);
        sent(&mut r);
        r.expire(&mut stack, now + ZONE_TRY * 2);
        let out = replies(&mut stack);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][3] & 0xf, RCODE_SERVFAIL as u8);
    }
}
