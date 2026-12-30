//! A node's lifetime: prepared (everything opened that needs privileges),
//! then running in threads of its own until stopped.
//!
//! The two phases leave room for the sandbox in between (see `node::run`):
//! creating the TUN device and binding sockets needs capabilities that the
//! sandbox drops, and the sandbox has to be in place before any thread
//! starts, since every thread inherits it from the one that creates it.

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{Arc, Mutex, Weak},
    thread::{self, JoinHandle},
    time::Instant,
};

use crossbeam_channel::{Receiver, Sender, bounded};

use super::{
    SystemInfo, all_addresses, dns, dns_client, dns_servers, invalid, load_networks, resolver,
    settings, warn_overlapping_routes,
};
use crate::{
    controlplane::{
        control::{Command, Control, NetIo, NetworkSettings, Reload, hostnames},
        hosts::{DnsReply, Lookups},
        status::{ConntrackStatus, DnsStatus, Hostmap, RelayStatus, Status},
    },
    dataplane::{
        addressing::{Addressing, Own},
        buffer::{BufferPool, OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        firewall::Conntrack,
        pending::PendingTable,
        pipeline::Pipeline,
        resolver::{Injector, ResolverTap, ServeTap, ZoneTap},
        stream::{self, Doorbell, StreamSender},
        table::TunnelTable,
        tun::{Devices, Queues, TunInput, TunSink},
        udp::{UdpInput, UdpSink, bind_sockets, gso_supported},
        websocket,
        worker::{self, Shared},
    },
    node::config::Config,
    util::{
        prefix::{Prefix, PrefixSet},
        stop::Stop,
    },
};
use crate::{
    node::interfaces::{LocalDiscovery, Selected},
    sys::interfaces::Interface as SystemInterface,
};

// How much a node may have in flight. iOS ends a packet tunnel extension
// that takes more than about 50 MiB, and there a pool's unused buffers may
// count too (its allocator may write zeros into them): all pools together
// take at most about 30 MB there, about 120 MB elsewhere, mostly untouched.
/// Capacity of every reorder ring, in work items.
const RING_CAPACITY: usize = if SMALL { 32 } else { 256 };
const PENDING_BUFFERS: usize = if SMALL { 32 } else { 256 };
const PENDING_PER_PEER: usize = 16;
/// Receive buffers: these, and as many for each input.
const RECV_BUFFERS: (usize, usize) = if SMALL { (32, 32) } else { (512, 64) };
const SMALL: bool = cfg!(target_os = "ios");
/// Connections tracked at most.
const CONNTRACK_MAX: usize = if SMALL { 8192 } else { 65_536 };
/// Connections opened by any one peer tracked at most, so that one peer
/// can't fill the table (see `Conntrack`).
const CONNTRACK_PER_PEER: usize = CONNTRACK_MAX / 16;

/// What a TUN device for a node needs, for whoever sets it up (Android's
/// `VpnService.Builder`).
#[derive(Debug, PartialEq, Eq)]
pub struct Interface {
    /// The certificate's name (the first network's).
    pub name: String,
    /// Our addresses in all networks, from the certificates, with their
    /// networks' lengths.
    pub addresses: Vec<Prefix>,
    /// The overlay networks (those of our addresses), and the `routes`.
    pub routes: Vec<Prefix>,
    pub mtu: u16,
    /// With `[dns] resolver`: the resolver's addresses (see
    /// `node::resolver`), the system's DNS servers, each with a host route
    /// into the device.
    pub dns: Vec<std::net::IpAddr>,
}

/// Check a configuration as `Prepared::new` would (certificate, key, CAs,
/// PSKs), and say what its TUN device needs.
pub fn inspect(config: &Config) -> io::Result<Interface> {
    let networks = load_networks(config)?;
    let name = networks[0].identity.certificate.tbs().name.clone();
    interface(config, name, &addresses_by_network(&networks))
}

/// What `inspect` says, for a configuration without enrollment, with the
/// certificate checked against the CAs but no key or PSK read: for the
/// desktop service, which shows the network to every user who asks, and
/// shouldn't hold its key for that. That the key is the certificate's
/// shows when the network connects.
pub fn describe(config: &Config) -> io::Result<Interface> {
    let certificates = config
        .all_networks()
        .map(super::load_certificate)
        .collect::<io::Result<Vec<_>>>()?;
    let name = certificates[0].tbs().name.clone();
    let per_network: Vec<_> = certificates
        .iter()
        .map(|c| c.tbs().addresses.clone())
        .collect();
    interface(config, name, &per_network)
}

/// With our addresses in each network.
fn interface(config: &Config, name: String, per_network: &[Vec<Prefix>]) -> io::Result<Interface> {
    let addresses = per_network.concat();
    let mut routes: Vec<Prefix> = Vec::new();
    let networks = addresses.iter().map(|a| a.network());
    for route in networks.chain(config.routes.iter().map(|r| r.prefix)) {
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    let dns = resolver_addresses(config, per_network, true)?;
    Ok(Interface {
        name,
        addresses,
        routes,
        mtu: config.mtu,
        dns,
    })
}

/// Our addresses in each network.
fn addresses_by_network(networks: &[NetworkSettings]) -> Vec<Vec<Prefix>> {
    let certificates = networks.iter().map(|n| n.identity.certificate.tbs());
    certificates.map(|c| c.addresses.clone()).collect()
}

/// With `[dns] resolver`, the zones that have servers of their own (the
/// profile's and the bundle's, of all networks), for a system that asks
/// its DNS servers only for the names of some zones (iOS). Not part of
/// `Interface`: a running node takes new ones on a reload.
pub fn zones(config: &Config) -> Vec<String> {
    if !config.dns.resolver {
        return Vec::new();
    }
    config.zones()
}

/// The zones for the resolver, with our addresses in each network.
fn resolver_zones(config: &Config, per_network: &[Vec<Prefix>]) -> io::Result<resolver::Zones> {
    let networks = config.all_networks().zip(per_network);
    let networks: Vec<_> = networks
        .map(|(n, addresses)| resolver::ZoneNetwork {
            name: n.name.as_deref(),
            forwards: &n.dns.forward,
            addresses,
        })
        .collect();
    resolver::Zones::new(&networks, &config.first_gateways()).map_err(invalid)
}

/// With `[dns] resolver`, the resolver's addresses for ours in each network
/// (see `node::resolver`); an error where it can't run. Without it, but
/// where the resolver runs anyway (see `Config::runs_resolver`), none if it
/// can't. The system reaches it through the first network's device, unless
/// all networks have `one_device`.
fn resolver_addresses(
    config: &Config,
    per_network: &[Vec<Prefix>],
    one_device: bool,
) -> io::Result<Vec<std::net::IpAddr>> {
    if !config.runs_resolver() {
        return Ok(Vec::new());
    }
    let routes: Vec<Prefix> = config.routes.iter().map(|r| r.prefix).collect();
    let addresses = match one_device {
        true => resolver::addresses(&per_network.concat(), &routes),
        false => resolver::first_addresses(per_network, &routes),
    };
    if !config.dns.resolver {
        return Ok(addresses.unwrap_or_default());
    }
    if let Some(reason) = &config.no_resolver {
        return Err(invalid(format!("[dns] resolver can't be used: {reason}")));
    }
    resolver_zones(config, per_network)?;
    addresses.map_err(invalid)
}

/// The node's TUN devices.
pub enum Tun {
    /// Those we created, or the privileged parent (see `node::devices`), one
    /// for each network, in their order.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Devices(Vec<Queues>),
    /// A device someone else set up, with its addresses and routes, e.g.
    /// Android's `VpnService` (on iOS, a socket pair's end, see
    /// `sys::ios::tun`), for all networks: one queue, plain packets without
    /// virtio-net headers. Its MTU must be the configuration's.
    #[cfg(unix)]
    Fd(std::os::fd::OwnedFd),
}

/// The TUN devices for a new configuration, of those who create them for the
/// node (see `node::devices`).
pub struct NetworkDevices {
    /// Each network's, by its number (see `Devices`).
    pub numbers: Vec<u8>,
    /// Those that aren't there yet.
    pub new: Vec<(u8, Queues)>,
}

/// A node with everything opened, nothing running yet.
pub struct Prepared {
    config: Arc<Config>,
    networks: Vec<NetworkSettings>,
    /// Ours in all of them.
    addresses: Vec<Prefix>,
    devices: Arc<Devices>,
    sockets: Vec<UdpSocket>,
    /// The same ones, which `sys::underlay` keeps out of the tunnel for as
    /// long as these are here.
    followed: Vec<Arc<UdpSocket>>,
    /// Whether the kernel supports UDP GSO.
    gso: bool,
    dns: Option<dns::Client>,
    dns_replies: Receiver<DnsReply>,
    dns_replies_tx: Sender<DnsReply>,
    /// With `[dns] resolver`: its addresses, and both sides of its
    /// upstream (see `Node::upstream`).
    resolver: Vec<std::net::IpAddr>,
    upstream: Option<(resolver::Asking, resolver::Upstream)>,
    /// The underlying network's DNS servers, if the resolver asks them
    /// itself instead of its upstream, later ones, and who opens its TCP
    /// connections (see `resolver::Own`).
    usual_servers: Option<Vec<SocketAddr>>,
    new_servers: (Sender<Vec<SocketAddr>>, Receiver<Vec<SocketAddr>>),
    /// New zones for the resolver, on a reload (see `Node::reload`).
    zones: (Sender<resolver::Zones>, Receiver<resolver::Zones>),
    /// Requests for the resolver's status (see `Node::status`).
    dns_status: (Sender<Sender<DnsStatus>>, Receiver<Sender<DnsStatus>>),
    /// For the zones' servers (`[[dns.forward]]`): what of it has to be
    /// made here, where the sandbox still allows it.
    zone_sockets: resolver::ZoneSockets,
    /// With `[dns] resolver`: its zones, and the ports it asks those of
    /// their servers from that are in the overlay.
    resolver_zones: resolver::Zones,
    overlay_ports: Option<resolver::overlay::Reserved>,
    stop: Stop,
    /// For the "started" line: getting these may need system calls the
    /// sandbox doesn't allow.
    port: u16,
    /// The networks' devices, or the one for all.
    tun_names: Vec<String>,
    /// Whether someone else owns the device's MTU, addresses and routes (Android's
    /// `VpnService`), so that changing them needs a restart.
    fixed_device: bool,
    /// For WebSocket connections (see `Config::uses_websocket`): the
    /// listener (`websocket_listen`), and the WebSocket thread's doorbell,
    /// a socket made here because the sandbox doesn't allow it later.
    websocket_listener: Option<TcpListener>,
    /// How many connections the listener may accept at once, within the
    /// limit of open descriptors (read here, before the sandbox).
    websocket_max_connections: usize,
    doorbell: Option<Arc<Doorbell>>,
    /// With `gateway_proxy`: the proxy's doorbell, made here (it's a socket
    /// pair, which the sandbox doesn't allow later).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gateway: Option<Arc<Doorbell>>,
    /// Which of the system's networks the proxy's sockets go through.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gateway_networks: crate::node::gateway::Networks,
}

impl Prepared {
    /// Load the identity, and open the TUN device, the sockets and, for
    /// host names, the DNS client (with `system`'s DNS servers, unless the
    /// configuration has some, and hosts file).
    pub fn new(config: Config, system: &SystemInfo, tun: Tun) -> io::Result<Prepared> {
        Prepared::open(config, system, tun, None)
    }

    /// Like `new`, with the UDP sockets bound already (by the privileged
    /// parent, see `privsep`): as many as the configuration says, and the
    /// WebSocket listener if it says `websocket_listen`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn with_sockets(
        config: Config,
        system: &SystemInfo,
        tun: Tun,
        sockets: Vec<UdpSocket>,
        websocket: Option<TcpListener>,
    ) -> io::Result<Prepared> {
        if sockets.len() != config.udp_sockets {
            return Err(invalid(format!(
                "{} UDP sockets for udp_sockets = {}",
                sockets.len(),
                config.udp_sockets
            )));
        }
        if websocket.is_some() != config.websocket_listen.is_some() {
            return Err(invalid(
                "a WebSocket listener without websocket_listen, or none with it",
            ));
        }
        Prepared::open(config, system, tun, Some((sockets, websocket)))
    }

    fn open(
        mut config: Config,
        system: &SystemInfo,
        tun: Tun,
        given: Option<(Vec<UdpSocket>, Option<TcpListener>)>,
    ) -> io::Result<Prepared> {
        let mut networks = load_networks(&config)?;
        let addresses = all_addresses(&networks);
        warn_overlapping_routes(&config, &addresses);
        config.warn_not_hidden();
        #[cfg(unix)]
        let fixed_device = matches!(tun, Tun::Fd(_));
        #[cfg(not(unix))]
        let fixed_device = false;
        let per_network = addresses_by_network(&networks);
        let resolver = resolver_addresses(&config, &per_network, fixed_device)?;
        // the files' texts (keys among them) aren't needed anymore
        config.forget_files();
        let devices: Vec<Queues> = match tun {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            Tun::Devices(devices) => {
                if devices.len() != networks.len() {
                    return Err(invalid(format!(
                        "{} TUN devices for {} networks",
                        devices.len(),
                        networks.len()
                    )));
                }
                devices
            }
            #[cfg(unix)]
            Tun::Fd(fd) => {
                vec![vec![Arc::new(crate::dataplane::tun::TunDevice::from_fd(
                    fd,
                )?)]]
            }
        };
        if !fixed_device {
            networks.iter_mut().zip(0..).for_each(|(n, i)| n.device = i);
        }
        let name = |queues: &Queues| queues.first().and_then(|q| q.name.clone());
        let tun_names = devices.iter().map(name);
        let tun_names = tun_names.map(|n| n.unwrap_or_else(|| "(given)".into()));
        let tun_names = tun_names.collect();
        let devices = Arc::new(Devices::new(devices)?);
        let (sockets, websocket_listener) = match given {
            Some(given) => given,
            None => (
                bind_sockets(config.listen, config.udp_sockets)?,
                config.websocket_listen.map(websocket::bind).transpose()?,
            ),
        };
        let doorbell = config
            .uses_websocket()
            .then(Doorbell::new)
            .transpose()?
            .map(Arc::new);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let gateway = config
            .uses_gateway_proxy()
            .then(Doorbell::new)
            .transpose()?
            .map(Arc::new);
        // the proxy's sockets come out of the same descriptors
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let proxy_descriptors = match config.uses_gateway_proxy() {
            true => crate::node::gateway::MAX_SOCKETS as u64,
            false => 0,
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let proxy_descriptors = 0;
        let descriptors = match websocket_listener.is_some() || proxy_descriptors > 0 {
            true => crate::sys::stream::descriptor_limit().saturating_sub(proxy_descriptors),
            false => 0,
        };
        let websocket_max_connections = match &websocket_listener {
            Some(_) => websocket::max_connections(descriptors),
            None => 0,
        };
        let followed = sockets
            .iter()
            .map(|s| s.try_clone().map(Arc::new))
            .collect::<io::Result<Vec<_>>>()?;
        followed.iter().for_each(crate::sys::underlay::follow);
        let port = sockets[0].local_addr()?.port();
        let gso = gso_supported(&sockets[0]);
        if !gso {
            log::debug!("the kernel doesn't support UDP GSO: sending datagrams one by one");
        }
        // only for host names, so that nodes without them have no DNS
        // sockets
        // datagrams for the DNS client, from its receiving thread; while
        // the control thread is behind, more are dropped
        let (dns_replies_tx, dns_replies) = bounded(64);
        let dns = if config.has_host_names() {
            Some(dns_client(&config, system)?)
        } else {
            None
        };
        // with the resolver, ready for zones that come with a reload
        let zone_sockets = match resolver.is_empty() {
            true => resolver::ZoneSockets::none(),
            false => resolver::ZoneSockets::new(),
        };
        let (resolver_zones, overlay_ports) = match resolver.is_empty() {
            true => Default::default(),
            false => (
                resolver_zones(&config, &per_network)?,
                Some(resolver::overlay::Reserved::new()?),
            ),
        };
        resolver_zones.log();
        // in the apps, the app asks the system
        let usual_servers = config
            .sets_system_dns()
            .then(|| resolver::usual_servers(&dns_servers(&config, &system.usual_servers)));
        Ok(Prepared {
            config: Arc::new(config),
            networks,
            addresses,
            devices,
            sockets,
            followed,
            gso,
            dns,
            dns_replies,
            dns_replies_tx,
            upstream: (!resolver.is_empty()).then(resolver::upstream),
            usual_servers,
            new_servers: bounded(resolver::ZONES_QUEUE),
            zones: bounded(resolver::ZONES_QUEUE),
            dns_status: bounded(1),
            zone_sockets,
            resolver_zones,
            overlay_ports,
            resolver,
            stop: Stop::new()?,
            port,
            tun_names,
            fixed_device,
            websocket_listener,
            websocket_max_connections,
            doorbell,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gateway,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gateway_networks: Default::default(),
        })
    }

    /// The UDP port the node listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The configuration the node runs with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Start the node's threads. They run in a thread of the node's own,
    /// which owns what they share; errors after this point are returned
    /// by `Node::wait`.
    pub fn start(self) -> io::Result<Node> {
        let per_network = addresses_by_network(&self.networks);
        for (at, network) in self.networks.iter().enumerate().skip(1) {
            let tbs = network.identity.certificate.tbs();
            log::info!(
                network = network.name.as_deref().unwrap_or_default(),
                name = tbs.name.as_str(),
                addresses = tbs.addresses.iter().map(Prefix::to_string).collect::<Vec<_>>().join(",").as_str(),
                groups = tbs.groups.join(",").as_str(),
                tun = self.tun_names.get(at).unwrap_or(&self.tun_names[0]).as_str();
                "also in this network"
            );
        }
        let tbs = self.networks[0].identity.certificate.tbs();
        log::info!(
            name = tbs.name.as_str(),
            addresses = tbs.addresses.iter().map(Prefix::to_string).collect::<Vec<_>>().join(",").as_str(),
            groups = tbs.groups.join(",").as_str(),
            port = self.port,
            tun = self.tun_names[0].as_str();
            "started"
        );
        let served = self.config.served();
        if !served.is_empty() {
            // a rule with a broad local_cidrs makes us forward far: say so
            log::info!(networks:% = served; "serving networks behind this node");
        }
        let (commands_tx, commands_rx) = bounded(1);
        let (events_tx, events_rx) = bounded(16);
        let node = Node {
            upstream: self.upstream.as_ref().map(|(_, upstream)| upstream.clone()),
            zones: self.upstream.is_some().then(|| self.zones.0.clone()),
            new_servers: self.new_servers.0.clone(),
            dns_status: self.upstream.is_some().then(|| self.dns_status.0.clone()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gateway_networks: self.gateway_networks.clone(),
            config: self.config.clone(),
            devices: Arc::downgrade(&self.devices),
            fixed_device: self.fixed_device,
            has_dns: self.dns.is_some(),
            listen: SocketAddr::new(self.config.listen.ip(), self.port),
            commands: commands_tx.clone(),
            local: Mutex::new(Local {
                interfaces: None,
                settings: self.config.local_discovery.clone(),
                selected: Selected::default(),
                per_network,
            }),
            events: events_tx.clone(),
            thread: Mutex::new(None),
        };
        let thread = thread::Builder::new()
            .name("node".into())
            .spawn(move || self.run(commands_tx, commands_rx, events_tx, events_rx))?;
        *node.thread.lock().unwrap() = Some(thread);
        // on computers, whoever started us watches them (see
        // `interfaces::Discovery`)
        #[cfg(any(target_os = "android", target_os = "ios"))]
        node.list_interfaces();
        Ok(node)
    }

    /// The node's own thread: set up what the threads share, run them,
    /// and stop them on request or on the first error.
    fn run(
        self,
        commands_tx: Sender<Command>,
        commands_rx: Receiver<Command>,
        events_tx: Sender<Event>,
        events_rx: Receiver<Event>,
    ) -> io::Result<()> {
        let Prepared {
            config,
            networks,
            addresses,
            devices,
            fixed_device,
            sockets,
            followed: _followed,
            gso,
            dns,
            dns_replies,
            dns_replies_tx,
            resolver,
            upstream,
            usual_servers,
            new_servers: (_, new_servers),
            zones: (_, new_zones),
            dns_status: (_, dns_status),
            zone_sockets,
            resolver_zones,
            overlay_ports,
            stop,
            websocket_listener,
            websocket_max_connections,
            doorbell,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gateway,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gateway_networks,
            ..
        } = self;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let gateway: Option<()> = None;
        // with WebSocket connections, their thread is one more input
        // and with zones' servers in the overlay, the resolver
        let overlay = overlay_ports.is_some();
        // and so is a lighthouse's DNS server
        let serve = config.serves_dns();
        let inputs = config.udp_sockets
            + config.tun_queues
            + usize::from(doorbell.is_some())
            + usize::from(overlay)
            + usize::from(serve)
            + usize::from(gateway.is_some());
        // every I/O thread holds up to 32 receive buffers, plus work in
        // flight
        let recv_pool = BufferPool::new(RECV_BUFFERS.0 + RECV_BUFFERS.1 * inputs, RECV_BUF_SIZE);
        // enough for every ring slot plus one per worker and the control
        // thread, so outputs never run out; a relay's UDP inputs may need a
        // second one per slot for forwarded datagrams. Whoever drains a UDP
        // input's ring may need two more: one to rebuild an output with the
        // packets it reassembled from fragments, and one for its firewall's
        // answers to them.
        let forward_outputs = if config.relays_anywhere() {
            config.udp_sockets * RING_CAPACITY
        } else {
            0
        };
        // With WebSocket connections, every pipeline and the control thread
        // hand outputs for them to the WebSocket thread, whose queues hold
        // up to QUEUE_CAPACITY each; its own pipeline receives like a UDP
        // input.
        let stream_senders = match doorbell {
            Some(_) => inputs + 1,
            None => 0,
        };
        let stream_outputs = match doorbell {
            Some(_) => {
                stream_senders * stream::QUEUE_CAPACITY
                    + forward_outputs / config.udp_sockets.max(1)
                    + 2
            }
            None => 0,
        };
        let output_pool = BufferPool::new(
            inputs * RING_CAPACITY
                + forward_outputs
                + 2 * config.udp_sockets
                + config.threads
                + 1
                + stream_outputs,
            OUTPUT_BUF_SIZE,
        );
        let pending_pool = BufferPool::new(PENDING_BUFFERS, RECV_BUF_SIZE);
        let (control_tx, control_rx) = bounded(1024);
        let (handshakes_tx, handshakes_rx) = bounded(1024);
        // ICMP errors, which anyone can send, in a channel of their own
        let (errors_tx, errors_rx) = bounded(crate::controlplane::control::ERRORS_CAPACITY);
        // the resolver's packets, from the workers to its thread
        let (resolver_tx, resolver_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let tap = (!resolver.is_empty()).then(|| ResolverTap::new(&resolver, resolver_tx));
        // the replies of zones' servers in the overlay, from the workers
        let (zone_tap_tx, zone_tap_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let zone_tap = overlay_ports
            .as_ref()
            .map(|ports| ZoneTap::new(ports.ports(), zone_tap_tx));
        // peers' DNS queries, from the workers to our server
        let (serve_tx, serve_rx) = bounded(crate::dataplane::resolver::QUEUE);
        let serving = networks.iter().filter(|n| n.dns_zone.is_some());
        let serving = serving.flat_map(|n| n.identity.certificate.tbs().ips());
        let serving = PrefixSet::new(serving.map(Prefix::host));
        let serve_tap = serve.then(|| ServeTap::new(serve_tx, serving));
        // packets to the networks we serve, from the workers to the
        // gateway proxy
        let (gateway_tx, gateway_rx) =
            bounded::<(std::net::Ipv6Addr, Vec<u8>)>(crate::dataplane::gateway::QUEUE);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let gateway_tap = gateway.as_ref().map(|doorbell| {
            crate::dataplane::gateway::GatewayTap::new(gateway_tx, doorbell.clone())
        });
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let gateway_tap = {
            drop(gateway_tx);
            None
        };
        let addressing = Addressing::new(Own::new(&addresses), config.served(), config.routes());
        let shared = Shared {
            table: TunnelTable::new(),
            relay: Default::default(),
            conntrack: Conntrack::new(CONNTRACK_MAX, CONNTRACK_PER_PEER),
            pending: PendingTable::new(&pending_pool, PENDING_PER_PEER),
            output_pool: &output_pool,
            control: control_tx,
            handshakes: handshakes_tx,
            addressing: match fixed_device {
                true => addressing.translating(),
                false => addressing,
            },
            tun_offload: devices.offload,
            epoch: Instant::now(),
            counters: worker::counters(config.threads),
            stream_ids: Default::default(),
            resolver: tap,
            zone_tap,
            serve_tap,
            gateway_tap,
        };

        // a sender to the WebSocket thread for every pipeline and the
        // control thread
        let (mut stream_senders, stream_commands, stream_receiver) = match doorbell {
            Some(doorbell) => {
                let (senders, commands, receiver) = stream::channel_with(doorbell, stream_senders);
                (senders, Some(commands), Some(receiver))
            }
            None => (Vec::new(), None, None),
        };
        let mut stream_sender = || -> Option<StreamSender> { stream_senders.pop() };

        // UDP socket i writes received packets to queue i % tun_queues of
        // their TUN device, queue j of every device sends through socket j % udp_sockets
        let mut udp_pipelines = Vec::with_capacity(sockets.len());
        // for `weft status`
        let (mut udp_sinks, mut tun_sinks) = (Vec::new(), Vec::new());
        for (i, socket) in sockets.iter().enumerate() {
            let sink = TunSink::new(devices.clone(), i);
            // forwarded datagrams leave through the socket they arrived on
            let forward = UdpSink::new(socket.try_clone()?, gso);
            tun_sinks.push(sink.stats.clone());
            udp_sinks.push(forward.stats.clone());
            udp_pipelines.push(Pipeline::receiving(
                RING_CAPACITY,
                Box::new(sink),
                Some(Box::new(forward)),
                stream_sender(),
            ));
        }
        let mut tun_pipelines = Vec::with_capacity(devices.queues());
        for j in 0..devices.queues() {
            let sink = UdpSink::new(sockets[j % sockets.len()].try_clone()?, gso);
            // Packet Too Big goes back into the same queue
            let back = TunSink::new(devices.clone(), j);
            udp_sinks.push(sink.stats.clone());
            tun_sinks.push(back.stats.clone());
            tun_pipelines.push(Pipeline::with_side(
                RING_CAPACITY,
                Box::new(sink),
                Some(Box::new(back)),
                stream_sender(),
            ));
        }
        let (udp_pipelines, udp_producers): (Vec<_>, Vec<_>) = udp_pipelines.into_iter().unzip();
        let (tun_pipelines, tun_producers): (Vec<_>, Vec<_>) = tun_pipelines.into_iter().unzip();
        // datagrams from WebSocket connections, like those from a UDP
        // socket: forwarded ones leave through the first socket (or a
        // connection)
        let websocket_pipeline = match stream_receiver {
            Some(_) => {
                let sink = TunSink::new(devices.clone(), 0);
                let forward = UdpSink::new(sockets[0].try_clone()?, gso);
                tun_sinks.push(sink.stats.clone());
                udp_sinks.push(forward.stats.clone());
                Some(Pipeline::receiving(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(forward)),
                    stream_sender(),
                ))
            }
            None => None,
        };
        let (websocket_pipeline, websocket_producer) = websocket_pipeline.unzip();
        // the resolver's queries to zones' servers in the overlay, like a
        // TUN queue's packets
        let resolver_pipeline = match overlay {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices.clone(), 0);
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (resolver_pipeline, resolver_producer) = resolver_pipeline.unzip();
        // the gateway proxy's answers, the same way
        let gateway_pipeline = match gateway.is_some() {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices.clone(), 0);
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (gateway_pipeline, gateway_producer) = gateway_pipeline.unzip();
        // and the DNS server's
        let serve_pipeline = match serve {
            true => {
                let sink = UdpSink::new(sockets[0].try_clone()?, gso);
                let back = TunSink::new(devices.clone(), 0);
                udp_sinks.push(sink.stats.clone());
                tun_sinks.push(back.stats.clone());
                Some(Pipeline::with_side(
                    RING_CAPACITY,
                    Box::new(sink),
                    Some(Box::new(back)),
                    stream_sender(),
                ))
            }
            false => None,
        };
        let (serve_pipeline, serve_producer) = serve_pipeline.unzip();
        let control_streams = stream_sender();
        // the system reaches the resolver through the first device
        let resolver_device = devices.first();

        // after the pipelines: work items borrow them
        // a queue per input: its reorder ring keeps at most RING_CAPACITY
        // items in flight
        let (work_txs, work_rx) =
            crate::util::work_queue::bounded(RING_CAPACITY, inputs, config.threads);
        let mut work_txs = work_txs.into_iter();

        // an I/O thread's error stops the node
        let fail = |what: String, e: io::Error| {
            let error = io::Error::new(e.kind(), format!("{what}: {e}"));
            let _ = events_tx.try_send(Event::Failed(error));
        };
        let fail = &fail;

        // Every thread borrows the pools, pipelines and shared state above,
        // so they all end with the scope.
        // the resolver thread waits on channels: it ends when this closes
        let (quit_tx, quit_rx) = bounded::<()>(0);
        thread::scope(|scope| {
            let mut control_running = false;
            let result: io::Result<()> = (|| {
                for (i, ((socket, pipeline), producer)) in sockets
                    .iter()
                    .zip(&udp_pipelines)
                    .zip(udp_producers)
                    .enumerate()
                {
                    let input = UdpInput::new(
                        socket.try_clone()?,
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
                        errors_tx.clone(),
                        &stop,
                    );
                    thread::Builder::new()
                        .name(format!("udp-{i}"))
                        .spawn_scoped(scope, move || {
                            if let Err(e) = input.run() {
                                fail(format!("UDP socket {i}"), e);
                            }
                        })?;
                }
                for (j, (pipeline, producer)) in tun_pipelines.iter().zip(tun_producers).enumerate()
                {
                    let input = TunInput::new(
                        devices.clone(),
                        j,
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
                        &stop,
                    );
                    thread::Builder::new()
                        .name(format!("tun-{j}"))
                        .spawn_scoped(scope, move || {
                            if let Err(e) = input.run() {
                                fail(format!("TUN queue {j}"), e);
                            }
                        })?;
                }
                let mut websocket_stats = None;
                if let Some(((receiver, pipeline), producer)) = stream_receiver
                    .zip(websocket_pipeline.as_ref())
                    .zip(websocket_producer)
                {
                    let listener =
                        websocket_listener.map(|socket| crate::dataplane::websocket::Listener {
                            socket,
                            path: config.websocket_path.clone(),
                            max_connections: websocket_max_connections,
                        });
                    let io = crate::dataplane::websocket::WebSocketIo::new(
                        listener,
                        &shared.stream_ids,
                        receiver,
                        &recv_pool,
                        pipeline,
                        producer,
                        work_txs.next().expect("a work queue per input"),
                        shared.control.clone(),
                        &stop,
                    )?;
                    websocket_stats = Some(io.shared_stats());
                    thread::Builder::new()
                        .name("websocket".into())
                        .spawn_scoped(scope, move || {
                            if let Err(e) = io.run() {
                                fail("WebSocket connections".into(), e);
                            }
                        })?;
                }
                let resolver_work =
                    overlay.then(|| work_txs.next().expect("a work queue per input"));
                let gateway_work = gateway
                    .is_some()
                    .then(|| work_txs.next().expect("a work queue per input"));
                let serve_work = serve.then(|| work_txs.next().expect("a work queue per input"));
                // the workers end once the I/O threads have, and with them
                // every sender of work
                drop(work_txs);

                for id in 0..config.threads {
                    let work_rx = work_rx.clone();
                    let shared = &shared;
                    thread::Builder::new()
                        .name(format!("worker-{id}"))
                        .spawn_scoped(scope, move || worker::run(id, work_rx, shared, None))?;
                }

                #[cfg(any(target_os = "linux", target_os = "android"))]
                if let (Some(doorbell), Some(pipeline), Some(producer), Some(work)) = (
                    gateway,
                    gateway_pipeline.as_ref(),
                    gateway_producer,
                    gateway_work,
                ) {
                    let injector = Injector::new(&recv_pool, pipeline, producer, work);
                    let (addressing, stop, mtu) = (&shared.addressing, &stop, config.mtu);
                    thread::Builder::new().name("gateway".into()).spawn_scoped(
                        scope,
                        move || {
                            crate::node::gateway::run(
                                gateway_rx,
                                &doorbell,
                                addressing,
                                &gateway_networks,
                                injector,
                                mtu,
                                stop,
                            )
                        },
                    )?;
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let _ = (gateway_pipeline, gateway_producer, gateway_work, gateway_rx);

                let hostnames = hostnames::Published::default();
                if let Some(((pipeline, producer), work)) =
                    serve_pipeline.as_ref().zip(serve_producer).zip(serve_work)
                {
                    let injector = Injector::new(&recv_pool, pipeline, producer, work);
                    let (names, quit) = (hostnames.clone(), quit_rx.clone());
                    thread::Builder::new()
                        .name("dns-server".into())
                        .spawn_scoped(scope, move || {
                            super::serve::run(&names, serve_rx, injector, quit)
                        })?;
                }

                if let Some((asking, _)) = upstream {
                    // the zones' servers' replies, from a thread of their own
                    let (zone_tx, zone_rx) = bounded(resolver::MAX_WAITING);
                    let zone_sockets = &zone_sockets;
                    let stop = &stop;
                    thread::Builder::new()
                        .name("resolver-zones".into())
                        .spawn_scoped(scope, move || {
                            resolver::receive(zone_sockets, &zone_tx, stop)
                        })?;
                    let quit = quit_rx.clone();
                    let (resolver, device, mtu) = (&resolver, &resolver_device, config.mtu);
                    let overlay = resolver_pipeline
                        .as_ref()
                        .zip(resolver_producer)
                        .zip(resolver_work)
                        .zip(overlay_ports)
                        .map(|(((pipeline, producer), work), ports)| {
                            resolver::Overlay::new(
                                Injector::new(&recv_pool, pipeline, producer, work),
                                zone_tap_rx,
                                ports,
                                mtu,
                            )
                        });
                    let own = resolver::Own {
                        servers: usual_servers,
                        new_servers,
                    };
                    thread::Builder::new()
                        .name("resolver".into())
                        .spawn_scoped(scope, move || {
                            super::resolver::run(
                                resolver,
                                mtu,
                                device,
                                resolver_rx,
                                asking,
                                resolver_zones,
                                new_zones,
                                zone_sockets,
                                zone_rx,
                                own,
                                overlay,
                                dns_status,
                                quit,
                            )
                        })?;
                }
                // without a DNS client, the channel closes right away
                let lookups: Option<Box<dyn Lookups>> = match dns {
                    Some(client) => {
                        let sockets = client.sockets();
                        let stop = &stop;
                        thread::Builder::new()
                            .name("dns".into())
                            .spawn_scoped(scope, move || {
                                dns::receive(&sockets, &dns_replies_tx, stop)
                            })?;
                        Some(Box::new(client))
                    }
                    None => {
                        drop(dns_replies_tx);
                        None
                    }
                };
                // the control thread opens connections to lighthouses and
                // relays, and sends handshakes through all of them
                let io = NetIo::new(
                    sockets[0].try_clone()?,
                    control_streams.zip(stream_commands),
                    TunSink::new(devices.clone(), 0),
                );
                let mut control = Control::new(
                    networks,
                    &shared,
                    Box::new(io),
                    settings(&config),
                    lookups,
                    Instant::now(),
                );
                control.watch_sinks(udp_sinks, tun_sinks);
                if serve {
                    control.publish_hostnames(hostnames);
                }
                if let Some(stats) = websocket_stats {
                    control.watch_websocket(stats);
                }
                thread::Builder::new()
                    .name("control".into())
                    .spawn_scoped(scope, move || {
                        control.run(
                            control_rx,
                            handshakes_rx,
                            errors_rx,
                            commands_rx,
                            dns_replies,
                        )
                    })?;
                control_running = true;

                // until stopped, or the first error
                match events_rx.recv() {
                    Ok(Event::Failed(e)) => Err(e),
                    Ok(Event::Stop) | Err(_) => Ok(()),
                }
            })();
            if control_running {
                // tell the peers, even after an error: the other side
                // (UDP or TUN) may still work
                shut_down(&commands_tx);
            }
            // this ends the other threads, which the scope then waits for
            stop.stop();
            drop(quit_tx);
            result
        })
    }
}

/// What the node's own thread waits for.
enum Event {
    Stop,
    Failed(io::Error),
}

/// A running node. Dropping it stops it, and waits for that.
/// How long `Node::status` waits for the control thread.
const STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// What we know of the system's interfaces, and of ours.
struct Local {
    /// `None` until we're told.
    interfaces: Option<Vec<SystemInterface>>,
    settings: LocalDiscovery,
    /// What the control thread has of them.
    selected: Selected,
    /// Our addresses in each network.
    per_network: Vec<Vec<Prefix>>,
}

pub struct Node {
    /// What it was started with, to compare reloads with.
    config: Arc<Config>,
    /// As long as it runs: they close when it stops.
    devices: Weak<Devices>,
    /// See `Prepared::fixed_device`: otherwise, whoever reloads sets the
    /// device's MTU, addresses and routes, and the node follows.
    fixed_device: bool,
    /// Whether there's a DNS client, for host names.
    has_dns: bool,
    /// Where the UDP sockets are bound (with the port, if `listen` left it
    /// to the system), for `status`.
    listen: SocketAddr,
    commands: Sender<Command>,
    local: Mutex<Local>,
    events: Sender<Event>,
    thread: Mutex<Option<JoinHandle<io::Result<()>>>>,
    upstream: Option<resolver::Upstream>,
    /// With `[dns] resolver`: where new zones go, on a reload.
    zones: Option<Sender<resolver::Zones>>,
    /// Where the resolver learns of other DNS servers.
    new_servers: Sender<Vec<SocketAddr>>,
    /// With `[dns] resolver`: where requests for its status go.
    dns_status: Option<Sender<Sender<DnsStatus>>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gateway_networks: crate::node::gateway::Networks,
}

impl Node {
    /// Ours in all networks.
    fn addresses(&self) -> Vec<Prefix> {
        let local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        local.per_network.concat()
    }

    /// The system's networks have other DNS servers now: the resolver asks
    /// those for what the zones' servers don't know, unless `dns_servers`
    /// says which.
    pub fn usual_servers(&self, servers: Vec<SocketAddr>) {
        if self.config.dns_servers.is_empty() {
            let _ = self.new_servers.try_send(resolver::usual_servers(&servers));
        }
    }

    /// The system's network interfaces, for our addresses in local
    /// networks: at the start, and whenever they change.
    pub fn interfaces(&self, interfaces: Vec<SystemInterface>) {
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        let first = local.interfaces.is_none();
        local.interfaces = Some(interfaces);
        // the apps know better when the network changed, and say so
        let apps = cfg!(any(target_os = "android", target_os = "ios"));
        self.select_local(&mut local, !first && !apps);
    }

    /// Tell the control thread our addresses in local networks, if they are
    /// others now. If that's not because of the configuration
    /// (`may_move`), the network may have changed, too.
    fn select_local(&self, local: &mut Local, may_move: bool) {
        let Some(interfaces) = &local.interfaces else {
            return;
        };
        let addresses = local.per_network.concat();
        let selected = Selected::new(interfaces, &local.settings, self.listen, &addresses);
        if selected == local.selected {
            return;
        }
        let command = Command::Local {
            local: selected.local.clone(),
            moved: may_move && selected.moved(&local.selected),
        };
        local.selected = selected;
        // if it has stopped, `wait` says why
        let _ = self.commands.send(command);
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn list_interfaces(&self) {
        match crate::sys::interfaces::list() {
            Ok(interfaces) => self.interfaces(interfaces),
            Err(e) => log::warn!(error:% = e; "can't list the network interfaces"),
        }
    }

    /// Tell the peers that their tunnels are closed, and stop. Returns
    /// right away; `wait` waits for the end.
    pub fn stop(&self) {
        let _ = self.events.try_send(Event::Stop);
    }

    /// Apply a new configuration: identity, peers, rules and timers.
    /// Settings that only take effect on a restart are logged, and keep
    /// their old values. Fails if the configuration doesn't fit the
    /// running node, or the node has stopped. For a device someone else set
    /// up (`Tun::Fd`), which stays as it is.
    pub fn reload(&self, config: Config) -> io::Result<()> {
        if !self.fixed_device {
            return Err(invalid("a reload without the networks' TUN devices"));
        }
        self.reload_with(config, None)
    }

    /// The same, for a node with a device per network: it may be in other
    /// networks, or have other addresses. Whoever created the devices sets
    /// them there, and removes those that no network has anymore, which the
    /// node uses no longer.
    pub fn reload_devices(&self, config: Config, devices: NetworkDevices) -> io::Result<()> {
        let NetworkDevices { numbers, new } = devices;
        let ours = self.devices.upgrade();
        let ours = ours.ok_or_else(|| io::Error::other("the node has stopped"))?;
        let had = ours.numbers();
        ours.add(new)?;
        let there = ours.numbers();
        let reloaded = match numbers.iter().find(|n| !there.contains(n)) {
            None => self.reload_with(config, Some(&numbers)),
            Some(number) => Err(invalid(format!("there's no TUN device {number}"))),
        };
        let keep = match reloaded {
            Ok(()) => &numbers,
            Err(_) => &had,
        };
        // the network changed anyway: it isn't worth failing for
        if let Err(e) = ours.retain(keep) {
            log::warn!(error:% = e; "can't let go of a TUN device");
        }
        reloaded
    }

    fn reload_with(&self, config: Config, devices: Option<&[u8]>) -> io::Result<()> {
        let running = &self.config;
        if config.has_host_names() && !self.has_dns {
            return Err(invalid(
                "[hosts] has host names now: the DNS client for them only starts with Peerlark, so \
                 this needs a restart",
            ));
        }
        // the enrollment thread, and the sandbox that lets it connect
        let enrolled = |config: &Config| config.enrollments().next().is_some();
        if enrolled(&config) && !enrolled(running) {
            return Err(invalid(
                "the configuration has an enrollment now, the first one: this needs a restart",
            ));
        }
        let mut networks = load_networks(&config)?;
        if let Some(devices) = devices {
            if devices.len() != networks.len() {
                return Err(invalid("not a TUN device for each network"));
            }
            networks
                .iter_mut()
                .zip(devices)
                .for_each(|(n, d)| n.device = *d);
        }
        let addresses = all_addresses(&networks);
        let per_network = addresses_by_network(&networks);
        warn_overlapping_routes(&config, &addresses);
        config.warn_not_hidden();
        resolver_addresses(&config, &per_network, self.fixed_device)?;
        // the resolver takes new zones right away (starting it needs a
        // restart, and in the apps, turning it off, too)
        let zones = match &self.zones {
            Some(tx) if config.dns.resolver || !self.fixed_device => {
                Some((tx, resolver_zones(&config, &per_network)?))
            }
            _ => None,
        };
        // whoever set up the device gave it our addresses
        if self.fixed_device && per_network.concat() != self.addresses() {
            return Err(invalid(
                "our addresses are others now (another network, or a new certificate); \
                 changing them needs a restart",
            ));
        }
        // the first network's device, and those of the networks that stay
        let names = |config: &Config| {
            let further = config.networks.iter();
            let further = further.map(|n| (n.name.clone(), n.tun_name.clone()));
            (config.tun_name.clone(), further.collect::<Vec<_>>())
        };
        let renamed = |a: &Config, b: &Config| {
            let ((first, a), (other, b)) = (names(a), names(b));
            let of = |name: &Option<String>| b.iter().find(|n| n.0 == *name);
            first != other || a.iter().any(|n| of(&n.0).is_some_and(|m| m.1 != n.1))
        };
        let restart = [
            ("listen", config.listen != running.listen),
            ("tun_name", renamed(&config, running)),
            ("mtu", self.fixed_device && config.mtu != running.mtu),
            ("threads", config.threads != running.threads),
            ("udp_sockets", config.udp_sockets != running.udp_sockets),
            ("tun_queues", config.tun_queues != running.tun_queues),
            ("lock_memory", config.lock_memory != running.lock_memory),
            ("sandbox", config.sandbox != running.sandbox),
            (
                "windows_firewall_bypass",
                config.windows_firewall_bypass != running.windows_firewall_bypass,
            ),
            (
                "windows_network_category",
                config.windows_network_category != running.windows_network_category,
            ),
            ("local_api", config.local_api != running.local_api),
            ("dns_servers", config.dns_servers != running.dns_servers),
            (
                "[dns] resolver",
                match self.fixed_device {
                    true => config.dns.resolver != running.dns.resolver,
                    false => config.dns.resolver && self.zones.is_none(),
                },
            ),
            ("[dns.serve]", config.serves_dns() != running.serves_dns()),
            (
                "routes",
                self.fixed_device && config.routes != running.routes,
            ),
            (
                "websocket_listen",
                config.websocket_listen != running.websocket_listen,
            ),
            (
                "websocket_path",
                config.websocket_path != running.websocket_path,
            ),
            (
                "gateway_proxy",
                config.uses_gateway_proxy() != running.uses_gateway_proxy(),
            ),
            // the WebSocket thread only starts if it's needed at the start
            // (and only then does the sandbox allow its sockets)
            (
                "the first WebSocket URLs",
                config.opens_websockets() && !running.uses_websocket(),
            ),
        ];
        for (name, changed) in restart {
            if changed {
                log::warn!(setting = name; "a setting changed that only takes effect on a restart");
            }
        }
        let reload = Reload {
            networks,
            settings: settings(&config),
        };
        self.commands
            .send(Command::Reload(Box::new(reload)))
            .map_err(|_| io::Error::other("the node has stopped"))?;
        {
            let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
            local.settings = config.local_discovery.clone();
            local.per_network = per_network;
            self.select_local(&mut local, false);
        }
        if let Some((tx, zones)) = zones {
            zones.log();
            if tx.try_send(zones).is_err() {
                return Err(io::Error::other(
                    "the DNS resolver didn't take the new [[dns.forward]] zones (stopped, or too \
                     many reloads at once)",
                ));
            }
        }
        Ok(())
    }

    /// With `[dns] resolver`: where its queries for the underlying
    /// network's resolvers come out, for whoever asks them (on Android, the
    /// app).
    pub fn upstream(&self) -> Option<resolver::Upstream> {
        self.upstream.clone()
    }

    /// The network under the node changed, e.g. a phone moved from Wi-Fi
    /// to mobile data: tell the peers where we are now, and ask
    /// `dns_servers` for host names from now on (unless empty). Fails if
    /// the node has stopped.
    pub fn network_changed(&self, dns_servers: Vec<SocketAddr>) -> io::Result<()> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        self.list_interfaces();
        self.commands
            .send(Command::NetworkChanged { dns_servers })
            .map_err(|_| io::Error::other("the node has stopped"))
    }

    /// The local networks the system is in, for the gateway proxy's
    /// connections to hosts in them (see `gateway::Networks`). Unless told,
    /// the system decides.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn gateway_networks(
        &self,
        networks: Vec<(Prefix, u64)>,
        bind: crate::node::gateway::BindSocket,
    ) {
        self.gateway_networks.set(networks, bind);
    }

    /// Tell the node how a reload went, whether or not it got as far as
    /// `reload` (e.g. a broken configuration file), for `weft status`.
    pub fn reloaded(&self, result: Result<(), String>) {
        let _ = self.commands.send(Command::Reloaded(result));
    }

    /// A snapshot of the node and its peers, from the control thread.
    /// Fails if the node has stopped, or the control thread doesn't answer
    /// in time (e.g. busy with a long reload).
    pub fn status(&self) -> io::Result<Status> {
        let mut status = self.ask(Command::Status)?;
        status.node.listen = Some(self.listen.to_string());
        status.dns = self.dns_status();
        Ok(status)
    }

    /// With `[dns] resolver`: its zones and counters, from its thread
    /// (`None` without, or if it doesn't answer in time).
    pub fn dns_status(&self) -> Option<DnsStatus> {
        let requests = self.dns_status.as_ref()?;
        // the resolver's thread answers between packets
        let (answer, receive) = bounded(1);
        requests.send_timeout(answer, STATUS_TIMEOUT).ok()?;
        receive.recv_timeout(STATUS_TIMEOUT).ok()
    }

    /// A lighthouse's records, from the control thread (see `status`).
    pub fn hostmap(&self) -> io::Result<Hostmap> {
        self.ask(Command::Hostmap)
    }

    /// A peer's connections in conntrack, by any of its overlay addresses
    /// (see `status`).
    pub fn conntrack(&self, peer: std::net::IpAddr) -> io::Result<ConntrackStatus> {
        let peer = match peer {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        self.ask(|answer| Command::Conntrack(peer, answer))
    }

    /// A relay's registrations and connections (see `status`).
    pub fn relay(&self) -> io::Result<RelayStatus> {
        self.ask(Command::Relay)
    }

    fn ask<T>(&self, command: impl FnOnce(Sender<T>) -> Command) -> io::Result<T> {
        let (answer, receive) = bounded(1);
        self.commands
            .send_timeout(command(answer), STATUS_TIMEOUT)
            .map_err(|_| io::Error::other("the node has stopped or is busy"))?;
        receive
            .recv_timeout(STATUS_TIMEOUT)
            .map_err(|_| io::Error::other("the node didn't answer in time"))
    }

    /// Wait until the node has stopped: `Ok` after `stop`, or the error
    /// that stopped it. Only the first call gets the result; later ones
    /// return `Ok` right away.
    pub fn wait(&self) -> io::Result<()> {
        let Some(thread) = self.thread.lock().unwrap().take() else {
            return Ok(());
        };
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the node's thread panicked")))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
        let _ = self.wait();
    }
}

/// Let the control thread tell all peers that their tunnels are closed and
/// end. It may be busy with a reload first; the scope waits for it either
/// way.
fn shut_down(commands: &Sender<Command>) {
    let _ = commands.send(Command::Shutdown);
}

// The tests run nodes on socket pairs as TUN devices, and UDP: so far Linux.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
pub(super) mod tests {
    use super::*;
    use crate::controlplane::{
        cert::{Certificate, Tbs, TrustAnchor},
        sign::SigningKey,
    };
    use crate::dataplane::segment::{checksum, pseudo_header_sum};
    use crate::dataplane::tun::TunDevice;
    use crate::node::files::{LABEL_PRIVATE_KEY, encode_ca, encode_certificate, encode_key};
    use nix::{
        poll::{PollFd, PollFlags, PollTimeout, poll},
        sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair},
    };
    use std::net::IpAddr;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    /// A node's configuration, with its certificate and key inline.
    fn config(ca_key: &SigningKey, ca: &str, n: u8, extra: &str) -> Config {
        let key = SigningKey::generate();
        let cert = Certificate::issue(
            Tbs {
                name: format!("node{n}"),
                addresses: vec![format!("fd00::{n}/64").parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: crate::node::now() + 86_400,
                public_key: key.public_key().clone(),
            },
            ca_key,
        );
        Config::parse(&format!(
            "listen = \"[::1]:0\"\ncertificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n\
             ca = [\"\"\"\n{ca}\"\"\"]\nthreads = 1\n{extra}\n[[inbound]]\nproto = \"udp\"\n",
            encode_certificate(&cert),
            *encode_key(LABEL_PRIVATE_KEY, &key),
        ))
        .unwrap()
    }

    /// A TUN device without headers for a node, and its other end.
    fn device() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .unwrap()
    }

    /// An IPv6 UDP packet from fd00::2 to fd00::1 (checksum 0: the
    /// receiving node doesn't check it, and completes the partial one).
    fn packet() -> Vec<u8> {
        let payload = b"through the tunnel";
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 40 + udp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 2;
        p[24] = 0xfd;
        p[39] = 1;
        p[40..42].copy_from_slice(&5000u16.to_be_bytes());
        p[42..44].copy_from_slice(&6000u16.to_be_bytes());
        p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        p
    }

    /// A configuration for the networks fd0a::/64 and fd0b::/64 (or what
    /// the second one's CA is given).
    pub(in crate::node) fn two_networks(second: &str, extra: &str) -> Config {
        let mut text = String::new();
        for (i, (name, scope)) in [("home", "fd0a::/64"), ("work", second)].iter().enumerate() {
            let ca_key = SigningKey::generate();
            let ca = encode_ca(&TrustAnchor {
                public_key: ca_key.public_key().clone(),
                name: None,
                not_after: None,
                networks: Some(vec![scope.parse().unwrap()]),
            });
            let key = SigningKey::generate();
            let address = ["fd0a::2/64", "fd0b::2/64"][i];
            let tbs = Tbs {
                name: format!("node-{name}"),
                addresses: vec![address.parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: crate::node::now() + 86_400,
                public_key: key.public_key().clone(),
            };
            if i > 0 {
                text += "[[networks]]\n";
            }
            text += &format!(
                "name = \"{name}\"\ncertificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n\
                 ca = [\"\"\"\n{ca}\"\"\"]\n",
                encode_certificate(&Certificate::issue(tbs, &ca_key)),
                *encode_key(LABEL_PRIVATE_KEY, &key),
            );
        }
        Config::parse(&format!("{text}{extra}")).unwrap()
    }

    #[test]
    fn a_device_for_several_networks() {
        let config = two_networks("fd0b::/64", "");
        let interface = inspect(&config).unwrap();
        assert_eq!(interface.name, "node-home");
        let both: Vec<Prefix> = ["fd0a::2/64", "fd0b::2/64"]
            .map(|a| a.parse().unwrap())
            .into();
        assert_eq!(interface.addresses, both);
        let networks: Vec<Prefix> = both.iter().map(|a| a.network()).collect();
        assert_eq!(interface.routes, networks);
        assert_eq!(describe(&config).unwrap(), interface);
    }

    #[test]
    fn networks_that_dont_go_together() {
        let error = |second: &str, extra: &str| {
            let error = inspect(&two_networks(second, extra)).unwrap_err();
            error.to_string()
        };
        let e = error("fd00::/8", "");
        assert!(e.contains("addresses in common"), "{e}");
        let e = error("fd0b::/72", "");
        assert!(
            e.contains("network work") && e.contains("larger than"),
            "{e}"
        );
        // gateways can be in any of them, but a route's in one only
        let route = |via| format!("[[routes]]\nprefix = \"192.168.1.0/24\"\nvia = {via}\n");
        inspect(&two_networks("fd0b::/64", &route("\"fd0a::1\""))).unwrap();
        inspect(&two_networks("fd0b::/64", &route("\"fd0b::1\""))).unwrap();
        let e = error("fd0b::/64", &route("[\"fd0a::1\", \"fd0b::1\"]"));
        assert!(e.contains("in different networks"), "{e}");
    }

    #[test]
    fn zones_of_all_networks() {
        // inside the entry of the network work, which is the last
        let config = |work: &str, home: &str| {
            let zones = format!("[[networks.dns.forward]]\n{work}\n[dns]\nresolver = true\n");
            two_networks("fd0b::/64", &format!("{zones}{home}"))
        };
        let work = "zones = [\"internal\", \"corp\"]\nservers = [\"fd0b::53\"]\n";
        let home = "[[dns.forward]]\nzones = [\"internal\"]\nservers = [\"fd0a::53\"]\n";
        let both = config(work, home);
        assert_eq!(zones(&both), ["internal", "corp"]);
        assert_eq!(
            inspect(&both).unwrap().dns,
            vec![IpAddr::V6(resolver::IPV6)]
        );
        // a mistake in either is an error
        let own = "zones = [\"corp\"]\nservers = [\"fd0b::2\"]\n";
        let error = inspect(&config(own, home)).unwrap_err().to_string();
        assert!(error.contains("our own address"), "{error}");
        // a server in the other network isn't one that keeps us from running
        let astray = "[[dns.forward]]\nzones = [\"lan\"]\nservers = [\"fd0b::53\"]\n";
        inspect(&config(work, astray)).unwrap();
    }

    #[test]
    fn inspect_says_what_the_device_needs() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
            networks: None,
        });
        let routes = "mtu = 1280\n[[routes]]\nprefix = \"192.168.1.0/24\"\nvia = \"fd00::1\"\n\
                      [[routes]]\nprefix = \"fd00::/64\"\nvia = \"fd00::1\"\n";
        let interface = inspect(&config(&ca_key, &ca, 2, routes)).unwrap();
        assert_eq!(
            interface,
            Interface {
                name: "node2".into(),
                addresses: vec!["fd00::2/64".parse().unwrap()],
                // the overlay network only once
                routes: vec![
                    "fd00::/64".parse().unwrap(),
                    "192.168.1.0/24".parse().unwrap()
                ],
                mtu: 1280,
                dns: vec![],
            }
        );
        // the resolver, where it can run
        let mut resolver = config(&ca_key, &ca, 2, "[dns]\nresolver = true\n");
        assert_eq!(
            inspect(&resolver).unwrap().dns,
            vec![IpAddr::V6(resolver::IPV6)]
        );
        resolver.no_resolver = Some("no DNS".into());
        let error = inspect(&resolver).unwrap_err().to_string();
        assert!(error.contains("no DNS"), "{error}");
        // a key that doesn't belong to the certificate
        let other = config(&ca_key, &ca, 3, "");
        let mut broken = config(&ca_key, &ca, 2, "");
        broken.key = other.key;
        assert!(inspect(&broken).is_err());
        // who only shows the device reads no key (not even a broken one),
        // but still says if the certificate isn't the CA's
        broken.key = Some(crate::node::config::Source::File("/nonexistent/key".into()));
        assert!(inspect(&broken).is_err());
        assert_eq!(describe(&broken).unwrap().name, "node2");
        let stranger = SigningKey::generate();
        assert!(describe(&config(&stranger, &ca, 2, "")).is_err());
    }

    /// A reload may bring networks with new devices, and take them away; one
    /// that fails leaves the devices as they were.
    #[test]
    fn devices_come_and_go_with_a_reload() {
        let queues = || {
            let (ours, theirs) = device();
            let queues = TunDevice::given(vec![vec![ours]], false, false, "given".into());
            (queues.unwrap(), theirs)
        };
        let gone = |fd: &OwnedFd| {
            let end = recv(fd.as_raw_fd(), &mut [0; 9], MsgFlags::MSG_DONTWAIT);
            matches!(end, Ok(0) | Err(nix::errno::Errno::ECONNRESET))
        };
        let both = || {
            let mut config = two_networks("fd0b::/64", "");
            config.listen = "[::1]:0".parse().unwrap();
            config
        };
        let none = SystemInfo::default();
        let (first, _first) = queues();
        let (second, theirs) = queues();
        // one for each
        let (only, _only) = queues();
        let one = Prepared::new(both(), &none, Tun::Devices(vec![only]));
        assert!(one.is_err_and(|e| e.to_string().contains("1 TUN devices for 2")));
        let node = Prepared::new(both(), &none, Tun::Devices(vec![first, second]))
            .unwrap()
            .start()
            .unwrap();
        let reload = |config, numbers: &[u8], new| {
            let numbers = numbers.to_vec();
            node.reload_devices(config, NetworkDevices { numbers, new })
        };
        let alone = |mut config: Config| {
            config.networks.clear();
            config
        };
        // the wrong number of devices, or one that isn't there
        let (new, third) = queues();
        assert!(reload(both(), &[0], vec![(2, new)]).is_err());
        assert!(gone(&third) && !gone(&theirs));
        assert!(reload(both(), &[0, 2], vec![]).is_err());
        assert!(node.reload(both()).is_err());
        // out of the second network, and back in it
        reload(alone(both()), &[0], vec![]).unwrap();
        assert!(gone(&theirs));
        let (new, third) = queues();
        reload(both(), &[0, 1], vec![(1, new)]).unwrap();
        assert!(!gone(&third));
        node.stop();
        node.wait().unwrap();
        assert!(gone(&third));
    }

    /// Two nodes in one process, each with a TUN device handed to it (as
    /// on Android): a packet written into one comes out of the other, and
    /// both stop cleanly.
    #[test]
    fn two_nodes_with_given_devices() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
            networks: None,
        });
        // no host names, so nothing from the system
        let none = SystemInfo::default();
        // one node as the privileged parent would hand it its device and
        // sockets, the other as Android does
        let given = |fd| {
            let queues = TunDevice::given(vec![vec![fd]], false, false, "given".into());
            Tun::Devices(vec![queues.unwrap()])
        };
        let listen = "[::1]:0".parse().unwrap();
        // as many sockets as the configuration says
        let (other_tun, _other) = device();
        let two = crate::dataplane::udp::bind_sockets(listen, 2).unwrap();
        let wrong = Prepared::with_sockets(
            config(&ca_key, &ca, 1, ""),
            &none,
            given(other_tun),
            two,
            None,
        );
        assert!(wrong.is_err_and(|e| e.to_string().contains("2 UDP sockets")));
        let (a_tun, a_other) = device();
        let sockets = crate::dataplane::udp::bind_sockets(listen, 1).unwrap();
        let a = Prepared::with_sockets(
            config(&ca_key, &ca, 1, ""),
            &none,
            given(a_tun),
            sockets,
            None,
        )
        .unwrap();
        assert_eq!(a.tun_names, ["given"]);
        let a_port = a.port;
        let a = a.start().unwrap();
        let (b_tun, b_other) = device();
        let hosts = format!("[hosts]\n\"fd00::1\" = [\"[::1]:{a_port}\"]\n");
        let b = Prepared::new(config(&ca_key, &ca, 2, &hosts), &none, Tun::Fd(b_tun))
            .unwrap()
            .start()
            .unwrap();

        // the first packet asks for the tunnel, and is sent once it's up
        let sent = packet();
        send(b_other.as_raw_fd(), &sent, MsgFlags::empty()).unwrap();
        let mut fds = [PollFd::new(a_other.as_fd(), PollFlags::POLLIN)];
        assert_eq!(poll(&mut fds, PollTimeout::from(10_000u16)).unwrap(), 1);
        let mut buf = vec![0; 2000];
        let n = recv(a_other.as_raw_fd(), &mut buf, MsgFlags::empty()).unwrap();
        let got = &buf[..n];
        // the same packet, with a valid checksum, which the sink completed
        assert_eq!(got[..46], sent[..46]);
        assert_eq!(got[48..], sent[48..]);
        let pseudo = pseudo_header_sum(got, 17, got.len() - 40);
        assert_eq!(checksum(&got[40..], u64::from(pseudo)), 0);

        b.stop();
        b.wait().unwrap();
        a.stop();
        a.wait().unwrap();
    }
}
