//! The TOML configuration file.

use std::{
    collections::BTreeMap,
    fmt, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, de::Error};
use zeroize::Zeroizing;

use crate::node::interfaces::LocalDiscovery;
use crate::{
    controlplane::{
        cert::{Blocklist, MAX_SEGMENT_NAME, valid_segments},
        control::{DEFAULT_REPORT_INTERVAL, MAX_REPORT_INTERVAL},
        hosts::Hosts,
        kem::Suite,
        message::{MAX_ADDRS, is_usable},
    },
    dataplane::aead::AeadAlgorithm,
    dataplane::firewall::{self, Peers, PortRange, Rule, Rules},
    dataplane::multicast::{Configured, Forward},
    node::files,
    util::prefix::{Prefix, PrefixSet, to_mapped},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// With several networks: what `status`, logs and errors call this one.
    pub name: Option<String>,
    /// The networks the node is in besides the one the rest is about (see
    /// "Several Networks" in docs/configuration.md): each a configuration of
    /// its own, but only with what is a network's (`NETWORK_SETTINGS`).
    #[serde(default)]
    pub networks: Vec<Config>,
    /// Underlay address to listen on. By default any free port, which the
    /// lighthouses learn; they and relays need one that others know.
    #[serde(default = "any_port")]
    pub listen: SocketAddr,
    /// Both required, unless `enrollment` provides them.
    pub certificate: Option<Source>,
    pub key: Option<Source>,
    /// An enrolled device's state directory (see docs/enrollment.md): the
    /// certificate, key, CAs, blocklist, lighthouses, relays and their
    /// hosts come from its bundle, not from this file.
    pub enrollment: Option<PathBuf>,
    /// The enrollment's files, once read (see `read_files`).
    #[serde(skip)]
    pub enrolled: Option<Enrolled>,
    /// With several networks: the enrolled ones we can't be in right now
    /// (see `set_aside`), which aren't among `networks` then.
    #[serde(skip)]
    pub aside: Vec<Aside>,
    /// None of several networks can be used: all are `aside`, and what's
    /// here is no network's.
    #[serde(skip)]
    pub no_network: bool,
    /// The time certificates are checked at when the files are read (Unix
    /// seconds): so that the sandboxed node comes to the same as its
    /// parent. 0: now.
    #[serde(skip)]
    pub read_at: u64,
    /// The bundle's routes, and what became of them (see
    /// `add_bundle_routes`).
    #[serde(skip)]
    pub offered_routes: Vec<crate::controlplane::status::OfferedRoute>,
    /// What the bundle's segments carry, and what became of it (see
    /// `add_bundle_segments`).
    #[serde(skip)]
    pub offered_segments: Vec<crate::controlplane::status::OfferedDestination>,
    /// The bundle's split-DNS zones, and what became of them (see
    /// `add_bundle_zones`).
    #[serde(skip)]
    pub offered_zones: Vec<crate::controlplane::status::OfferedZone>,
    /// Why Weft's resolver can't run on this system (see
    /// `resolver::check`), if so: from whoever reads the configuration,
    /// before `read_files`. The sandboxed node couldn't find out itself.
    #[serde(skip)]
    pub no_resolver: Option<String>,
    /// Why the system can't have a default route through Weft, if so (see
    /// `sys::default_route`; set by whoever creates the TUN device).
    #[serde(skip)]
    pub no_default_route: Option<String>,
    /// Whether we set up the system's DNS ourselves (see
    /// `set_system_dns`), not an app that hands us its TUN device.
    #[serde(skip)]
    sets_system_dns: bool,
    /// The enrollment is a machine's (see `enroll::state::Decisions`): the
    /// bundle's firewall rules are among `inbound`.
    #[serde(skip)]
    pub machine: bool,
    /// Trusted CAs.
    #[serde(default)]
    pub ca: Vec<Source>,
    /// IDs of certificates trusted without a CA (pinned), signed or not.
    #[serde(default, deserialize_with = "hashes")]
    pub trusted: Vec<[u8; 32]>,
    /// Certificates and keys that are not trusted, even if a CA signed them.
    #[serde(default)]
    pub blocked: Vec<Blocked>,
    pub tun_name: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Addresses of the lighthouses (any of theirs; IPv4 as IPv4-mapped,
    /// like everywhere inside Weft).
    #[serde(default, deserialize_with = "addresses")]
    pub lighthouses: Vec<Ipv6Addr>,
    #[serde(default)]
    pub am_lighthouse: bool,
    /// Seconds between Reports to the lighthouses; 0: no Reports (we only
    /// ask them where peers are).
    #[serde(default = "default_report_interval")]
    pub report_interval: u64,
    /// Addresses of our relays: nodes that can't be reached directly (e.g.
    /// mobile devices) choose relays to be reached through.
    #[serde(default, deserialize_with = "addresses")]
    pub relays: Vec<Ipv6Addr>,
    /// Whether we relay for nodes that chose us.
    #[serde(default)]
    pub am_relay: bool,
    /// Underlay addresses to report to the lighthouses, in addition to the
    /// one they see (e.g. port forwardings).
    #[serde(default)]
    pub advertise: Vec<SocketAddr>,
    /// Finding our addresses in local networks, to report them, too.
    #[serde(default)]
    pub local_discovery: LocalDiscovery,
    /// Networks behind other nodes, which we route through them.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Reach the networks we serve (`local_cidrs`) through Weft's own proxy
    /// (see `node::gateway`) rather than the TUN device and the system's
    /// forwarding. Linux only; read at startup. Unless given: only for
    /// machines (see `uses_gateway_proxy`).
    pub gateway_proxy: Option<bool>,
    /// Our segments (broadcast domains, from the certificate) by name: the
    /// multicast and broadcast destinations each one carries.
    #[serde(default)]
    pub segments: BTreeMap<String, SegmentConfig>,
    #[serde(default = "one")]
    pub threads: usize,
    #[serde(default = "one")]
    pub udp_sockets: usize,
    #[serde(default = "one")]
    pub tun_queues: usize,
    /// Lock all memory, so that keys and decrypted packets never end up in
    /// swap. Only for machines where that is acceptable (no swap, or
    /// encrypted swap) may this be turned off.
    #[serde(default = "yes")]
    pub lock_memory: bool,
    /// Run the node in a separate, sandboxed process (see
    /// `node::privsep`). Only for debugging may this be turned off.
    #[serde(default, deserialize_with = "sandbox")]
    pub sandbox: Sandbox,
    /// Windows only: let everything inbound on the adapter past Defender,
    /// so that only the inbound rules filter the overlay.
    #[serde(default = "yes")]
    pub windows_firewall_bypass: bool,
    /// Windows only: the adapter's network category.
    #[serde(default)]
    pub windows_network_category: NetworkCategory,
    /// The local API's Unix socket, or on Windows its named pipe, for
    /// `weft reload`. Unused on Android and iOS.
    #[serde(default = "default_local_api")]
    pub local_api: String,
    /// Least severe log messages to show: error, warn, info or debug.
    #[serde(default = "default_log_level", deserialize_with = "log_level")]
    pub log_level: log::LevelFilter,
    /// How long a tunnel lives before it's replaced, in seconds.
    #[serde(default = "default_tunnel_lifetime")]
    pub tunnel_lifetime: u64,
    /// KEM suite for handshakes we start.
    #[serde(default = "default_suite", deserialize_with = "suite")]
    pub suite: Suite,
    /// KEM suites accepted for handshakes peers start.
    #[serde(default = "default_accepted_suites", deserialize_with = "suites")]
    pub accepted_suites: Vec<Suite>,
    /// AEADs for data packets, in order of preference: offered in this
    /// order for handshakes we start, and accepted for handshakes peers
    /// start.
    #[serde(default = "AeadAlgorithm::defaults", deserialize_with = "aeads")]
    pub aeads: Vec<AeadAlgorithm>,
    /// The network's pre-shared key file, sent in handshakes we start (and
    /// accepted in handshakes peers start).
    pub psk: Option<Source>,
    /// Further pre-shared keys accepted in handshakes peers start, e.g.
    /// while the network changes its PSK.
    #[serde(default)]
    pub accepted_psks: Vec<Source>,
    /// Never complete a handshake without a PSK (by default, tunnels with
    /// peers that lack it go without).
    #[serde(default)]
    require_psk: bool,
    /// Only answer hidden handshakes under our contact key, so that only
    /// nodes that got it from a lighthouse reach us (see "Hidden
    /// Handshakes" in docs/configuration.md). Not on lighthouses.
    #[serde(default)]
    pub require_contact_key: bool,
    /// DNS servers for host names in `[hosts]` (IP addresses, port 53 unless
    /// given); without any, those in /etc/resolv.conf at startup.
    #[serde(default, deserialize_with = "dns_servers")]
    pub dns_servers: Vec<SocketAddr>,
    /// Weft's own DNS resolver.
    #[serde(default)]
    pub dns: DnsSettings,
    /// Static underlay addresses of peers (all are tried at once): IP
    /// addresses, or host names that are resolved again and again; and for
    /// lighthouses and relays, a WebSocket URL (see docs/wire-format.md,
    /// WebSocket Paths).
    #[serde(default, deserialize_with = "hosts")]
    pub hosts: BTreeMap<Ipv6Addr, Vec<HostAddr>>,
    /// When WebSocket URLs in `[hosts]` are used.
    #[serde(default)]
    pub websocket: WebSocketMode,
    /// An HTTP proxy for WebSocket connections (`CONNECT`): `"http://"`,
    /// then an IP address or host name, and a port.
    #[serde(default, deserialize_with = "proxy")]
    pub proxy: Option<HostAddr>,
    /// As a lighthouse or relay: where to accept WebSocket connections,
    /// usually from a reverse proxy on the same host that terminates TLS
    /// (e.g. `127.0.0.1:8080`), and the path of the URL nodes use.
    pub websocket_listen: Option<SocketAddr>,
    #[serde(default = "default_websocket_path")]
    pub websocket_path: String,
    /// Inbound firewall rules: everything else is denied.
    #[serde(default)]
    pub inbound: Vec<FirewallRule>,
    /// Outbound firewall rules: without any, everything is allowed; with
    /// some, everything else is denied. `port` is the peer's port.
    #[serde(default)]
    pub outbound: Vec<FirewallRule>,
    /// ICMP (pings) from every peer to this node's own addresses, as an
    /// inbound rule after the configured ones.
    #[serde(default = "yes")]
    pub allow_icmp: bool,
    /// What happens to packets the inbound rules don't allow.
    #[serde(default)]
    pub inbound_action: Action,
    /// What happens to packets the outbound rules don't allow.
    #[serde(default)]
    pub outbound_action: Action,
}

/// Where a certificate, key, CA or PSK comes from: a file, or PEM text
/// right in the configuration (a value starting with `-----BEGIN`, which
/// no sensible path does).
#[derive(PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    Inline(Zeroizing<String>),
    /// A file's text, read earlier (see `Config::read_files`).
    Read {
        path: PathBuf,
        text: Zeroizing<String>,
    },
}

impl Source {
    /// The file's path (also once read), or `None` if inline.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Source::File(path) | Source::Read { path, .. } => Some(path),
            Source::Inline(_) => None,
        }
    }

    /// For messages: the path, or `inline <what>`.
    pub fn describe(&self, what: &str) -> String {
        match self {
            Source::File(path) | Source::Read { path, .. } => path.display().to_string(),
            Source::Inline(_) => format!("inline {what}"),
        }
    }

    /// The text, from the file or the configuration.
    pub fn read(&self) -> io::Result<String> {
        match self {
            Source::File(path) => files::read(path),
            Source::Inline(text) | Source::Read { text, .. } => Ok(text.to_string()),
        }
    }

    /// The text of a secret, wiped when dropped.
    pub fn read_secret(&self) -> io::Result<Zeroizing<String>> {
        match self {
            Source::File(path) => files::read_secret(path),
            Source::Inline(text) | Source::Read { text, .. } => Ok(text.clone()),
        }
    }
}

// inline secrets must not end up in debug output
impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::File(path) | Source::Read { path, .. } => path.fmt(f),
            Source::Inline(_) => f.write_str("<inline>"),
        }
    }
}

impl<'de> Deserialize<'de> for Source {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        if text.trim_start().starts_with("-----BEGIN") {
            Ok(Source::Inline(text))
        } else {
            Ok(Source::File(PathBuf::from(text.as_str())))
        }
    }
}

/// A file that may be missing.
fn optional(result: io::Result<Zeroizing<String>>) -> io::Result<Option<Zeroizing<String>>> {
    match result {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// An enrolled device's files (see `enroll::state`): the bundle, the key,
/// and during a renewal the new key. The certificate is the bundle's.
pub struct Enrolled {
    pub dir: PathBuf,
    pub bundle: crate::enroll::message::SignedBundle,
    /// The key the certificate is for.
    pub key: Zeroizing<String>,
    /// A renewal's new key, not certified yet.
    pub new_key: Option<Zeroizing<String>>,
    /// The user's, on what the network offers.
    pub decisions: crate::enroll::state::Decisions,
}

/// An enrolled network that's left out for now, while the node is in others.
/// Its enrollment goes on, unless it's over: with a new bundle, it may be
/// back.
#[derive(Debug)]
pub struct Aside {
    pub name: Option<String>,
    /// Without a key if the server removed the device.
    pub enrolled: Enrolled,
    /// Why.
    pub reason: String,
}

impl Enrolled {
    /// Read the files in `dir` with `read`; without `secrets`, not the keys
    /// (see `Config::read_without_secrets`). A missing `new-key` is no error
    /// (`read` reports it as `NotFound`).
    fn read(
        dir: &Path,
        secrets: bool,
        read: &mut impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<Enrolled> {
        use crate::enroll::state;
        let bundle_path = dir.join(state::BUNDLE);
        let bundle = state::decode_bundle(&read(&bundle_path)?).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", bundle_path.display()),
            )
        })?;
        let (key, new_key) = match &bundle.bundle().network {
            Some(network) if secrets => Self::keys(dir, network, read)?,
            _ => (Zeroizing::default(), None),
        };
        let decisions = match optional(read(&dir.join(state::DECISIONS)))? {
            Some(text) => state::Decisions::parse(&text).unwrap_or_else(|e| {
                log::warn!(
                    error:% = e;
                    "can't read accepted.toml: using none of the network's routes, \
                     segments and DNS zones, nor a machine's firewall rules"
                );
                state::Decisions::default()
            }),
            None => state::Decisions::default(),
        };
        Ok(Enrolled {
            dir: dir.to_path_buf(),
            bundle,
            key,
            new_key,
            decisions,
        })
    }

    /// The enrollment's key, which the certificate of `network` is for, and
    /// a renewal's new one, not certified yet.
    fn keys(
        dir: &Path,
        network: &crate::enroll::message::Network,
        read: &mut impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<(Zeroizing<String>, Option<Zeroizing<String>>)> {
        use crate::enroll::state;
        let key = optional(read(&dir.join(state::KEY)))?;
        let new_key = optional(read(&dir.join(state::NEW_KEY)))?;
        // the key the certificate is for; the other one is a renewal's
        let certified = &network.certificate.tbs().public_key;
        let is_certified = |text: &Zeroizing<String>| {
            crate::node::files::decode_key(crate::node::files::LABEL_PRIVATE_KEY, text)
                .is_ok_and(|k| k.public_key() == certified)
        };
        match (key, new_key) {
            (Some(key), new_key) if is_certified(&key) => Ok((key, new_key)),
            (_, Some(new_key)) if is_certified(&new_key) => Ok((new_key, None)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: the bundle's certificate isn't for the stored key",
                    dir.display()
                ),
            )),
        }
    }

    /// The server removed the device: nothing comes from it anymore.
    pub fn is_removed(&self) -> bool {
        self.bundle.bundle().network.is_none()
    }
}

impl fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolled")
            .field("dir", &self.dir)
            .field("serial", &self.bundle.bundle().serial)
            .finish_non_exhaustive()
    }
}

/// A blocklist entry: a certificate ID or a key fingerprint (both as shown
/// by `weft print`), and optionally when the blocked certificate expires.
#[derive(Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Blocked {
    pub certificate: Option<String>,
    pub key: Option<String>,
    /// Only informational: after this, the entry is no longer needed, and
    /// Weft says so. It never unblocks anything.
    pub not_after: Option<toml::value::Datetime>,
}

impl Blocked {
    /// The entry as text, for messages.
    pub fn describe(&self) -> String {
        match (&self.certificate, &self.key) {
            (Some(id), _) => format!("certificate {id}"),
            (None, Some(fingerprint)) => format!("key {fingerprint}"),
            (None, None) => "(empty)".into(),
        }
    }
}

/// The addresses an enrolled device reaches the network through, as far as
/// its bundle gives them as such: the enrollment server's, and those of the
/// lighthouses and relays. Names aren't looked up.
fn underlay(bundle: &crate::enroll::message::Bundle) -> Vec<IpAddr> {
    let server = crate::enroll::message::server_host_port(&bundle.server)
        .and_then(|(host, _)| host.trim_matches(['[', ']']).parse().ok());
    let hosts = bundle.network.iter().flat_map(|n| &n.hosts);
    let endpoints =
        hosts.flat_map(|(_, endpoints)| endpoints).filter_map(|e| {
            match HostAddr::parse(e).ok()? {
                HostAddr::Ip(addr) => Some(addr.ip()),
                HostAddr::Name(_) => None,
                HostAddr::WebSocket(url) => url.host.trim_matches(['[', ']']).parse().ok(),
            }
        });
    server
        .into_iter()
        .chain(endpoints)
        .map(|a| a.to_canonical())
        .collect()
}

fn hashes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|hex| parse_hash(hex).map_err(D::Error::custom))
        .collect()
}

fn parse_hash(hex: &str) -> Result<[u8; 32], String> {
    let invalid = || format!("{hex:?} is not 64 hexadecimal digits");
    // from_str_radix alone would accept a sign, e.g. "+1"
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut out = [0; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).unwrap();
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// Unix seconds of a TOML date (midnight UTC) or date and time with offset.
/// A time without an offset is ambiguous, and an error.
fn unix_time(t: &toml::value::Datetime) -> Result<u64, String> {
    use toml::value::Offset;
    let date = t.date.ok_or_else(|| format!("{t} has no date"))?;
    let seconds = match (t.time, t.offset) {
        (None, _) => 0,
        (Some(_), None) => return Err(format!("{t} needs a time zone, e.g. Z for UTC")),
        (Some(time), Some(offset)) => {
            let offset = match offset {
                Offset::Z => 0,
                Offset::Custom { minutes } => i64::from(minutes) * 60,
            };
            i64::from(time.hour) * 3600
                + i64::from(time.minute) * 60
                + i64::from(time.second.unwrap_or(0))
                - offset
        }
    };
    // days since 1970-01-01 (Howard Hinnant's algorithm)
    let (month, day) = (i64::from(date.month), i64::from(date.day));
    let year = i64::from(date.year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + seconds).map_err(|_| format!("{t} is before 1970"))
}

/// What happens to packets the firewall doesn't allow.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Drop them silently.
    Drop,
    /// Drop them, and answer with an ICMPv6 Destination Unreachable
    /// (administratively prohibited), so that applications fail right away.
    /// The default: a peer that completed a handshake already knows we
    /// exist, so silence hides nothing.
    #[default]
    Reject,
}

/// A firewall rule (inbound or outbound). It applies to peers with any of the `groups`, or with
/// an overlay address in any of the `cidrs`, or to all peers if neither is
/// given. Both in one rule is an error: write two rules instead, so that
/// nobody expects both to be required.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub proto: Protocol,
    /// A port (`22`) or an inclusive range (`"8000-8999"`).
    #[serde(default, deserialize_with = "port_range")]
    pub port: Option<PortRange>,
    pub groups: Option<Vec<String>>,
    pub cidrs: Option<Vec<String>>,
    /// Our side's address must be in one of these prefixes (inbound: the
    /// destination, outbound: the source). Absent: one of our own
    /// addresses. Other prefixes are networks behind us, which we serve:
    /// peers may send to them through us, and we from them.
    pub local_cidrs: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Icmp,
    Tcp,
    Udp,
}

/// A rule's `port`: an integer, or a string with one (`"22"`) or an
/// inclusive range (`"8000-8999"`).
fn port_range<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PortRange>, D::Error> {
    struct Visitor;
    impl serde::de::Visitor<'_> for Visitor {
        type Value = PortRange;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a port (22) or a range of ports (\"8000-8999\")")
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<PortRange, E> {
            u16::try_from(v)
                .map(PortRange::from)
                .map_err(|_| E::custom(format!("port {v} is not between 0 and 65535")))
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<PortRange, E> {
            self.visit_i64(i64::try_from(v).unwrap_or(-1))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<PortRange, E> {
            let invalid = || {
                E::custom(format!(
                    "{v:?} is neither a port (\"22\") nor a range of ports (\"8000-8999\")"
                ))
            };
            let port = |p: &str| {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                p.parse::<u16>().map_err(|_| invalid())
            };
            let (first, last) = match v.split_once('-') {
                Some((first, last)) => (port(first)?, port(last)?),
                None => (port(v)?, port(v)?),
            };
            if first > last {
                return Err(E::custom(format!("port range {v:?} ends before it starts")));
            }
            Ok(PortRange { first, last })
        }
    }
    d.deserialize_any(Visitor).map(Some)
}

pub use crate::weft_enroll::host::HostAddr;

/// The `websocket` setting (see docs/wire-format.md, Using WebSocket
/// Paths).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebSocketMode {
    /// When UDP gets no answer.
    #[default]
    Auto,
    /// Right away, alongside UDP.
    Always,
    Never,
}

fn default_websocket_path() -> String {
    "/".into()
}

fn proxy<'de, D: Deserializer<'de>>(d: D) -> Result<Option<HostAddr>, D::Error> {
    let text = String::deserialize(d)?;
    let invalid = || {
        D::Error::custom(format!(
            "proxy: {text:?} isn't \"http://\" with an IP address or host name and a port \
             (\"http://proxy.example.org:3128\")"
        ))
    };
    let rest = text.strip_prefix("http://").ok_or_else(invalid)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    HostAddr::parse_udp(rest).map(Some).map_err(|_| invalid())
}

fn dns_servers<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SocketAddr>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|text| {
            text.parse()
                .or_else(|_| text.parse().map(|ip| SocketAddr::new(ip, 53)))
                .map_err(|_| {
                    D::Error::custom(format!(
                        "dns_servers: {text:?} is not an IP address (with an optional port)"
                    ))
                })
        })
        .collect()
}

/// `[dns]`: Weft's own DNS resolver (see `node::resolver`).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsSettings {
    /// Be the system's DNS resolver, on fixed addresses routed into the TUN
    /// device, forwarding every query to the underlying network's
    /// resolvers (Android and iOS only, for now).
    #[serde(default)]
    pub resolver: bool,
    /// Split DNS: zones whose queries go to servers of their own.
    #[serde(default)]
    pub forward: Vec<crate::node::resolver::zones::Forward>,
    /// As a lighthouse: answer peers' DNS queries for the nodes' hostnames.
    pub serve: Option<ServeSettings>,
}

/// `[dns.serve]`: a lighthouse's DNS server (see `node::serve`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServeSettings {
    /// What follows the hostnames, e.g. `internal`.
    pub zone: String,
}

/// A network behind another node: packets for `prefix` go to `via` (any of
/// the node's addresses), which forwards them. With several, to the first
/// one that works.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(deserialize_with = "prefix")]
    pub prefix: Prefix,
    #[serde(deserialize_with = "one_or_more")]
    pub via: Vec<Ipv6Addr>,
    /// A route of the network's that nobody here decided on (a machine's):
    /// another of this system's routes to the same prefix wins, e.g. to a
    /// LAN it's connected to.
    #[serde(skip)]
    pub yields: bool,
}

/// A segment: the UDP destinations (multicast or broadcast addresses, with
/// or without a port) that go to its members, and that its members may
/// send us.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentConfig {
    #[serde(default, deserialize_with = "forward")]
    pub forward: Vec<Forward>,
    /// What it forwards needs no `inbound` rule: it's from the bundle, and
    /// accepting it allowed it (see `add_bundle_segments`).
    #[serde(skip)]
    pub open: bool,
}

fn forward<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Forward>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|f| f.parse().map_err(D::Error::custom))
        .collect()
}

fn prefix<'de, D: Deserializer<'de>>(d: D) -> Result<Prefix, D::Error> {
    String::deserialize(d)?.parse().map_err(D::Error::custom)
}

/// Like `addresses`, or a single one by itself.
fn one_or_more<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv6Addr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected an IP address, or a list of them")]
    enum OneOrMore {
        One(IpAddr),
        More(Vec<IpAddr>),
    }
    let addresses = match OneOrMore::deserialize(d)? {
        OneOrMore::One(address) => vec![address],
        OneOrMore::More(addresses) => addresses,
    };
    Ok(addresses.into_iter().map(to_mapped).collect())
}

/// Peers' addresses, IPv4 or IPv6, in the 16-byte form used inside Weft.
fn addresses<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Ipv6Addr>, D::Error> {
    Ok(Vec::<IpAddr>::deserialize(d)?
        .into_iter()
        .map(to_mapped)
        .collect())
}

fn hosts<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Ipv6Addr, Vec<HostAddr>>, D::Error> {
    BTreeMap::<IpAddr, Vec<String>>::deserialize(d)?
        .into_iter()
        .map(|(peer, entries)| {
            let peer = to_mapped(peer);
            let addrs = entries
                .iter()
                .map(|e| HostAddr::parse(e))
                .collect::<Result<_, _>>()
                .map_err(D::Error::custom)?;
            Ok((peer, addrs))
        })
        .collect()
}

fn default_log_level() -> log::LevelFilter {
    log::LevelFilter::Info
}

/// The `windows_network_category` setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkCategory {
    #[default]
    Private,
    Public,
    /// Left to Windows (usually Public for a new network, or what the
    /// user chose).
    Unset,
}

/// The `sandbox` setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sandbox {
    /// `false`: no sandbox at all.
    Off,
    /// `true`: system calls outside the allowlist kill the process.
    #[default]
    On,
    /// `"log"`: like `On`, but system calls outside the allowlist are
    /// logged and then carried out, to try the allowlist in production.
    Log,
}

impl Sandbox {
    pub fn enabled(self) -> bool {
        self != Sandbox::Off
    }
}

fn sandbox<'de, D: Deserializer<'de>>(d: D) -> Result<Sandbox, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Bool(bool),
        Str(String),
    }
    match Raw::deserialize(d) {
        Ok(Raw::Bool(true)) => Ok(Sandbox::On),
        Ok(Raw::Bool(false)) => Ok(Sandbox::Off),
        Ok(Raw::Str(s)) if s == "log" => Ok(Sandbox::Log),
        _ => Err(D::Error::custom(
            "invalid sandbox, expected true, false or \"log\"",
        )),
    }
}

fn log_level<'de, D: Deserializer<'de>>(d: D) -> Result<log::LevelFilter, D::Error> {
    use log::LevelFilter;
    match String::deserialize(d)?.as_str() {
        "error" => Ok(LevelFilter::Error),
        "warn" => Ok(LevelFilter::Warn),
        "info" => Ok(LevelFilter::Info),
        "debug" => Ok(LevelFilter::Debug),
        other => Err(D::Error::custom(format!(
            "unknown log_level {other:?}, expected \"error\", \"warn\", \"info\" or \"debug\""
        ))),
    }
}

fn default_mtu() -> u16 {
    1420
}

fn default_report_interval() -> u64 {
    DEFAULT_REPORT_INTERVAL.as_secs()
}

fn default_tunnel_lifetime() -> u64 {
    15 * 60
}

fn one() -> usize {
    1
}

fn default_local_api() -> String {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    return crate::sys::api::DEFAULT.into();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    String::new()
}

fn any_port() -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, 0).into()
}

fn yes() -> bool {
    true
}

fn default_suite() -> Suite {
    Suite::MlKem1024P384
}

fn suite_names(suites: &[Suite]) -> String {
    let names: Vec<_> = suites.iter().map(|s| s.name()).collect();
    names.join(", ")
}

fn default_accepted_suites() -> Vec<Suite> {
    Suite::ALL.to_vec()
}

fn parse_suite<E: Error>(name: &str) -> Result<Suite, E> {
    Suite::from_name(name).ok_or_else(|| {
        let known: Vec<_> = Suite::ALL.iter().map(|s| s.name()).collect();
        E::custom(format!("unknown suite {name:?}, expected one of {known:?}"))
    })
}

fn suite<'de, D: Deserializer<'de>>(d: D) -> Result<Suite, D::Error> {
    parse_suite(&String::deserialize(d)?)
}

fn aeads<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<AeadAlgorithm>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|name| {
            AeadAlgorithm::from_name(name).ok_or_else(|| {
                let known: Vec<_> = AeadAlgorithm::ALL.iter().map(|a| a.name()).collect();
                D::Error::custom(format!("unknown AEAD {name:?}, expected one of {known:?}"))
            })
        })
        .collect()
}

/// Check the `aeads` setting: ChaCha20-Poly1305 is mandatory (for now),
/// no duplicates, and only algorithms this CPU runs in hardware.
fn validate_aeads(
    aeads: &[AeadAlgorithm],
    hardware_supported: impl Fn(AeadAlgorithm) -> bool,
) -> Result<(), String> {
    if !aeads.contains(&AeadAlgorithm::ChaCha20Poly1305) {
        return Err("aeads must contain \"chacha20-poly1305\"".into());
    }
    for (i, a) in aeads.iter().enumerate() {
        if aeads[..i].contains(a) {
            return Err(format!("aeads lists {:?} twice", a.name()));
        }
        if !hardware_supported(*a) {
            return Err(format!(
                "{:?} needs hardware support, which this CPU doesn't have",
                a.name()
            ));
        }
    }
    Ok(())
}

fn suites<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Suite>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|name| parse_suite(name))
        .collect()
}

/// What a `[[networks]]` entry can have: everything else is the whole
/// node's, and in the configuration once.
pub const NETWORK_SETTINGS: [&str; 26] = [
    "name",
    "enrollment",
    "certificate",
    "key",
    "ca",
    "trusted",
    "blocked",
    "lighthouses",
    "am_lighthouse",
    "report_interval",
    "relays",
    "am_relay",
    "advertise",
    "segments",
    "psk",
    "accepted_psks",
    "require_psk",
    "require_contact_key",
    "hosts",
    "inbound",
    "outbound",
    "allow_icmp",
    "inbound_action",
    "outbound_action",
    // only the zones (see `complete_networks`)
    "dns",
    // each has a device of its own (see `node::devices`)
    "tun_name",
];

/// Networks a node can be in at most.
const MAX_NETWORKS: usize = 16;

/// The first setting in a `[[networks]]` entry of `text` that isn't a
/// network's. By the names alone, so that no other copy of an inline key is
/// left in memory.
fn misplaced_setting(text: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Names {
        #[serde(default)]
        networks: Vec<BTreeMap<String, serde::de::IgnoredAny>>,
    }
    // it was parsed already
    let names: Names = toml::from_str(text).ok()?;
    let mut names = names.networks.into_iter().flat_map(BTreeMap::into_keys);
    names.find(|n| !NETWORK_SETTINGS.contains(&n.as_str()))
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut config: Config =
            toml::from_str(text).map_err(|e| crate::util::text::toml_error(text, &e))?;
        if !config.networks.is_empty() {
            if let Some(name) = misplaced_setting(text) {
                return Err(format!(
                    "{name} can't be in [[networks]]: it's for the whole node, at the top of the \
                     configuration"
                ));
            }
            config.complete_networks()?;
        }
        config.validate()?;
        // with an enrollment, the network's part comes with the bundle
        if config.enrollment.is_none() {
            config.validate_network()?;
        }
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if super::networks::is_together(path) {
            let text = super::networks::read_together(path).map_err(|e| e.to_string())?;
            return Config::parse(&text);
        }
        // may hold inline secrets
        let text = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
        );
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// One node in the networks of all these configurations, each with its
    /// network's name: for an app that keeps one per network. (Names that are
    /// taken get a number.) The first one's settings count for the whole
    /// node, but for the smallest MTU, and what one of them needs: routes, DNS
    /// servers and the resolver. A single one stays as it is.
    pub fn combined(configs: Vec<(String, Config)>) -> Result<Config, String> {
        let several = configs.len() > 1;
        let mut configs = configs.into_iter();
        let (name, mut all) = configs.next().ok_or("no network")?;
        if !several {
            return Ok(all);
        }
        let own = |name: &str, networks: Vec<Config>| -> Vec<Config> {
            let rename = |mut network: Config| {
                let of = network.name.take().unwrap_or_default();
                network.name = Some(format!("{name}: {of}"));
                network
            };
            networks.into_iter().map(rename).collect()
        };
        all.name = Some(name.clone());
        all.networks = own(&name, std::mem::take(&mut all.networks));
        for (name, mut config) in configs {
            all.mtu = all.mtu.min(config.mtu);
            all.dns.resolver |= std::mem::take(&mut config.dns.resolver);
            all.routes.append(&mut config.routes);
            for server in std::mem::take(&mut config.dns_servers) {
                if !all.dns_servers.contains(&server) {
                    all.dns_servers.push(server);
                }
            }
            let further = own(&name, std::mem::take(&mut config.networks));
            config.name = Some(name);
            // in an app, all have one device
            config.tun_name = None;
            all.networks.push(config);
            all.networks.extend(further);
        }
        let mut names: Vec<String> = Vec::new();
        for at in 0..=all.networks.len() {
            let network = all.network_mut(at);
            let name = network.name.clone().unwrap_or_default();
            let numbered = (2..).map(|n| format!("{name} ({n})"));
            let mut free = std::iter::once(name.clone()).chain(numbered);
            network.name = free.find(|n| !names.contains(n));
            names.extend(network.name.clone());
        }
        all.complete_networks()?;
        all.validate()?;
        if all.enrollment.is_none() {
            all.validate_network()?;
        }
        Ok(all)
    }

    /// Check the `[[networks]]`, each like a configuration of its own, with
    /// the whole node's settings where they matter for a network.
    fn complete_networks(&mut self) -> Result<(), String> {
        if self.networks.len() >= MAX_NETWORKS {
            return Err(format!("a node can be in at most {MAX_NETWORKS} networks"));
        }
        let mut names: Vec<String> = self.name.iter().cloned().collect();
        let mut enrollments: Vec<PathBuf> = self.enrollment.iter().cloned().collect();
        let mut devices: Vec<String> = self.tun_name.iter().cloned().collect();
        for network in &mut self.networks {
            let name = match &network.name {
                Some(name) if !name.is_empty() && !name.chars().any(char::is_control) => name,
                _ => return Err("each of the [[networks]] needs a name".into()),
            };
            if names.contains(name) {
                return Err(format!("two networks have the name {name:?}"));
            }
            names.push(name.clone());
            if let Some(dir) = &network.enrollment {
                if enrollments.contains(dir) {
                    return Err(format!(
                        "two networks have the enrollment {}",
                        dir.display()
                    ));
                }
                enrollments.push(dir.clone());
            }
            if let Some(device) = &network.tun_name {
                if devices.contains(device) {
                    return Err(format!("two networks have the tun_name {device:?}"));
                }
                devices.push(device.clone());
            }
            network.listen = self.listen;
            network.suite = self.suite;
            network.accepted_suites = self.accepted_suites.clone();
            network.aeads = self.aeads.clone();
            if network.dns.resolver {
                return Err(format!(
                    "network {name}: only [[networks.dns.forward]] and [networks.dns.serve] \
                     can be in [[networks]]: resolver is for the top of the configuration"
                ));
            }
            network.dns.resolver = self.dns.resolver;
            network
                .validate()
                .and_then(|()| match network.enrollment {
                    // comes with the bundle
                    Some(_) => Ok(()),
                    None => network.validate_network(),
                })
                .map_err(|e| format!("network {name}: {e}"))?;
        }
        use crate::node::resolver::zones::{MAX_FORWARDS, MAX_ZONES};
        let (forwards, zones) = self.count_zones();
        if forwards > MAX_FORWARDS || zones > MAX_ZONES {
            return Err(format!(
                "more than {MAX_FORWARDS} [[dns.forward]] entries or {MAX_ZONES} zones in all \
                 networks together"
            ));
        }
        Ok(())
    }

    /// This network and the further ones, in the order they have everywhere.
    pub fn all_networks(&self) -> impl Iterator<Item = &Config> {
        std::iter::once(self).chain(&self.networks)
    }

    /// The network at `at` in `all_networks`.
    fn network(&self, at: usize) -> &Config {
        match at {
            0 => self,
            _ => &self.networks[at - 1],
        }
    }

    fn network_mut(&mut self, at: usize) -> &mut Config {
        match at {
            0 => self,
            _ => &mut self.networks[at - 1],
        }
    }

    /// The enrollments whose servers are asked for new bundles, with their
    /// networks' names: also of networks left out for now.
    pub fn enrollments(&self) -> impl Iterator<Item = (Option<&str>, &Enrolled)> {
        let used = self
            .all_networks()
            .filter_map(|n| Some((n.name.as_deref(), n.enrolled.as_ref()?)));
        let aside = self.aside.iter().filter(|a| !a.enrolled.is_removed());
        used.chain(aside.map(|a| (a.name.as_deref(), &a.enrolled)))
    }

    /// The state directories of all enrollments, whatever became of them.
    pub fn enrollment_dirs(&self) -> impl Iterator<Item = &Path> {
        let used = self.all_networks().filter_map(|n| n.enrollment.as_deref());
        used.chain(self.aside.iter().map(|a| a.enrolled.dir.as_path()))
    }

    /// Whether we're in a network without an enrollment.
    pub fn has_own_network(&self) -> bool {
        !self.no_network && self.all_networks().any(|n| n.enrollment.is_none())
    }

    /// How many `[[dns.forward]]` there are in all networks, and their zones.
    fn count_zones(&self) -> (usize, usize) {
        let forwards = self.all_networks().flat_map(|n| &n.dns.forward);
        forwards.fold((0, 0), |(f, z), forward| (f + 1, z + forward.zones.len()))
    }

    /// The zones the resolver answers for, of all networks, each once (see
    /// `resolver::Zones` for which network's it is).
    pub fn zones(&self) -> Vec<String> {
        let mut zones: Vec<String> = Vec::new();
        for forward in self.all_networks().flat_map(|n| &n.dns.forward) {
            for zone in &forward.zones {
                if !zones.contains(zone) {
                    zones.push(zone.clone());
                }
            }
        }
        zones
    }

    /// Whether we relay in any of the networks.
    pub fn relays_anywhere(&self) -> bool {
        self.all_networks().any(|n| n.am_relay)
    }

    /// The networks behind this node that any network's peers may reach.
    pub fn served(&self) -> PrefixSet {
        let served = self.all_networks().map(|n| n.rules().served());
        PrefixSet::new(served.flat_map(|s| s.iter().collect::<Vec<_>>()))
    }

    fn validate(&self) -> Result<(), String> {
        if self.enrollment.is_some() {
            let from_bundle = [
                ("certificate", self.certificate.is_some()),
                ("key", self.key.is_some()),
                ("ca", !self.ca.is_empty()),
                ("blocked", !self.blocked.is_empty()),
                ("lighthouses", !self.lighthouses.is_empty()),
                ("relays", !self.relays.is_empty()),
            ];
            if let Some((name, _)) = from_bundle.iter().find(|(_, set)| *set) {
                return Err(format!(
                    "{name} comes from the enrollment's bundle: remove it from the configuration"
                ));
            }
        } else if self.certificate.is_none() || self.key.is_none() {
            return Err("certificate and key are required (or an enrollment)".into());
        }
        if self.listen.port() == 0 && (self.am_lighthouse || self.am_relay) {
            return Err(
                "a lighthouse or relay needs a port that others know: set listen, e.g. \
                 listen = \"[::]:4242\""
                    .into(),
            );
        }
        // the system has the last word on a device's name (its length,
        // above all); this is what no system takes, and what Weft's own
        // use of it needs: it's an argument of ifconfig, route and
        // resolvectl, and goes into messages
        if let Some(name) = &self.tun_name
            && (name.is_empty()
                || name.len() > 255
                || name.starts_with('-')
                || name
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\')))
        {
            return Err(format!(
                "tun_name {name:?} is not a device's name: not empty, not starting with -, and \
                 without / or \\"
            ));
        }
        if !self.dns.forward.is_empty() && !self.dns.resolver {
            return Err(
                "[[dns.forward]] needs Peerlark's resolver: set resolver = true in [dns]".into(),
            );
        }
        if let Some(serve) = &self.dns.serve {
            if !self.am_lighthouse {
                return Err(
                    "[dns.serve] is for lighthouses: only they know which nodes there are".into(),
                );
            }
            if !crate::node::resolver::zones::is_valid(&serve.zone) {
                return Err(format!(
                    "[dns.serve] zone {:?} is not a zone name (lowercase, without a trailing \
                     dot)",
                    serve.zone
                ));
            }
        }
        let resolvers = [
            crate::node::resolver::IPV6.into(),
            crate::node::resolver::IPV4.into(),
        ];
        crate::node::resolver::zones::validate(&self.dns.forward, &resolvers)?;
        for (peer, entries) in &self.hosts {
            let urls = entries
                .iter()
                .filter(|e| matches!(e, HostAddr::WebSocket(_)));
            if urls.count() > 1 {
                return Err(format!(
                    "[hosts] has more than one WebSocket URL for {peer}"
                ));
            }
        }
        if self.websocket_listen.is_some() {
            if !self.all_networks().any(|n| n.am_lighthouse || n.am_relay) {
                return Err("websocket_listen is for lighthouses and relays \
                            (am_lighthouse, am_relay)"
                    .into());
            }
            if !cfg!(unix) || cfg!(any(target_os = "android", target_os = "ios")) {
                return Err("websocket_listen isn't supported on this system yet".into());
            }
        }
        if !self.websocket_path.starts_with('/')
            || self
                .websocket_path
                .bytes()
                .any(|b| !b.is_ascii_graphic() || b == b'?')
        {
            return Err(format!(
                "websocket_path {:?} must start with / and be printable ASCII without spaces or ?",
                self.websocket_path
            ));
        }
        for (i, route) in self.routes.iter().enumerate() {
            if self.routes[..i].iter().any(|r| r.prefix == route.prefix) {
                return Err(format!(
                    "routes has {} twice (for several gateways, list them all in via)",
                    route.prefix
                ));
            }
            if route.via.is_empty() {
                return Err(format!("routes: {} has no gateway (via)", route.prefix));
            }
            if let Some(via) = (1..route.via.len())
                .find(|&i| route.via[..i].contains(&route.via[i]))
                .map(|i| route.via[i].to_canonical())
            {
                return Err(format!(
                    "routes: {} has the gateway {via} twice",
                    route.prefix
                ));
            }
        }
        // the kernel only takes routes to networks
        for prefix in self.routes.iter().map(|r| r.prefix) {
            if prefix.network() != prefix {
                return Err(format!(
                    "{prefix} isn't a network (host bits are set): did you mean {}?",
                    prefix.network()
                ));
            }
        }
        for entry in &self.blocked {
            match (&entry.certificate, &entry.key) {
                (Some(hash), None) | (None, Some(hash)) => {
                    parse_hash(hash).map_err(|e| format!("blocked: {e}"))?;
                }
                _ => {
                    return Err(
                        "a blocked entry has either certificate or key; for both, write two entries"
                            .into(),
                    );
                }
            }
            if let Some(t) = &entry.not_after {
                unix_time(t).map_err(|e| format!("blocked: {e}"))?;
            }
        }
        if self.tunnel_lifetime < 10 {
            return Err("tunnel_lifetime must be at least 10 seconds".into());
        }
        if self.report_interval > MAX_REPORT_INTERVAL.as_secs() {
            return Err(format!(
                "report_interval must be at most {} seconds",
                MAX_REPORT_INTERVAL.as_secs()
            ));
        }
        if self.accepted_suites.is_empty() {
            return Err("accepted_suites must not be empty".into());
        }
        if self.require_psk && self.psk.is_none() {
            return Err("require_psk needs a psk to send".into());
        }
        // nodes reach lighthouses at fixed addresses, with the open key
        if self.require_contact_key && self.am_lighthouse {
            return Err("a lighthouse can't have require_contact_key".into());
        }
        // only the lighthouses hand out our key
        if self.require_contact_key && (self.lighthouses.is_empty() || self.report_interval == 0) {
            return Err(
                "require_contact_key needs lighthouses to report to (report_interval above 0)"
                    .into(),
            );
        }
        let missing = Suite::missing_hidden(&self.accepted_suites);
        if self.require_contact_key && !missing.is_empty() {
            return Err(format!(
                "require_contact_key needs these in accepted_suites, too, or nobody could reach \
                 this node: {}",
                suite_names(&missing)
            ));
        }
        validate_aeads(&self.aeads, AeadAlgorithm::hardware_supported)?;
        if self.threads == 0 || self.udp_sockets == 0 || self.tun_queues == 0 {
            return Err("threads, udp_sockets and tun_queues must be at least 1".into());
        }
        if self.advertise.len() > MAX_ADDRS {
            return Err(format!("at most {MAX_ADDRS} addresses can be advertised"));
        }
        if let Some(addr) = self.advertise.iter().find(|a| !is_usable(a)) {
            return Err(format!(
                "{addr} can't be advertised: no node could send to it"
            ));
        }
        for (name, segment) in &self.segments {
            if !valid_segments(std::slice::from_ref(name)) {
                return Err(format!(
                    "segment {name:?}: names have 1 to {MAX_SEGMENT_NAME} bytes"
                ));
            }
            for (i, f) in segment.forward.iter().enumerate() {
                // broadcast addresses of our networks are checked against
                // the certificate at startup
                let possible = match f.addr {
                    IpAddr::V4(_) => true,
                    IpAddr::V6(v6) => v6.is_multicast(),
                };
                if !possible {
                    return Err(format!(
                        "segment {name:?}: {f} is neither a multicast nor a broadcast address"
                    ));
                }
                if segment.forward[..i].contains(f) {
                    return Err(format!("segment {name:?} forwards {f} twice"));
                }
            }
        }
        for rule in self.inbound.iter().chain(&self.outbound) {
            if rule.port.is_some() && matches!(rule.proto, Protocol::Any | Protocol::Icmp) {
                return Err(format!(
                    "a port only makes sense for tcp or udp rules: {rule:?}"
                ));
            }
            if rule.groups.is_some() && rule.cidrs.is_some() {
                return Err(format!(
                    "a rule has either groups or cidrs; for both, write two rules: {rule:?}"
                ));
            }
            for cidr in rule.cidrs.iter().chain(&rule.local_cidrs).flatten() {
                cidr.parse::<Prefix>()?;
            }
        }
        Ok(())
    }

    /// What depends on the network's part of the configuration, which comes
    /// from the bundle with an enrollment: checked after applying it.
    fn validate_network(&self) -> Result<(), String> {
        if self.ca.is_empty() && self.trusted.is_empty() {
            return Err(
                "nothing is trusted: configure a CA (ca) or certificate IDs (trusted)".into(),
            );
        }
        if self.report_interval == 0 && !self.lighthouses.is_empty() {
            // both only reach the peers through Reports
            if !self.relays.is_empty() {
                return Err(
                    "relays are announced in Reports to the lighthouses: they need a \
                            report_interval other than 0"
                        .into(),
                );
            }
            if !self.advertise.is_empty() {
                return Err("advertise is for Reports to the lighthouses: it needs a \
                            report_interval other than 0"
                    .into());
            }
        }
        if self.relays.len() > MAX_ADDRS {
            return Err(format!("at most {MAX_ADDRS} relays can be configured"));
        }
        if self.uses_gateway_proxy() && !cfg!(target_os = "linux") {
            return Err("gateway_proxy is only supported on Linux".into());
        }
        if self.am_relay && !self.relays.is_empty() {
            // nothing relayed travels through a relayed tunnel: a relay
            // others can only reach through relays relays for nobody
            return Err(
                "a relay (am_relay) must be reachable directly: it can't have relays".into(),
            );
        }
        if self.lighthouses.is_empty()
            && let Some(relay) = self.relays.iter().find(|r| !self.hosts.contains_key(r))
        {
            return Err(format!(
                "relay {relay} needs an entry in [hosts], or lighthouses to find it"
            ));
        }
        if !self.am_lighthouse {
            for lighthouse in &self.lighthouses {
                if !self.hosts.contains_key(lighthouse) {
                    return Err(format!("lighthouse {lighthouse} needs an entry in [hosts]"));
                }
            }
        }
        Ok(())
    }

    /// The certificate, key, CAs and PSKs: where each comes from.
    pub fn sources(&self) -> impl Iterator<Item = &Source> {
        self.all_networks().flat_map(|n| {
            n.certificate
                .iter()
                .chain(&n.key)
                .chain(&n.ca)
                .chain(&n.psk)
                .chain(&n.accepted_psks)
        })
    }

    fn sources_mut(&mut self) -> impl Iterator<Item = &mut Source> {
        let further = self.networks.iter_mut().flat_map(|n| {
            n.certificate
                .iter_mut()
                .chain(&mut n.key)
                .chain(&mut n.ca)
                .chain(&mut n.psk)
                .chain(&mut n.accepted_psks)
        });
        self.certificate
            .iter_mut()
            .chain(&mut self.key)
            .chain(&mut self.ca)
            .chain(&mut self.psk)
            .chain(&mut self.accepted_psks)
            .chain(further)
    }

    /// Read the files the configuration refers to now, with `read` (e.g.
    /// `files::read_secret`): afterwards, nothing in it needs the file
    /// system. Their texts are wiped when dropped, since keys are among
    /// them.
    pub fn read_files(
        &mut self,
        read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        self.read_with(true, read)
    }

    /// What `read_files` makes of an enrollment (the network's routes,
    /// rules and what it offers), without reading a key or PSK: for who
    /// only shows the network (the desktop service, asked by any user,
    /// again and again), and has no business holding its keys. The
    /// certificate and CAs of a configuration without enrollment stay
    /// files, and `enrolled` stays empty: no node starts from this.
    pub fn read_without_secrets(
        &mut self,
        read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        self.read_with(false, read)
    }

    /// Find out whether the system can have a default route through this
    /// node's networks (`no_default_route`).
    pub fn check_default_route(&mut self) {
        self.no_default_route = crate::sys::default_route::check().err();
        // a socket bound to an IPv4 address can't be bound to an interface
        // there anymore (see `sys::underlay`), so it would follow the
        // default route itself, into the tunnel
        if cfg!(target_os = "macos") && self.listen.is_ipv4() {
            self.no_default_route.get_or_insert_with(|| {
                format!(
                    "on macOS, a node that listens on an IPv4 address can't keep its own \
                     packets out of such a route (listen = \"[::]:{}\" works)",
                    self.listen.port()
                )
            });
        }
    }

    fn read_with(
        &mut self,
        secrets: bool,
        mut read: impl FnMut(&Path) -> io::Result<Zeroizing<String>>,
    ) -> io::Result<()> {
        // the network's are left out instead (see `add_bundle_routes`)
        if let Some(reason) = &self.no_default_route
            && let Some(route) = self.routes.iter().find(|r| r.prefix.len() == 0)
        {
            return Err(io::Error::other(format!(
                "[[routes]] can't have {}: {reason}",
                route.prefix
            )));
        }
        for at in 0..=self.networks.len() {
            let network = self.network_mut(at);
            if let Some(dir) = network.enrollment.clone() {
                network.enrolled = Some(Enrolled::read(&dir, secrets, &mut read)?);
            }
        }
        if secrets {
            for source in self.sources_mut() {
                if let Source::File(path) = source {
                    let text = read(path)?;
                    let path = std::mem::take(path);
                    *source = Source::Read { path, text };
                }
            }
        }
        self.apply_enrollments()?;
        if !secrets {
            for at in 0..=self.networks.len() {
                self.network_mut(at).enrolled = None;
            }
        }
        Ok(())
    }

    /// Warn about key and PSK files others may read or change (see
    /// `files::warn_if_exposed`). Where the files are read from disk: the
    /// sandboxed node can't look at them.
    pub fn warn_exposed_secrets(&self) {
        for path in self.secrets().filter_map(Source::path) {
            files::warn_if_exposed_path(path);
        }
    }

    /// Warn if others can't start hidden handshakes with us, though we
    /// report to lighthouses, because of `accepted_suites`.
    pub fn warn_not_hidden(&self) {
        let missing = Suite::missing_hidden(&self.accepted_suites);
        let reports = |n: &Config| !n.lighthouses.is_empty() && n.report_interval > 0;
        if !missing.is_empty() && self.all_networks().any(reports) {
            log::warn!(
                missing = suite_names(&missing).as_str();
                "handshakes that other nodes start with this one aren't hidden: accepted_suites \
                 lacks the v3 version of a suite in it"
            );
        }
    }

    /// Forget the texts `read_files` read (wiping them), once they're
    /// loaded: what's left refers to the files again.
    pub fn forget_files(&mut self) {
        for source in self.sources_mut() {
            if let Source::Read { path, .. } = source {
                *source = Source::File(std::mem::take(path));
            }
        }
    }

    /// With enrollments: finish renewals that were interrupted after its
    /// bundle was stored (see `enroll::state`), so that the key file is
    /// the certified one. Errors show up when the files are read.
    pub fn finish_renewal(&self) {
        for dir in self.enrollment_dirs() {
            let _ = crate::enroll::state::load(dir);
        }
    }

    /// The files of the enrollments' state directories (see `enroll::state`),
    /// which `read_files` reads.
    pub fn enrollment_files(&self) -> Vec<PathBuf> {
        self.enrollment_dirs()
            .flat_map(|dir| crate::enroll::state::FILES.map(|name| dir.join(name)))
            .collect()
    }

    /// Apply the bundles of the enrollments (see `Enrolled`): each one's
    /// part to its network, and the routes and zones that were accepted.
    /// Networks we can't be in are left out first, if we're in several (see
    /// `set_aside`), so that one that's over or in the way doesn't keep the
    /// others from working.
    fn apply_enrollments(&mut self) -> io::Result<()> {
        let several = !self.networks.is_empty();
        if let Some(enrolled) = self.enrolled.as_ref().filter(|_| !several)
            && enrolled.is_removed()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: the server removed this device from the network",
                    enrolled.dir.display()
                ),
            ));
        }
        for at in 0..=self.networks.len() {
            self.network_mut(at).apply_network()?;
        }
        let scopes = match several {
            true => self.set_aside()?,
            false => vec![None],
        };
        if self.no_network {
            return Ok(());
        }
        for (at, scope) in scopes.iter().enumerate() {
            let network = self.network_mut(at);
            let Some(enrolled) = network.enrolled.take() else {
                continue;
            };
            if let Some(scope) = scope {
                network.keep_to(scope);
            }
            let result = network.validate_network().map_err(|e| {
                let path = enrolled.dir.join(crate::enroll::state::BUNDLE);
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {e}", path.display()),
                )
            });
            let bundle = enrolled.bundle.bundle().network.as_ref().expect("applied");
            network.add_bundle_segments(
                &bundle.segments,
                &enrolled.decisions,
                &bundle.certificate.tbs().addresses,
            );
            network.add_bundle_rules(bundle.machine.as_ref(), &enrolled.decisions);
            network.enrolled = Some(enrolled);
            result?;
        }
        self.add_bundle_routes(&scopes);
        // after the routes: a zone's servers may be behind them, and they
        // may cover the resolver's addresses
        self.add_bundle_zones()
    }

    /// Apply what's the network's alone in its enrollment's bundle.
    fn apply_network(&mut self) -> io::Result<()> {
        use crate::enroll::message::hex;
        let Some(enrolled) = &self.enrolled else {
            return Ok(());
        };
        let Some(network) = enrolled.bundle.bundle().network.clone() else {
            return Ok(());
        };
        self.ca = network
            .cas
            .iter()
            .map(|ca| Source::Inline(Zeroizing::new(crate::node::files::encode_ca(ca))))
            .collect();
        self.blocked = network
            .blocked
            .iter()
            .map(|entry| {
                let (certificate, key) = match entry.what {
                    crate::enroll::message::Blocked::Certificate(id) => (Some(hex(&id)), None),
                    crate::enroll::message::Blocked::Key(f) => (None, Some(hex(&f))),
                };
                Blocked {
                    certificate,
                    key,
                    not_after: None,
                }
            })
            .collect();
        self.lighthouses = network.lighthouses;
        self.relays = network.relays;
        for (address, endpoints) in &network.hosts {
            let entries = self.hosts.entry(*address).or_default();
            for endpoint in endpoints {
                // checked when the bundle was decoded
                let entry = HostAddr::parse(endpoint)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if !entries.contains(&entry) {
                    entries.push(entry);
                }
            }
        }
        Ok(())
    }

    /// With several networks: what this one's server says about addresses
    /// outside of its `scope` is left out. They're another network's, and
    /// it has no say in where that one's nodes are.
    fn keep_to(&mut self, scope: &[Prefix]) {
        let ours = |a: &Ipv6Addr| {
            let a = a.to_canonical();
            scope.iter().any(|s| s.contains(a))
        };
        self.lighthouses.retain(ours);
        self.relays.retain(ours);
        self.hosts.retain(|a, _| ours(a));
    }

    /// Leave the enrolled networks out that we can't be in right now, in
    /// `aside`: the server removed us, our certificate expired, or it has
    /// addresses in common with another one. Those without an enrollment
    /// go first, then in the configuration's order. If the first one goes,
    /// the next takes its place, at the top. Returns the addresses of those
    /// that stay (see `controlplane::control::networks_error`).
    fn set_aside(&mut self) -> io::Result<Vec<Option<Vec<Prefix>>>> {
        use crate::controlplane::control::networks_error;
        type Used = (
            usize,
            Option<String>,
            crate::controlplane::cert::TrustAnchors,
            Vec<Prefix>,
        );
        let now = match self.read_at {
            0 => super::now(),
            at => at,
        };
        let count = 1 + self.networks.len();
        let mut used: Vec<Used> = Vec::new();
        let mut reasons: BTreeMap<usize, String> = BTreeMap::new();
        for at in 0..count {
            let network = self.network(at);
            // what's wrong with it is reported when the node loads it
            if network.enrollment.is_none()
                && let Ok(certificate) = super::load_certificate(network)
                && let Ok(anchors) = super::verify_own(network, &certificate)
            {
                let addresses = certificate.tbs().addresses.clone();
                used.push((at, network.name.clone(), anchors, addresses));
            }
        }
        let own = (0..count).any(|at| self.network(at).enrollment.is_none());
        for at in 0..count {
            let network = self.network(at);
            let Some(enrolled) = &network.enrolled else {
                continue;
            };
            let usable = match &enrolled.bundle.bundle().network {
                None => Err("the enrollment server removed this device".to_string()),
                Some(n) if n.certificate.tbs().not_after <= now => {
                    Err("its certificate expired, and there's no new one yet".into())
                }
                Some(n) => super::verify_own(network, &n.certificate)
                    .map(|anchors| (anchors, n.certificate.tbs().addresses.clone()))
                    .map_err(|e| e.to_string()),
            };
            let usable = usable.and_then(|(anchors, addresses)| {
                let this = (at, network.name.clone(), anchors, addresses);
                let all = used.iter().chain([&this]);
                match networks_error(all.map(|(_, n, a, p)| (n.as_deref(), a, p.as_slice()))) {
                    Some(e) => Err(e),
                    None => Ok(this),
                }
            });
            match usable {
                Ok(this) => used.push(this),
                Err(reason) => {
                    reasons.insert(at, reason);
                }
            }
        }
        if reasons.is_empty() {
            used.sort_by_key(|(at, ..)| *at);
            let mut scopes = vec![None; count];
            for (at, _, anchors, _) in used {
                scopes[at] = anchors.networks();
            }
            return Ok(scopes);
        }
        self.no_network = !own && used.is_empty();
        let removed = |n: &Config| n.enrolled.as_ref().is_some_and(Enrolled::is_removed);
        if self.no_network && self.all_networks().all(removed) {
            return Err(io::Error::other(
                "the enrollment servers removed this device from all of its networks",
            ));
        }
        // from the last on: the others keep their places
        for (at, reason) in reasons.into_iter().rev() {
            let mut network = match at {
                0 if self.networks.is_empty() => {
                    let enrolled = self.enrolled.take().expect("enrolled");
                    let name = self.name.clone();
                    self.aside.push(Aside {
                        name,
                        enrolled,
                        reason,
                    });
                    self.enrollment = None;
                    continue;
                }
                0 => {
                    let mut next = self.networks.remove(0);
                    self.swap_network(&mut next);
                    next
                }
                _ => self.networks.remove(at - 1),
            };
            self.aside.push(Aside {
                name: network.name.take(),
                enrolled: network.enrolled.take().expect("enrolled"),
                reason,
            });
        }
        self.aside.reverse();
        used.sort_by_key(|(at, ..)| *at);
        let scopes: Vec<_> = used.iter().map(|(_, _, a, _)| a.networks()).collect();
        // our own routes through a network that isn't there
        if scopes.len() == 1 + self.networks.len() && scopes.iter().all(Option::is_some) {
            self.routes.retain(|route| {
                let mut via = route.via.iter().map(Ipv6Addr::to_canonical);
                let mut scopes = scopes.iter().flatten().flatten();
                let kept = scopes.any(|s| via.any(|v| s.contains(v)));
                if !kept && !self.no_network {
                    log::warn!(
                        route:% = route.prefix;
                        "[[routes]]: left out, its gateways' network is"
                    );
                }
                kept
            });
        }
        // where one without an enrollment is broken, loading it fails
        match scopes.len() == 1 + self.networks.len() {
            true => Ok(scopes),
            false => Ok(vec![None; 1 + self.networks.len()]),
        }
    }

    /// Swap what's a network's (see `NETWORK_SETTINGS`) with `other`, but the
    /// name of its TUN device: the first one is always called as the top of
    /// the configuration says (see `node::devices`).
    fn swap_network(&mut self, other: &mut Config) {
        macro_rules! swap {
            ($($($field:ident).+),+ $(,)?) => {
                $(std::mem::swap(&mut self.$($field).+, &mut other.$($field).+);)+
            };
        }
        swap!(
            name,
            enrollment,
            enrolled,
            certificate,
            key,
            ca,
            trusted,
            blocked,
            lighthouses,
            am_lighthouse,
            report_interval,
            relays,
            am_relay,
            advertise,
            segments,
            psk,
            accepted_psks,
            require_psk,
            require_contact_key,
            hosts,
            inbound,
            outbound,
            allow_icmp,
            inbound_action,
            outbound_action,
            dns.forward,
            dns.serve,
        );
    }

    /// What messages call the network at `at`.
    fn describe(&self, at: usize) -> String {
        let name = self.network(at).name.as_deref();
        name.unwrap_or("at the top").to_string()
    }

    /// Add the bundles' routes the user accepted to our own, which win
    /// (see `enroll::state::Decisions`). Default routes are left out where
    /// the system can't have them (see `no_default_route`). With several
    /// networks (see `scopes`), also those that another one routes already,
    /// that go to another one's addresses, or that have gateways outside of
    /// their network's.
    ///
    /// A machine takes those it hasn't rejected, unless they cover one of
    /// the addresses it reaches its networks themselves through (see
    /// `underlay`): it would lose the network, and with it whoever could
    /// undo that. Nor a default route: whoever reaches the machine from the
    /// Internet would lose it, since its answers would go into the tunnel.
    /// Android and iOS never send Weft's own packets into its tunnel.
    fn add_bundle_routes(&mut self, scopes: &[Option<Vec<Prefix>>]) {
        use crate::{
            controlplane::status::{OfferedRoute, RouteState},
            enroll::state::Decision,
        };
        let enrolled = self.all_networks().filter_map(|n| n.enrolled.as_ref());
        let underlay: Vec<IpAddr> = enrolled.flat_map(|e| underlay(e.bundle.bundle())).collect();
        // who has each route: ourselves, or a network
        let mut taken: Vec<(Prefix, Option<usize>)> =
            self.routes.iter().map(|r| (r.prefix, None)).collect();
        for (at, scope) in scopes.iter().enumerate() {
            let Some(enrolled) = &self.network(at).enrolled else {
                continue;
            };
            let bundle = enrolled.bundle.bundle().network.as_ref().expect("applied");
            let decisions = &enrolled.decisions;
            let mut offered = Vec::new();
            let mut accepted = Vec::new();
            for route in &bundle.routes {
                let undecided_machine = decisions.machine
                    && decisions.route(route.prefix) == Decision::Undecided
                    && !cfg!(any(target_os = "android", target_os = "ios"));
                let outside = |via: Ipv6Addr| {
                    let via = via.to_canonical();
                    let mut scope = scope.iter().flatten();
                    scopes.len() > 1 && !scope.any(|s| s.contains(via))
                };
                let other = scopes.iter().enumerate().find(|(other, scope)| {
                    let mut scope = scope.iter().flatten();
                    *other != at && scope.any(|s| s.covers(route.prefix))
                });
                let holder = taken.iter().find(|(prefix, _)| *prefix == route.prefix);
                let no_default = self.no_default_route.as_deref();
                let reason: Option<String> = if let Some(reason) = no_default
                    && route.prefix.len() == 0
                {
                    Some(reason.into())
                } else if let Some((_, holder)) = holder {
                    Some(match holder {
                        None => "the configuration routes it itself".into(),
                        Some(other) => {
                            format!("the network {} routes it, too", self.describe(*other))
                        }
                    })
                } else if let Some((other, _)) = other {
                    Some(format!("it's in the network {}", self.describe(other)))
                } else if route.gateways().any(outside) {
                    Some("its gateway isn't in the network".into())
                } else if undecided_machine && route.prefix.len() == 0 {
                    Some(
                        "all of this machine's traffic would go through the network, and it \
                         couldn't be reached from the Internet anymore; peerlark accept uses it \
                         anyway"
                            .into(),
                    )
                } else if undecided_machine && underlay.iter().any(|&a| route.prefix.contains(a)) {
                    Some(
                        "the enrollment server, a lighthouse or a relay is in it, which this \
                         device would lose; peerlark accept uses it anyway"
                            .into(),
                    )
                } else {
                    None
                };
                let mut take = |yields| {
                    taken.push((route.prefix, Some(at)));
                    accepted.push(Route {
                        prefix: route.prefix,
                        via: route.gateways().collect(),
                        yields,
                    });
                    RouteState::Accepted
                };
                let state = match (&reason, decisions.route(route.prefix)) {
                    (Some(_), _) => RouteState::LeftOut,
                    (None, Decision::Accepted) => take(false),
                    (None, Decision::Rejected) => RouteState::Rejected,
                    (None, Decision::Undecided) if decisions.machine => take(true),
                    (None, Decision::Undecided) => RouteState::Undecided,
                };
                offered.push(OfferedRoute {
                    prefix: route.prefix.to_string(),
                    via: route.via.to_canonical().to_string(),
                    backups: route
                        .backups
                        .iter()
                        .map(|b| b.to_canonical().to_string())
                        .collect(),
                    state,
                    public: !crate::enroll::message::is_private(route.prefix),
                    reason,
                });
            }
            self.routes.extend(accepted);
            self.network_mut(at).offered_routes = offered;
        }
    }

    /// Add what the bundle's segments carry, as far as the user accepted it
    /// (see `enroll::state::Decisions`); a machine takes what it hasn't
    /// rejected. A segment of the configuration's own stays as it is, and
    /// destinations segments can't carry, with our `addresses`, are left
    /// out. What's taken also passes the firewall, from the segment's
    /// members.
    fn add_bundle_segments(
        &mut self,
        segments: &[crate::enroll::segments::Segment],
        decisions: &crate::enroll::state::Decisions,
        addresses: &[Prefix],
    ) {
        use crate::{
            controlplane::status::{OfferedDestination, RouteState},
            enroll::state::{Carried, Decision},
        };
        self.offered_segments.clear();
        for segment in segments {
            let own = self.segments.contains_key(&segment.name);
            let mut used = Vec::new();
            for &destination in &segment.forward {
                let left_out = if own {
                    Some("the configuration has the segment itself")
                } else if !destination.is_possible(addresses) {
                    Some("neither a multicast address nor a broadcast address of this device's")
                } else {
                    None
                };
                let carried = Carried {
                    segment: segment.name.clone(),
                    destination,
                };
                let state = match (left_out, decisions.carried(&carried)) {
                    (Some(_), _) => RouteState::LeftOut,
                    (None, Decision::Accepted) => RouteState::Accepted,
                    (None, Decision::Rejected) => RouteState::Rejected,
                    (None, Decision::Undecided) if decisions.machine => RouteState::Accepted,
                    (None, Decision::Undecided) => RouteState::Undecided,
                };
                if state == RouteState::Accepted {
                    used.push(destination);
                }
                self.offered_segments.push(OfferedDestination {
                    segment: segment.name.clone(),
                    destination: destination.to_string(),
                    state,
                    reason: left_out.map(str::to_string),
                });
            }
            if !used.is_empty() {
                let config = SegmentConfig {
                    forward: used,
                    open: true,
                };
                self.segments.insert(segment.name.clone(), config);
            }
        }
    }

    /// Add the bundle's firewall rules (`machine`) to our own `inbound`
    /// ones: only if whoever enrolled this device agreed to that (see
    /// `enroll::state::Decisions`), whatever the server says.
    fn add_bundle_rules(
        &mut self,
        machine: Option<&crate::enroll::message::Machine>,
        decisions: &crate::enroll::state::Decisions,
    ) {
        use crate::enroll::message::Proto;
        let Some(machine) = machine else {
            return;
        };
        if !decisions.machine {
            log::warn!(
                "the enrollment server has firewall rules for this device, which wasn't enrolled \
                 as a machine: ignoring them"
            );
            return;
        }
        self.machine = true;
        if machine.left_out > 0 {
            log::warn!(
                rules = machine.left_out;
                "left out firewall rules from the enrollment server that this version doesn't know"
            );
        }
        let texts = |list: &[Prefix]| {
            (!list.is_empty()).then(|| list.iter().map(Prefix::to_string).collect())
        };
        for rule in &machine.inbound {
            self.inbound.push(FirewallRule {
                proto: match rule.proto {
                    Proto::Any => Protocol::Any,
                    Proto::Icmp => Protocol::Icmp,
                    Proto::Tcp => Protocol::Tcp,
                    Proto::Udp => Protocol::Udp,
                },
                port: rule.ports.map(|(first, last)| PortRange { first, last }),
                groups: (!rule.groups.is_empty()).then(|| rule.groups.clone()),
                cidrs: texts(&rule.cidrs),
                local_cidrs: texts(&rule.local_cidrs),
            });
        }
    }

    /// Whether the networks we serve are reached through Weft's own proxy:
    /// if the configuration says so, and for machines by default, whose
    /// enrollment server can give them networks to serve at any time (the
    /// proxy only starts with the node, and needs no setup on the system).
    pub fn uses_gateway_proxy(&self) -> bool {
        // also a machine's that's left out for now
        let machine = self.all_networks().any(|n| n.machine)
            || self.aside.iter().any(|a| a.enrolled.decisions.machine);
        self.gateway_proxy
            .unwrap_or(machine && cfg!(target_os = "linux"))
    }

    /// Those routes to the TUN devices that `which` says, but default routes,
    /// which take more than that (see `node::full_tunnel`).
    pub fn device_routes(&self, which: impl Fn(&Route) -> bool) -> Vec<crate::sys::tun::Route> {
        self.routes
            .iter()
            .filter(|r| r.prefix.len() > 0 && which(r))
            .map(|r| crate::sys::tun::Route {
                prefix: r.prefix,
                yields: r.yields,
            })
            .collect()
    }

    /// Whether a node running with `before` can take this configuration by a
    /// reload, as far as networks bring what it only sets up at the start:
    /// its enrollment thread, the resolver and WebSocket connections.
    pub fn comes_by_reload(&self, before: &Config) -> bool {
        let enrolled = |c: &Config| c.enrollments().next().is_some();
        (enrolled(before) || !enrolled(self))
            && (before.runs_resolver() || !self.runs_resolver())
            && before.serves_dns() == self.serves_dns()
            && (before.uses_websocket() || !self.opens_websockets())
            && (before.has_host_names() || !self.has_host_names())
    }

    /// Whether the node runs its resolver: with `[dns] resolver`, which
    /// accepted zones turn on, and where we set up the system's DNS for an
    /// enrolled node anyway, so that it's there when its user accepts a
    /// zone. The apps start the node anew then.
    pub fn runs_resolver(&self) -> bool {
        let standby = self.sets_system_dns
            && self.enrollment_dirs().next().is_some()
            && self.no_resolver.is_none();
        self.dns.resolver || standby
    }

    /// Whether the node answers its peers' DNS queries, in any network.
    pub fn serves_dns(&self) -> bool {
        self.all_networks().any(|n| n.dns.serve.is_some())
    }

    /// Whether we set up the system's DNS ourselves.
    pub fn sets_system_dns(&self) -> bool {
        self.sets_system_dns
    }

    /// We set up the system's DNS ourselves, unless we can't
    /// (`no_resolver`, from `resolver::check`). Before `read_files`.
    pub fn set_system_dns(&mut self, no_resolver: Option<String>) {
        self.sets_system_dns = true;
        self.no_resolver = no_resolver;
    }

    /// Add the bundles' split-DNS zones the user accepted to our own, which
    /// win (see `enroll::state::Decisions`): they turn the resolver on,
    /// where it can run (see `no_resolver`). A machine takes those it hasn't
    /// rejected. Left out, whatever the decision: zones we have ourselves,
    /// those with servers we can't use (see `resolver::check_servers`), what
    /// doesn't fit into the limits anymore, and all of them if the resolver
    /// can't run (an overlay network or route covers its addresses). And
    /// those that another of our networks has, unless the user accepted
    /// them knowing that (`Decisions::prefers_zone`): what's in use stays.
    fn add_bundle_zones(&mut self) -> io::Result<()> {
        use crate::{
            controlplane::status::{OfferedZone, RouteState},
            enroll::state::Decision,
            node::resolver::{self, zones},
        };
        let count = 1 + self.networks.len();
        // each network's zones in the bundle, and whether they can be used
        let mut offers: Vec<Vec<(zones::Forward, Result<(), String>)>> = Vec::new();
        if self.all_networks().any(|n| n.enrolled.is_some()) {
            let addresses = self.addresses()?;
            let routes: Vec<(Prefix, IpAddr)> = self.first_gateways();
            let prefixes: Vec<Prefix> = routes.iter().map(|&(r, _)| r).collect();
            let resolver = match &self.no_resolver {
                None => resolver::addresses(&addresses.concat(), &prefixes).map(|_| ()),
                Some(reason) => Err(reason.clone()),
            };
            for (at, network) in self.all_networks().enumerate() {
                let enrolled = network.enrolled.as_ref();
                let bundle = enrolled.and_then(|e| e.bundle.bundle().network.as_ref());
                let forwards = bundle.iter().flat_map(|n| &n.dns_forward);
                let checked = forwards.map(|forward| {
                    let usable = resolver.clone().and_then(|()| {
                        let name = |other| self.describe(other);
                        resolver::check_servers(forward, at, &addresses, &routes, name)
                    });
                    (forward.clone(), usable)
                });
                offers.push(checked.collect());
            }
        }
        let ours: Vec<Vec<String>> = self
            .all_networks()
            .map(|n| n.dns.forward.iter().flat_map(|f| f.zones.clone()).collect())
            .collect();
        // whose a zone is: that of the network the user prefers for it, else
        // one's we have ourselves, else that of the first one with it
        let decision = |config: &Config, at: usize, zone: &str| {
            let enrolled = config.network(at).enrolled.as_ref()?;
            let mut usable = offers[at].iter().filter(|(_, usable)| usable.is_ok());
            usable.find(|(f, _)| f.zones.iter().any(|z| z == zone))?;
            let decisions = &enrolled.decisions;
            Some(match decisions.zone(zone) {
                Decision::Undecided if decisions.machine => (Decision::Accepted, false),
                decision => (decision, decisions.prefers_zone(zone)),
            })
        };
        let holder = |config: &Config, zone: &str| {
            let prefers = |&at: &usize| decision(config, at, zone).is_some_and(|(_, p)| p);
            let accepts = |&at: &usize| {
                decision(config, at, zone).is_some_and(|(d, _)| d == Decision::Accepted)
            };
            let has = |&at: &usize| ours[at].iter().any(|z| z == zone);
            (0..count)
                .find(prefers)
                .or_else(|| (0..count).find(has))
                .or_else(|| (0..count).find(accepts))
        };
        let (mut entries, mut zones_used) = self.count_zones();
        for (at, forwards) in offers.iter().enumerate() {
            let mut offered = Vec::new();
            for (forward, usable) in forwards {
                let mut used: Vec<String> = Vec::new();
                for zone in &forward.zones {
                    let holder = holder(self, zone).filter(|&h| h != at);
                    let mut taken_by = None;
                    let state = match (usable, decision(self, at, zone)) {
                        (Err(e), _) => Err(e.clone()),
                        (Ok(()), _) if ours[at].contains(zone) => {
                            Err("the configuration has it itself".to_string())
                        }
                        (Ok(()), None | Some((Decision::Rejected, _))) => Ok(RouteState::Rejected),
                        (Ok(()), Some((decision, _))) => match (holder, decision) {
                            (Some(other), _) => {
                                let other = self.describe(other);
                                let reason = format!("the network {other} has it");
                                taken_by = Some(other);
                                Err(reason)
                            }
                            (None, Decision::Undecided) => Ok(RouteState::Undecided),
                            (None, _)
                                if (used.is_empty() && entries >= zones::MAX_FORWARDS)
                                    || zones_used >= zones::MAX_ZONES =>
                            {
                                Err("too many zones with the configuration's own".into())
                            }
                            (None, _) => {
                                zones_used += 1;
                                used.push(zone.clone());
                                Ok(RouteState::Accepted)
                            }
                        },
                    };
                    let (state, reason) = match state {
                        Ok(state) => (state, None),
                        Err(reason) => (RouteState::LeftOut, Some(reason)),
                    };
                    offered.push(OfferedZone {
                        zone: zone.clone(),
                        servers: forward.servers.iter().map(|s| s.to_string()).collect(),
                        state,
                        public: !zones::is_private(zone),
                        reason,
                        taken_by,
                    });
                }
                if used.is_empty() {
                    continue;
                }
                // preferred to those we have ourselves for other networks
                for other in (0..count).filter(|&other| other != at) {
                    let others = &mut self.network_mut(other).dns.forward;
                    for forward in others.iter_mut() {
                        forward.zones.retain(|z| !used.contains(z));
                    }
                    others.retain(|f| !f.zones.is_empty());
                }
                entries += 1;
                self.dns.resolver = true;
                let network = self.network_mut(at);
                network.dns.resolver = true;
                network.dns.forward.push(zones::Forward {
                    zones: used,
                    ..forward.clone()
                });
            }
            self.network_mut(at).offered_zones = offered;
        }
        Ok(())
    }

    /// Our addresses in each of the networks, from the certificates.
    fn addresses(&self) -> io::Result<Vec<Vec<Prefix>>> {
        let networks = self.all_networks().map(|network| {
            let enrolled = network.enrolled.as_ref();
            Ok(
                match enrolled.and_then(|e| e.bundle.bundle().network.as_ref()) {
                    Some(bundle) => bundle.certificate.tbs().addresses.clone(),
                    None => super::load_certificate(network)?.tbs().addresses.clone(),
                },
            )
        });
        networks.collect()
    }

    /// The `routes` with the first gateway of each: they're all in the same
    /// network.
    pub fn first_gateways(&self) -> Vec<(Prefix, IpAddr)> {
        let routes = self.routes.iter();
        routes
            .filter_map(|r| Some((r.prefix, r.via.first()?.to_canonical())))
            .collect()
    }

    /// Whether the configuration itself holds a secret: an inline key or PSK.
    pub fn has_inline_secrets(&self) -> bool {
        self.secrets().any(|s| s.path().is_none())
    }

    /// The keys and PSKs of all networks.
    fn secrets(&self) -> impl Iterator<Item = &Source> {
        self.all_networks()
            .flat_map(|n| n.key.iter().chain(&n.psk).chain(&n.accepted_psks))
    }

    /// The networks behind other nodes, for the data plane.
    pub fn routes(&self) -> crate::dataplane::addressing::Routes {
        crate::dataplane::addressing::Routes::new(
            self.routes.iter().map(|r| (r.prefix, r.via.clone())),
        )
    }

    /// The configured segments and what they forward, for the control
    /// thread (which keeps those our certificate lists).
    pub fn segments(&self) -> Vec<Configured> {
        self.segments
            .iter()
            .map(|(name, s)| Configured {
                name: name.clone(),
                forward: s.forward.clone(),
                open: s.open,
            })
            .collect()
    }

    /// Whether handshakes need a PSK (only if `require_psk` says so).
    pub fn require_psk(&self) -> bool {
        self.require_psk
    }

    /// The blocklist.
    pub fn blocklist(&self) -> Blocklist {
        let mut blocklist = Blocklist::default();
        for entry in &self.blocked {
            // validated when loading
            if let Some(id) = &entry.certificate {
                blocklist.certificates.insert(parse_hash(id).unwrap());
            }
            if let Some(fingerprint) = &entry.key {
                blocklist.keys.insert(parse_hash(fingerprint).unwrap());
            }
        }
        blocklist
    }

    /// Blocklist entries whose `not_after` passed at `now` (Unix seconds):
    /// they could be removed.
    pub fn expired_blocks(&self, now: u64) -> impl Iterator<Item = &Blocked> {
        self.blocked.iter().filter(move |entry| {
            entry
                .not_after
                .as_ref()
                .is_some_and(|t| unix_time(t).is_ok_and(|t| t < now))
        })
    }

    /// The `[hosts]` sections of all networks, split into IP addresses and host names.
    pub fn hosts(&self) -> Hosts {
        let mut hosts = Hosts::default();
        for (&peer, entries) in self.all_networks().flat_map(|n| &n.hosts) {
            for entry in entries {
                match entry {
                    HostAddr::Ip(addr) => hosts.addrs.entry(peer).or_default().push(*addr),
                    HostAddr::Name(name) => hosts.names.entry(peer).or_default().push(name.clone()),
                    HostAddr::WebSocket(url) => {
                        hosts.websockets.insert(peer, url.clone());
                    }
                }
            }
        }
        hosts
    }

    fn host_entries(&self) -> impl Iterator<Item = &HostAddr> {
        self.all_networks().flat_map(|n| n.hosts.values().flatten())
    }

    /// Whether the node uses WebSocket connections: it accepts them, or
    /// may open them to URLs in `[hosts]`.
    pub fn uses_websocket(&self) -> bool {
        self.websocket_listen.is_some() || self.opens_websockets()
    }

    /// Whether the node may open WebSocket connections (through the `proxy`,
    /// if there's one).
    pub fn opens_websockets(&self) -> bool {
        let is_url = |e: &HostAddr| matches!(e, HostAddr::WebSocket(_));
        self.websocket != WebSocketMode::Never && self.host_entries().any(is_url)
    }

    /// The `proxy` setting as a URL, for the enrollment client (see
    /// `enroll::https::Proxy`).
    pub fn enrollment_proxy(&self) -> crate::enroll::https::Proxy {
        crate::enroll::https::Proxy::Configured(self.proxy.as_ref().map(|p| format!("http://{p}")))
    }

    /// Whether `[hosts]` (or the proxy) has host names, which need the DNS
    /// client.
    pub fn has_host_names(&self) -> bool {
        self.host_entries().chain(&self.proxy).any(|e| match e {
            HostAddr::Name(_) => true,
            HostAddr::WebSocket(url) => url.host.parse::<IpAddr>().is_err(),
            HostAddr::Ip(_) => false,
        })
    }

    /// The rules for the firewall.
    pub fn rules(&self) -> Rules {
        let convert = |rules: &[FirewallRule]| {
            rules
                .iter()
                .map(|r| Rule {
                    protocol: match r.proto {
                        Protocol::Any => firewall::Protocol::Any,
                        Protocol::Icmp => firewall::Protocol::Icmp,
                        Protocol::Tcp => firewall::Protocol::Tcp,
                        Protocol::Udp => firewall::Protocol::Udp,
                    },
                    port: r.port,
                    peers: match (&r.groups, &r.cidrs) {
                        (Some(groups), _) => Peers::Groups(groups.clone()),
                        (None, Some(cidrs)) => Peers::Cidrs(
                            // validated when loading
                            cidrs.iter().map(|c| c.parse().unwrap()).collect(),
                        ),
                        (None, None) => Peers::All,
                    },
                    // validated when loading
                    local: r
                        .local_cidrs
                        .as_ref()
                        .map(|c| c.iter().map(|c| c.parse().unwrap()).collect()),
                })
                .collect()
        };
        let mut inbound: Vec<Rule> = convert(&self.inbound);
        let icmp = Rule {
            protocol: firewall::Protocol::Icmp,
            port: None,
            peers: Peers::All,
            local: None,
        };
        let dns = [firewall::Protocol::Udp, firewall::Protocol::Tcp].map(|protocol| Rule {
            protocol,
            port: Some(53.into()),
            peers: Peers::All,
            local: None,
        });
        let implicit = (self.allow_icmp.then_some(icmp).into_iter())
            .chain(dns.into_iter().filter(|_| self.dns.serve.is_some()));
        for rule in implicit {
            // not twice, where a rule already says the same
            if !inbound.contains(&rule) {
                inbound.push(rule);
            }
        }
        Rules {
            inbound,
            outbound: convert(&self.outbound),
            reject_inbound: self.inbound_action == Action::Reject,
            reject_outbound: self.outbound_action == Action::Reject,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        controlplane::{
            cert::{Certificate, Tbs, TrustAnchor},
            sign::SigningKey,
        },
        enroll::{
            message::{Bundle, Network, SignedBundle},
            state::{self, Decisions},
        },
    };

    /// An enrollment where we're `address`, with `with` in its bundle: the
    /// CA may only sign for `scope`, if there is one, the server is
    /// 203.0.113.5, and `fd00::1` is a lighthouse in single networks.
    fn enrolled(
        address: &str,
        scope: Option<&str>,
        decisions: &Decisions,
        with: impl FnOnce(&mut Network),
    ) -> Enrolled {
        let (ca, key) = (SigningKey::generate(), SigningKey::generate());
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
            networks: scope.map(|s| vec![s.parse().unwrap()]),
        };
        let tbs = Tbs {
            name: "laptop".into(),
            addresses: vec![address.parse().unwrap()],
            groups: vec![],
            segments: vec![],
            hostnames: vec![],
            issued_at: 0,
            not_after: 2_000_000_000,
            public_key: key.public_key().clone(),
        };
        let mut network = Network {
            certificate: Certificate::issue(tbs, &ca),
            cas: vec![anchor],
            blocked: vec![],
            lighthouses: vec![],
            relays: vec![],
            hosts: vec![],
            dns_forward: vec![],
            routes: vec![],
            segments: vec![],
            poll_interval: 3600,
            machine: None,
            renew_after: 1_000_000_000,
        };
        with(&mut network);
        let bundle = Bundle {
            server: "https://203.0.113.5".into(),
            device: vec![1; 16],
            serial: 1,
            issued_at: 0,
            expires: 2_000_000_000,
            network: Some(network),
            notices: vec![],
        };
        Enrolled {
            dir: PathBuf::new(),
            bundle: SignedBundle::issue(bundle, &ca).unwrap(),
            key: crate::node::files::encode_key(crate::node::files::LABEL_PRIVATE_KEY, &key),
            new_key: None,
            decisions: decisions.clone(),
        }
    }

    /// The routes of a bundle (`with`) for `config`'s only network.
    fn offer(config: &mut Config, decisions: &Decisions, with: impl FnOnce(&mut Network)) {
        config.enrolled = Some(enrolled("fd00::7/64", None, decisions, with));
        config.add_bundle_routes(&[None]);
    }

    /// `config`, once it read the enrollments (by their directories).
    fn read(config: &str, enrollments: &[(&str, &Enrolled)], at: u64) -> io::Result<Config> {
        let mut config = Config::parse(config).unwrap();
        config.read_at = at;
        config.read_files(|path| {
            let dir = path.parent().unwrap().to_str().unwrap();
            let (_, e) = enrollments.iter().find(|(d, _)| *d == dir).unwrap();
            let text = match path.file_name().unwrap().to_str().unwrap() {
                state::BUNDLE => state::encode_bundle(&e.bundle).into(),
                state::KEY if !e.key.is_empty() => e.key.clone(),
                state::DECISIONS => e.decisions.text().into(),
                _ => return Err(io::ErrorKind::NotFound.into()),
            };
            Ok(text)
        })?;
        Ok(config)
    }

    const ENROLLED_TWICE: &str = "enrollment = \"home\"\nname = \"home\"\n\
        [[routes]]\nprefix = \"10.50.0.0/16\"\nvia = \"fd0a::1\"\n\
        [[networks]]\nname = \"work\"\nenrollment = \"work\"\nallow_icmp = false\n";

    /// Two enrollments: each network with its own part, and the routes and
    /// zones each once.
    #[test]
    fn several_enrollments() {
        use crate::{
            controlplane::status::RouteState::{Accepted, LeftOut},
            enroll::message::Route,
            node::resolver::zones,
        };
        let route = |prefix: &str, via: &str| Route {
            prefix: prefix.parse().unwrap(),
            via: via.parse().unwrap(),
            backups: vec![],
        };
        let zone = |zone: &str, server: &str| zones::Forward {
            zones: vec![zone.into()],
            servers: vec![server.parse().unwrap()],
            fallback: true,
        };
        let mut decisions = Decisions::default();
        for prefix in ["fd60::/64", "fd61::/64", "10.62.0.0/16", "fd0a::/72"] {
            decisions.decide_route(prefix.parse().unwrap(), true);
        }
        for zone in ["internal", "home.internal", "work.internal", "spy.internal"] {
            decisions.decide_zone(zone.parse().unwrap(), true);
        }
        let home = enrolled("fd0a::2/64", Some("fd0a::/64"), &decisions, |n| {
            n.routes = vec![route("fd60::/64", "fd0a::1")];
            n.dns_forward = vec![
                zone("internal", "fd0a::53"),
                zone("home.internal", "fd60::53"),
            ];
        });
        let with_work = |n: &mut Network| {
            n.routes = vec![
                route("fd60::/64", "fd0b::1"),
                route("fd61::/64", "fd0b::1"),
                // of the other network's: a gateway, and its addresses
                route("10.62.0.0/16", "fd0a::1"),
                route("fd0a::/72", "fd0b::1"),
            ];
            n.dns_forward = vec![
                zone("internal", "fd0b::53"),
                zone("work.internal", "fd61::53"),
                zone("spy.internal", "fd60::53"),
            ];
            n.lighthouses = vec!["fd0b::1".parse().unwrap()];
            // it has no say in where the other one's nodes are
            n.hosts = ["fd0b::1", "fd0a::1"]
                .map(|a| (a.parse().unwrap(), vec!["192.0.2.1:4242".into()]))
                .into();
        };
        let work = enrolled("fd0b::2/64", Some("fd0b::/64"), &decisions, with_work);
        let config = read(ENROLLED_TWICE, &[("home", &home), ("work", &work)], 1000).unwrap();
        assert!(config.aside.is_empty());
        let routes: Vec<_> = config.first_gateways();
        let routes: Vec<String> = routes.iter().map(|(p, v)| format!("{p} {v}")).collect();
        assert_eq!(
            routes,
            [
                "10.50.0.0/16 fd0a::1",
                "fd60::/64 fd0a::1",
                "fd61::/64 fd0b::1"
            ]
        );
        let second = &config.networks[0];
        let states: Vec<_> = second.offered_routes.iter().map(|r| r.state).collect();
        assert_eq!(states, [LeftOut, Accepted, LeftOut, LeftOut]);
        let reason = |i: usize| second.offered_routes[i].reason.clone().unwrap();
        assert_eq!(reason(0), "the network home routes it, too");
        assert_eq!(reason(2), "its gateway isn't in the network");
        assert_eq!(reason(3), "it's in the network home");
        let states: Vec<_> = second.offered_zones.iter().map(|z| z.state).collect();
        assert_eq!(states, [LeftOut, Accepted, LeftOut]);
        assert_eq!(second.offered_zones[0].taken_by.as_deref(), Some("home"));
        let reason = second.offered_zones[2].reason.as_deref().unwrap();
        assert!(reason.contains("behind a gateway in the network home"));
        assert_eq!(
            config.zones(),
            ["internal", "home.internal", "work.internal"]
        );
        let hosts: Vec<_> = second.hosts.keys().collect();
        assert_eq!(hosts, [&"fd0b::1".parse::<Ipv6Addr>().unwrap()]);
        super::super::load_networks(&config).unwrap();
        let names: Vec<_> = config.enrollments().map(|(n, _)| n.unwrap()).collect();
        assert_eq!(names, ["home", "work"]);

        // the user prefers the second one's zone
        decisions.prefer_zone("internal".parse().unwrap());
        let work = enrolled("fd0b::2/64", Some("fd0b::/64"), &decisions, with_work);
        let config = read(ENROLLED_TWICE, &[("home", &home), ("work", &work)], 1000).unwrap();
        assert_eq!(config.offered_zones[0].taken_by.as_deref(), Some("work"));
        assert_eq!(config.networks[0].offered_zones[0].state, Accepted);
        assert_eq!(config.dns.forward.len(), 1);
    }

    /// Networks we can't be in are left out, and the others work.
    #[test]
    fn enrollments_set_aside() {
        let none = Decisions::default();
        let make = |address: &str, scope: &str| enrolled(address, Some(scope), &none, |_| {});
        let home = make("fd0a::2/64", "fd0a::/64");
        let work = make("fd0b::2/64", "fd0b::/64");
        let removed = || {
            let ca = SigningKey::generate();
            let bundle = Bundle {
                network: None,
                ..work.bundle.bundle().clone()
            };
            Enrolled {
                dir: PathBuf::new(),
                bundle: SignedBundle::issue(bundle, &ca).unwrap(),
                key: Zeroizing::default(),
                new_key: None,
                decisions: Decisions::default(),
            }
        };
        let expired = |address: &str, scope: &str| {
            enrolled(address, Some(scope), &none, |n| {
                let ca = SigningKey::generate();
                let mut tbs = n.certificate.tbs().clone();
                tbs.not_after = 500;
                n.cas[0].public_key = ca.public_key().clone();
                n.certificate = Certificate::issue(tbs, &ca);
            })
        };
        let summary = |home: &Enrolled, work: &Enrolled| {
            let config = read(ENROLLED_TWICE, &[("home", home), ("work", work)], 1000)?;
            let names = config.all_networks().filter(|n| n.enrolled.is_some());
            let names: Vec<_> = names.filter_map(|n| n.name.clone()).collect();
            let aside = config.aside.iter();
            let aside: Vec<_> = aside
                .map(|a| (a.name.clone().unwrap(), a.reason.clone()))
                .collect();
            assert_eq!(config.enrollment_dirs().count(), 2);
            if !config.no_network {
                super::super::load_networks(&config).unwrap();
            }
            Ok::<_, io::Error>((names, aside, config))
        };
        // the second one is over: the first one goes on, alone
        let (names, aside, config) = summary(&home, &removed()).unwrap();
        assert_eq!(names, ["home"]);
        assert!(aside[0].0 == "work" && aside[0].1.contains("removed"));
        assert_eq!(config.enrollments().count(), 1);
        assert_eq!(config.routes.len(), 1);
        // the first one: the second takes its place, with its settings, and
        // our route through the first is left out
        let (names, aside, config) = summary(&removed(), &work).unwrap();
        assert_eq!((names, aside.len()), (vec!["work".to_string()], 1));
        assert!(!config.allow_icmp && config.networks.is_empty());
        assert!(config.routes.is_empty());
        // expired: its server is still asked
        let (names, aside, config) = summary(&expired("fd0a::2/64", "fd0a::/64"), &work).unwrap();
        assert_eq!(names, ["work"]);
        assert!(aside[0].1.contains("expired"), "{aside:?}");
        assert_eq!(config.enrollments().count(), 2);
        assert!(!super::super::must_wait(&config));
        // the same addresses: the first one wins
        let (names, aside, _) = summary(&home, &make("fd0a::3/64", "fd0a::/64")).unwrap();
        assert_eq!(names, ["home"]);
        assert!(aside[0].1.contains("in common"), "{aside:?}");
        // a CA that signs for anything can't be with others
        let anywhere = enrolled("fd0c::2/64", None, &none, |_| {});
        let (names, aside, _) = summary(&home, &anywhere).unwrap();
        assert_eq!(names, ["home"]);
        assert!(aside[0].1.contains("any address"), "{aside:?}");
        // none is left: the node waits, or it's over
        let (names, aside, config) =
            summary(&expired("fd0a::2/64", "fd0a::/64"), &removed()).unwrap();
        assert!(names.is_empty() && aside.len() == 2);
        assert!(config.no_network && super::super::must_wait(&config));
        assert_eq!(config.enrollments().count(), 1);
        let over = summary(&removed(), &removed()).err().unwrap();
        assert!(over.to_string().contains("all of its networks"), "{over}");
        // twice the same directory
        let twice = ENROLLED_TWICE.replace(
            "= \"work\"\nenrollment = \"work\"",
            "= \"work\"\nenrollment = \"home\"",
        );
        assert!(
            Config::parse(&twice)
                .unwrap_err()
                .contains("have the enrollment")
        );
    }

    const TWO_NETWORKS: &str = r#"
name = "home"
listen = "[::]:4242"
certificate = "home.crt"
key = "home.key"
ca = ["home-ca.crt"]
lighthouses = ["fd0a::1"]

[hosts]
"fd0a::1" = ["203.0.113.1:4242"]

[[inbound]]
proto = "tcp"
port = 22

[[networks]]
name = "work"
certificate = "work.crt"
key = "work.key"
ca = ["work-ca.crt"]
psk = "work.psk"
lighthouses = ["fd0b::1"]
am_relay = true
allow_icmp = false
hosts = { "fd0b::1" = ["wss://work.example.org/peerlark"] }

[[networks.inbound]]
proto = "tcp"
port = 443
groups = ["staff"]
local_cidrs = ["192.168.7.0/24"]
"#;

    #[test]
    fn several_networks() {
        let mut config = Config::parse(TWO_NETWORKS).unwrap();
        let work = &config.networks[0];
        assert_eq!(work.name.as_deref(), Some("work"));
        assert_eq!(work.lighthouses, ["fd0b::1".parse::<Ipv6Addr>().unwrap()]);
        // each its own rules: the first one's with pings
        assert_eq!(config.rules().inbound.len(), 2);
        assert_eq!(work.rules().inbound.len(), 1);
        // what the whole node has to know of them
        assert!(config.relays_anywhere());
        assert!(config.opens_websockets() && config.has_host_names());
        assert_eq!(config.hosts().addrs.len(), 1);
        assert_eq!(config.hosts().websockets.len(), 1);
        assert!(config.served().contains("192.168.7.1".parse().unwrap()));
        assert_eq!(config.sources().count(), 7);
        // everything is read, and forgotten again
        config
            .read_files(|p| Ok(Zeroizing::new(p.display().to_string())))
            .unwrap();
        let read = |c: &Config| {
            let read = c.sources().filter(|s| matches!(s, Source::Read { .. }));
            read.count()
        };
        assert_eq!(read(&config), 7);
        config.forget_files();
        assert_eq!(read(&config), 0);
        // an inline key is a secret, in whichever network
        assert!(!config.has_inline_secrets());
        let inline = TWO_NETWORKS.replace("\"work.key\"", "\"-----BEGIN KEY\"");
        assert!(Config::parse(&inline).unwrap().has_inline_secrets());
    }

    /// Each network has a TUN device, which can have a name.
    #[test]
    fn networks_name_their_devices() {
        let parse = |first: &str, second: &str| {
            let network = |name| {
                format!(
                    "name = \"{name}\"\ncertificate = \"{name}.crt\"\nkey = \"{name}.key\"\n\
                     ca = [\"{name}-ca.crt\"]\n"
                )
            };
            let (home, work) = (network("home"), network("work"));
            Config::parse(&format!("{first}\n{home}[[networks]]\n{second}\n{work}"))
        };
        let named = parse("tun_name = \"a0\"", "tun_name = \"b0\"").unwrap();
        assert_eq!(named.tun_name.as_deref(), Some("a0"));
        assert_eq!(named.networks[0].tun_name.as_deref(), Some("b0"));
        assert_eq!(parse("", "").unwrap().networks[0].tun_name, None);
        let e = parse("tun_name = \"a0\"", "tun_name = \"a0\"").unwrap_err();
        assert!(e.contains("two networks have the tun_name"), "{e}");
        assert!(parse("", "tun_name = \"-x\"").is_err());
    }

    #[test]
    fn networks_only_have_what_is_theirs() {
        let error = |from: &str, to: &str| {
            assert!(TWO_NETWORKS.contains(from));
            Config::parse(&TWO_NETWORKS.replacen(from, to, 1)).unwrap_err()
        };
        let work = "name = \"work\"\n";
        for setting in [
            "mtu = 1280",
            "listen = \"[::]:1\"",
            "suite = \"mlkem768-x25519\"",
        ] {
            let e = error(work, &format!("{work}{setting}\n"));
            assert!(e.contains("can't be in [[networks]]"), "{e}");
        }
        assert!(error(work, "").contains("needs a name"));
        assert!(error(work, "name = \"home\"\n").contains("have the name"));
        // checked like the first one, and it says which one is wrong
        let e = error("ca = [\"work-ca.crt\"]\n", "");
        assert!(e.starts_with("network work: nothing is trusted"), "{e}");
        let e = error("hosts = {", "report_interval = 9000000\nhosts = {");
        assert!(e.starts_with("network work: report_interval"), "{e}");
    }

    #[test]
    fn networks_have_zones() {
        let zones = |work: &str, top: &str| {
            Config::parse(&format!(
                "{TWO_NETWORKS}{work}\n[dns]\nresolver = true\n{top}"
            ))
        };
        let entry = |names: &str| format!("zones = [{names}]\nservers = [\"fd0b::53\"]\n");
        let work = format!(
            "[[networks.dns.forward]]\n{}",
            entry("\"internal\", \"corp\"")
        );
        // both can have the same one: which one's it is, the resolver says
        let top = format!("[[dns.forward]]\n{}", entry("\"lan\", \"internal\""));
        let config = zones(&work, &top).unwrap();
        assert_eq!(config.zones(), ["lan", "internal", "corp"]);
        assert_eq!(config.networks[0].dns.forward.len(), 1);
        // but not twice in one, nor without the resolver
        let twice = format!("{work}[[networks.dns.forward]]\n{}", entry("\"corp\""));
        let e = zones(&twice, "").unwrap_err();
        assert!(e.contains("network work: zone corp is listed twice"), "{e}");
        let e = Config::parse(&format!("{TWO_NETWORKS}{work}")).unwrap_err();
        assert!(e.contains("resolver = true"), "{e}");
        // the limits are for all together
        let many: Vec<String> = (0..40).map(|i| format!("\"z{i}.internal\"")).collect();
        let many = entry(&many.join(", "));
        let top = format!("[[dns.forward]]\n{many}");
        let e = zones(&format!("[[networks.dns.forward]]\n{many}"), &top).unwrap_err();
        assert!(e.contains("in all networks together"), "{e}");
        // the rest of [dns] is the whole node's
        let e = zones("[networks.dns]\nresolver = true\n", "").unwrap_err();
        assert!(e.contains("only [[networks.dns.forward]]"), "{e}");
    }

    /// Each network can have names of its own, if we're a lighthouse there.
    #[test]
    fn serving_dns_in_networks() {
        let serve = "[networks.dns.serve]\nzone = \"internal\"\n";
        let lighthouse =
            TWO_NETWORKS.replace("lighthouses = [\"fd0b::1\"]", "am_lighthouse = true");
        let config = Config::parse(&(lighthouse + serve));
        let config = config.unwrap();
        assert!(config.serves_dns() && config.dns.serve.is_none());
        // the port is open in that network only
        let opens = |c: &Config| {
            let rules = c.rules().inbound;
            rules.iter().any(|r| r.port == Some(53.into()))
        };
        assert!(opens(&config.networks[0]) && !opens(&config));
        // its thread is there from the start, or not at all
        let without = Config::parse(TWO_NETWORKS).unwrap();
        assert!(!without.serves_dns());
        assert!(!config.comes_by_reload(&without) && config.comes_by_reload(&config));
        let e = Config::parse(&format!("{TWO_NETWORKS}{serve}")).unwrap_err();
        assert!(
            e.contains("network work: [dns.serve] is for lighthouses"),
            "{e}"
        );
    }

    const EXAMPLE: &str = r#"
listen = "[::]:4242"
certificate = "/etc/weft/host.crt"
key = "/etc/weft/host.key"
ca = ["/etc/weft/ca.crt"]
tun_name = "weft0"
mtu = 1420
lighthouses = ["fd00::1"]
am_lighthouse = false
advertise = ["203.0.113.5:4242"]
relays = ["fd00::1"]
inbound_action = "reject"
threads = 4
log_level = "debug"
dns_servers = ["192.0.2.53", "[2001:db8::53]:5353"]
udp_sockets = 1
tun_queues = 1

[hosts]
"fd00::1" = ["203.0.113.10:4242"]
"fd00::2" = ["198.51.100.7:4242", "[2001:db8::7]:4242"]
"fd00::3" = ["weft.example.org:4242"]

[[inbound]]
proto = "tcp"
port = 22
groups = ["admins"]

[[inbound]]
proto = "udp"
port = 53
cidrs = ["fd00::/120"]

# from all peers
[[inbound]]
proto = "icmp"

# once there's an outbound rule, everything else is denied outbound
[[outbound]]
proto = "tcp"
port = 5432
groups = ["databases"]
"#;

    /// Without `listen`, any free port, but not for those whose port others
    /// have to know.
    #[test]
    fn listens_on_any_port_unless_others_need_it() {
        let base = "certificate = \"a.crt\"\nkey = \"a.key\"\nca = [\"ca.crt\"]\n";
        let config = Config::parse(base).unwrap();
        assert_eq!(config.listen, "[::]:0".parse().unwrap());
        for role in ["am_lighthouse", "am_relay"] {
            for listen in ["", "listen = \"[::]:0\"\n"] {
                let e = Config::parse(&format!("{base}{listen}{role} = true\n")).unwrap_err();
                assert!(e.contains("needs a port"), "{e}");
            }
            let listen = "listen = \"[::]:4242\"\n";
            Config::parse(&format!("{base}{listen}{role} = true\n")).unwrap();
        }
    }

    #[test]
    fn host_addresses() {
        let ok = |text: &str| HostAddr::parse(text).unwrap();
        assert_eq!(
            ok("192.0.2.1:4242"),
            HostAddr::Ip("192.0.2.1:4242".parse().unwrap())
        );
        assert_eq!(
            ok("[2001:db8::1]:4242"),
            HostAddr::Ip("[2001:db8::1]:4242".parse().unwrap())
        );
        assert_eq!(
            ok("Weft.Example.org:4242"),
            HostAddr::Name(("weft.example.org".into(), 4242))
        );
        assert_eq!(ok("localhost:1"), HostAddr::Name(("localhost".into(), 1)));
        assert_eq!(
            ok("wss://Relay.Example.org/weft"),
            HostAddr::WebSocket(
                crate::weft_enroll::host::WsUrl::parse("wss://relay.example.org/weft").unwrap()
            )
        );
        assert!(HostAddr::parse("wss://relay example/").is_err());
        assert!(HostAddr::parse_udp("wss://relay.example.org/").is_err());
        for bad in [
            "weft.example.org",
            "weft.example.org:",
            "weft.example.org:0",
            "weft.example.org:70000",
            "2001:db8::1:4242",
            "192.0.2.300:4242",
            "192.0.2.1",
            "we ft:4242",
            ":4242",
        ] {
            assert!(HostAddr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_the_documented_example() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!(c.listen, "[::]:4242".parse().unwrap());
        assert_eq!(c.ca, [Source::File(PathBuf::from("/etc/weft/ca.crt"))]);
        assert_eq!(c.threads, 4);
        assert_eq!(c.log_level, log::LevelFilter::Debug);
        assert_eq!(
            c.dns_servers,
            [
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:5353".parse().unwrap()
            ]
        );
        assert_eq!(c.lighthouses, ["fd00::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(c.advertise, ["203.0.113.5:4242".parse().unwrap()]);
        assert_eq!(c.hosts[&"fd00::2".parse().unwrap()].len(), 2);
        assert_eq!(
            c.hosts[&"fd00::3".parse().unwrap()],
            [HostAddr::Name(("weft.example.org".into(), 4242))]
        );
        assert!(c.has_host_names());
        let hosts = c.hosts();
        assert_eq!(hosts.addrs.len(), 2);
        assert_eq!(hosts.names.len(), 1);
        assert_eq!(
            c.inbound[0],
            FirewallRule {
                proto: Protocol::Tcp,
                port: Some(22.into()),
                groups: Some(vec!["admins".into()]),
                cidrs: None,
                local_cidrs: None,
            }
        );
        let rules = c.rules().inbound;
        assert_eq!(rules[0].peers, Peers::Groups(vec!["admins".into()]));
        assert_eq!(
            rules[1].peers,
            Peers::Cidrs(vec!["fd00::/120".parse().unwrap()])
        );
        let Rules {
            inbound, outbound, ..
        } = c.rules();
        assert_eq!(inbound[2].peers, Peers::All);
        assert_eq!(inbound[2].port, None);
        assert_eq!(outbound[0].port, Some(5432.into()));
        assert_eq!(
            (c.inbound_action, c.outbound_action),
            (Action::Reject, Action::Reject)
        );
        assert!(c.rules().reject_inbound && c.rules().reject_outbound);
    }

    #[test]
    fn local_cidrs() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]

[[inbound]]
proto = "tcp"
port = 443
local_cidrs = ["192.168.1.0/24"]
"#,
        )
        .unwrap();
        let rules = c.rules().inbound;
        assert_eq!(
            rules[0].local,
            Some(vec!["192.168.1.0/24".parse().unwrap()])
        );
        assert!(
            Config::parse(&EXAMPLE.replace("cidrs = [\"fd00::/120\"]", "local_cidrs = [\"x\"]"))
                .is_err()
        );
    }

    #[test]
    fn icmp_and_reject_by_default() {
        let base = r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
"#;
        let icmp = Rule {
            protocol: firewall::Protocol::Icmp,
            port: None,
            peers: Peers::All,
            local: None,
        };
        let rules = Config::parse(base).unwrap().rules();
        assert_eq!(rules.inbound, vec![icmp.clone()]);
        assert!(rules.reject_inbound && rules.reject_outbound);
        let off = Config::parse(&format!(
            "{base}allow_icmp = false\ninbound_action = \"drop\"\n"
        ))
        .unwrap()
        .rules();
        assert!(off.inbound.is_empty() && !off.reject_inbound);
        // after the configured rules, and not twice
        let tcp = format!("{base}[[inbound]]\nproto = \"tcp\"\n");
        let rules = Config::parse(&tcp).unwrap().rules().inbound;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1], icmp);
        let same = format!("{base}[[inbound]]\nproto = \"icmp\"\n");
        assert_eq!(Config::parse(&same).unwrap().rules().inbound, vec![icmp]);
    }

    #[test]
    fn serving_dns() {
        let config = |text: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{text}"
            ))
        };
        let serve = |zone: &str| format!("am_lighthouse = true\n[dns.serve]\nzone = \"{zone}\"\n");
        // it opens port 53 to every peer, after the other rules
        let rules = config(&serve("internal")).unwrap().rules().inbound;
        let opened: Vec<_> = rules.iter().map(|r| (r.protocol, r.port)).collect();
        assert_eq!(
            opened,
            [
                (firewall::Protocol::Icmp, None),
                (firewall::Protocol::Udp, Some(53.into())),
                (firewall::Protocol::Tcp, Some(53.into())),
            ]
        );
        assert!(
            rules
                .iter()
                .all(|r| r.peers == Peers::All && r.local.is_none())
        );
        assert!(config(&serve("weft.example.org")).is_ok());
        for bad in ["", ".", "Internal", "internal."] {
            assert!(config(&serve(bad)).is_err(), "{bad}");
        }
        assert!(config("[dns.serve]\nzone = \"internal\"\n").is_err());
        assert!(config("am_lighthouse = true\n[dns.serve]\n").is_err());
    }

    #[test]
    fn peers_by_ipv4_addresses() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
lighthouses = ["10.42.0.1"]
relays = ["10.42.0.5", "fd00::6"]

[hosts]
"10.42.0.1" = ["198.51.100.1:4242"]
"#,
        )
        .unwrap();
        let mapped = |s: &str| format!("::ffff:{s}").parse::<Ipv6Addr>().unwrap();
        assert_eq!(c.lighthouses, [mapped("10.42.0.1")]);
        assert_eq!(c.relays, [mapped("10.42.0.5"), "fd00::6".parse().unwrap()]);
        assert!(c.hosts.contains_key(&mapped("10.42.0.1")));
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]
"#,
        )
        .unwrap();
        assert_eq!(
            (c.mtu, c.threads, c.udp_sockets, c.tun_queues),
            (1420, 1, 1, 1)
        );
        assert!(c.hosts.is_empty() && c.inbound.is_empty() && !c.am_lighthouse);
        assert_eq!(c.log_level, log::LevelFilter::Info);
        assert_eq!(c.suite, Suite::MlKem1024P384);
        assert_eq!(c.accepted_suites, Suite::ALL);
        // memory is locked and the sandbox entered unless explicitly turned off
        assert!(c.lock_memory && c.sandbox == Sandbox::On);
    }

    #[test]
    fn sandbox_values() {
        let parse = |value: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nsandbox = {value}\n"
            ))
            .map(|c| c.sandbox)
        };
        assert_eq!(parse("true").unwrap(), Sandbox::On);
        assert_eq!(parse("false").unwrap(), Sandbox::Off);
        assert_eq!(parse("\"log\"").unwrap(), Sandbox::Log);
        for bad in ["\"kill\"", "1"] {
            let e = parse(bad).unwrap_err();
            assert!(e.contains("true, false or \"log\""), "{e}");
        }
    }

    #[test]
    fn websocket_settings() {
        let parse = |extra: &str, hosts: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nlighthouses = [\"fd00::1\"]\n{extra}\n\
                 [hosts]\n\"fd00::1\" = [\"203.0.113.10:4242\"{hosts}]\n"
            ))
        };
        let c = parse("", ", \"wss://lh.example.org/weft\"").unwrap();
        assert_eq!(c.websocket, WebSocketMode::Auto);
        assert_eq!(c.proxy, None);
        assert!(c.has_host_names());
        let url = &c.hosts().websockets[&"fd00::1".parse::<Ipv6Addr>().unwrap()];
        assert_eq!(url.to_string(), "wss://lh.example.org/weft");
        assert!(c.opens_websockets());
        assert!(c.uses_websocket());
        // nothing to connect to, or never
        assert!(!parse("", "").unwrap().uses_websocket());
        let c = parse("websocket = \"never\"", ", \"wss://lh.example.org/weft\"").unwrap();
        assert!(!c.opens_websockets() && !c.uses_websocket());
        // through the proxy only
        let c = parse(
            "proxy = \"http://proxy.example.org:3128/\"",
            ", \"ws://lh.example.org:8080/\"",
        )
        .unwrap();
        assert!(c.opens_websockets());
        // an address needs no DNS
        assert!(
            !parse("", ", \"wss://203.0.113.10/weft\"")
                .unwrap()
                .has_host_names()
        );
        let e = parse("", ", \"wss://a.example.org/\", \"wss://b.example.org/\"").unwrap_err();
        assert!(e.contains("more than one WebSocket URL"), "{e}");

        let c = parse(
            "websocket = \"always\"\nproxy = \"http://proxy.example.org:3128/\"",
            "",
        )
        .unwrap();
        assert_eq!(c.websocket, WebSocketMode::Always);
        assert_eq!(
            c.proxy,
            Some(HostAddr::Name(("proxy.example.org".into(), 3128)))
        );
        assert!(c.has_host_names());
        let c = parse("proxy = \"http://192.0.2.8:8080\"", "").unwrap();
        assert_eq!(
            c.proxy,
            Some(HostAddr::Ip("192.0.2.8:8080".parse().unwrap()))
        );
        for bad in [
            "proxy.example.org:3128",
            "http://proxy.example.org",
            "https://p:1",
        ] {
            let e = parse(&format!("proxy = \"{bad}\""), "").unwrap_err();
            assert!(e.contains("proxy:"), "{e}");
        }

        let listen = "websocket_listen = \"127.0.0.1:8080\"\nwebsocket_path = \"/weft\"";
        let e = parse(listen, "").unwrap_err();
        assert!(e.contains("for lighthouses and relays"), "{e}");
        if cfg!(all(
            unix,
            not(any(target_os = "android", target_os = "ios"))
        )) {
            let c = parse(&format!("am_relay = true\n{listen}"), "").unwrap();
            assert_eq!(c.websocket_path, "/weft");
        }
        let e = parse("websocket_path = \"weft\"", "").unwrap_err();
        assert!(e.contains("must start with /"), "{e}");
    }

    #[test]
    fn report_intervals() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\nlighthouses = [\"fd00::1\"]\n{extra}\n\
                 [hosts]\n\"fd00::1\" = [\"203.0.113.10:4242\"]\n"
            ))
        };
        assert_eq!(parse("").unwrap().report_interval, 10);
        assert_eq!(parse("report_interval = 0").unwrap().report_interval, 0);
        assert_eq!(parse("report_interval = 600").unwrap().report_interval, 600);
        let e = parse("report_interval = 601").unwrap_err();
        assert!(e.contains("at most 600"), "{e}");
        // what only Reports tell the lighthouses
        for extra in [
            "relays = [\"fd00::5\"]",
            "advertise = [\"203.0.113.5:4242\"]",
        ] {
            assert!(parse(extra).is_ok());
            let e = parse(&format!("report_interval = 0\n{extra}")).unwrap_err();
            assert!(e.contains("report_interval other than 0"), "{e}");
        }
        assert!(parse("am_relay = true").is_ok());
        let e = parse("am_relay = true\nrelays = [\"fd00::5\"]").unwrap_err();
        assert!(e.contains("can't have relays"), "{e}");
    }

    #[test]
    fn tun_names_that_no_system_takes_are_refused() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}\n"
            ))
        };
        parse("tun_name = \"weft0\"").unwrap();
        parse("tun_name = \"Peerlark VPN\"").unwrap();
        for name in ["", "-weft", "a/b", "a\\\\b", "a\\nb"] {
            let e = parse(&format!("tun_name = \"{name}\"")).unwrap_err();
            assert!(e.contains("is not a device's name"), "{e}");
        }
    }

    #[test]
    fn routes_have_one_or_more_gateways() {
        let parse = |via: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[routes]]\nprefix = \"10.1.0.0/16\"\n{via}\n"
            ))
        };
        let via = |text: &str| -> Vec<String> {
            let config = parse(text).unwrap();
            let routes = config.routes[0].via.iter();
            routes.map(|v| v.to_canonical().to_string()).collect()
        };
        assert_eq!(via("via = \"fd00::5\""), ["fd00::5"]);
        assert_eq!(
            via("via = [\"fd00::5\", \"10.42.0.6\"]"),
            ["fd00::5", "10.42.0.6"]
        );
        for bad in [
            "",
            "via = []",
            "via = \"x\"",
            "via = [\"fd00::5\", \"fd00::5\"]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bundle_routes() {
        use crate::{
            controlplane::status::RouteState,
            enroll::{message::Route, state::Decisions},
        };
        let mut config = Config::parse(
            "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\"]\n[[routes]]\nprefix = \"10.1.0.0/16\"\nvia = \"fd00::9\"\n",
        )
        .unwrap();
        let via: Ipv6Addr = "fd00::1".parse().unwrap();
        let route = |prefix: &str| Route {
            prefix: prefix.parse().unwrap(),
            via,
            backups: vec!["fd00::2".parse().unwrap()],
        };
        let bundle = [
            route("10.77.0.0/16"),
            route("10.78.0.0/16"),
            route("8.8.8.0/24"),
            // the configuration's own wins
            route("10.1.0.0/16"),
            route("0.0.0.0/0"),
        ];
        let mut decisions = Decisions::default();
        decisions.decide_route("10.78.0.0/16".parse().unwrap(), false);
        decisions.decide_route("10.77.0.0/16".parse().unwrap(), false);
        decisions.decide_route("10.77.0.0/16".parse().unwrap(), true);
        decisions.decide_route("8.8.8.0/24".parse().unwrap(), true);
        decisions.decide_route("10.1.0.0/16".parse().unwrap(), true);
        decisions.decide_route("0.0.0.0/0".parse().unwrap(), true);
        offer(&mut config, &decisions, |n| n.routes = bundle.to_vec());
        let used: Vec<String> = config.routes.iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(
            used,
            ["10.1.0.0/16", "10.77.0.0/16", "8.8.8.0/24", "0.0.0.0/0"]
        );
        assert_eq!(config.routes[1].via, [via, "fd00::2".parse().unwrap()]);
        assert_eq!(config.offered_routes[0].through(), "fd00::1, then fd00::2");
        let states: Vec<(RouteState, bool)> = config
            .offered_routes
            .iter()
            .map(|r| (r.state, r.public))
            .collect();
        assert_eq!(
            states,
            [
                (RouteState::Accepted, false),
                (RouteState::Rejected, false),
                (RouteState::Accepted, true),
                (RouteState::LeftOut, false),
                (RouteState::Accepted, true),
            ]
        );
        // where the system can't have it
        config.routes.truncate(1);
        config.no_default_route = Some("not here".into());
        offer(&mut config, &decisions, |n| n.routes = bundle.to_vec());
        assert!(config.routes.iter().all(|r| r.prefix.len() > 0));
        assert_eq!(config.offered_routes[4].state, RouteState::LeftOut);
        assert_eq!(config.offered_routes[4].reason.as_deref(), Some("not here"));
        // nor in the configuration itself
        config.routes[0].prefix = "::/0".parse().unwrap();
        let refused = config.read_files(|_| unreachable!()).unwrap_err();
        assert_eq!(refused.to_string(), "[[routes]] can't have ::/0: not here");
        // nothing decided: nothing used
        let mut config = Config::parse(
            "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\"]\n",
        )
        .unwrap();
        offer(&mut config, &Decisions::default(), |n| {
            n.routes = bundle[..1].to_vec();
        });
        assert!(config.routes.is_empty());
        assert_eq!(config.offered_routes[0].state, RouteState::Undecided);
    }

    #[test]
    fn bundle_segments() {
        use crate::{
            controlplane::status::RouteState::{self, *},
            enroll::{segments::Segment, state::Decisions},
        };
        let segment = |name: &str, forward: &[&str]| Segment {
            name: name.into(),
            forward: forward.iter().map(|f| f.parse().unwrap()).collect(),
        };
        let bundle = [
            segment("friends", &["224.0.0.167:53317", "224.0.0.251:5353"]),
            segment("tv", &["224.0.0.167:53317", "10.42.0.255", "192.0.2.1"]),
            segment("own", &["224.0.0.167:53317"]),
        ];
        let addresses = ["10.42.0.7/24".parse().unwrap()];
        let read = |decisions: &Decisions| {
            let mut config = Config::parse(&format!(
                "{EXAMPLE}\n[segments.own]\nforward = [\"224.0.0.1\"]\n"
            ))
            .unwrap();
            config.add_bundle_segments(&bundle, decisions, &addresses);
            let states: Vec<RouteState> = config.offered_segments.iter().map(|s| s.state).collect();
            let segments = config.segments();
            // accepting opens the firewall, the configuration doesn't
            assert!(segments.iter().all(|s| s.open == (s.name != "own")));
            let used: Vec<String> = segments
                .iter()
                .flat_map(|s| s.forward.iter().map(move |f| format!("{}={f}", s.name)))
                .collect();
            (states, used)
        };
        // nothing without a decision, but on a machine
        let mut decisions = Decisions::default();
        assert_eq!(
            read(&decisions),
            (
                vec![Undecided, Undecided, Undecided, Undecided, LeftOut, LeftOut],
                vec!["own=224.0.0.1".to_string()]
            )
        );
        // by segment and destination
        decisions.decide_carried("friends=224.0.0.167:53317".parse().unwrap(), true);
        decisions.decide_carried("tv=10.42.0.255".parse().unwrap(), false);
        decisions.decide_carried("own=224.0.0.167:53317".parse().unwrap(), true);
        let (states, used) = read(&decisions);
        assert_eq!(
            states,
            [Accepted, Undecided, Undecided, Rejected, LeftOut, LeftOut]
        );
        assert_eq!(used, ["friends=224.0.0.167:53317", "own=224.0.0.1"]);
        decisions.machine = true;
        let (states, used) = read(&decisions);
        assert_eq!(
            states,
            [Accepted, Accepted, Accepted, Rejected, LeftOut, LeftOut]
        );
        assert_eq!(used.len(), 4);
    }

    /// A machine takes the server's rules and routes; any other device
    /// doesn't, whatever the server sends.
    #[test]
    fn machines_take_rules_and_routes() {
        use crate::{
            controlplane::status::RouteState,
            enroll::{
                message::{Machine, Proto, Route, Rule},
                state::Decisions,
            },
        };
        let parse = |more: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{more}[[inbound]]\nproto = \"icmp\"\n"
            ))
            .unwrap()
        };
        let rule = |ports: Option<(u16, u16)>, groups: &[&str], local: &[&str]| Rule {
            proto: if ports.is_none() {
                Proto::Any
            } else {
                Proto::Tcp
            },
            ports,
            groups: groups.iter().map(|g| g.to_string()).collect(),
            cidrs: vec![],
            local_cidrs: local.iter().map(|p| p.parse().unwrap()).collect(),
        };
        let machine = Machine {
            inbound: vec![
                rule(Some((22, 22)), &["admins"], &[]),
                rule(None, &[], &["192.168.1.0/24"]),
            ],
            left_out: 0,
        };
        let mut config = parse("");
        config.add_bundle_rules(Some(&machine), &Decisions::default());
        assert_eq!(config.inbound.len(), 1);
        assert!(!config.machine && !config.uses_gateway_proxy());

        config.add_bundle_rules(Some(&machine), &Decisions::machine());
        // besides our own
        assert_eq!(config.inbound.len(), 3);
        assert_eq!(
            config.inbound[1].groups.as_deref(),
            Some(&["admins".to_string()][..])
        );
        assert_eq!(config.inbound[1].port, Some(22.into()));
        assert_eq!(config.inbound[2].groups, None);
        assert!(
            config
                .rules()
                .served()
                .contains("192.168.1.7".parse().unwrap())
        );
        assert_eq!(config.uses_gateway_proxy(), cfg!(target_os = "linux"));
        // unless the configuration says otherwise
        let mut own = parse("gateway_proxy = false\n");
        own.add_bundle_rules(Some(&machine), &Decisions::machine());
        assert!(!own.uses_gateway_proxy());

        let via: Ipv6Addr = "fd00::1".parse().unwrap();
        let route = |prefix: &str| Route {
            prefix: prefix.parse().unwrap(),
            via,
            backups: Vec::new(),
        };
        let routes = [
            route("10.77.0.0/16"),
            route("10.78.0.0/16"),
            route("203.0.113.0/24"),
            route("198.51.100.0/24"),
            route("0.0.0.0/0"),
        ];
        let mut decisions = Decisions::machine();
        decisions.decide_route("10.78.0.0/16".parse().unwrap(), false);
        // the server is in one of them (see `offer`)
        offer(&mut config, &decisions, |n| n.routes = routes.to_vec());
        let states: Vec<RouteState> = config.offered_routes.iter().map(|r| r.state).collect();
        let cut_off = match cfg!(any(target_os = "android", target_os = "ios")) {
            true => RouteState::Accepted,
            false => RouteState::LeftOut,
        };
        assert_eq!(
            states,
            [
                RouteState::Accepted,
                RouteState::Rejected,
                cut_off,
                RouteState::Accepted,
                // only once someone decided
                cut_off,
            ]
        );
        assert!(config.device_routes(|_| true).iter().all(|r| r.yields));
        // decided here: used, and before others
        decisions.decide_route("0.0.0.0/0".parse().unwrap(), true);
        decisions.decide_route("203.0.113.0/24".parse().unwrap(), true);
        config.routes.clear();
        offer(&mut config, &decisions, |n| n.routes = routes.to_vec());
        assert_eq!(config.offered_routes[2].state, RouteState::Accepted);
        assert_eq!(config.offered_routes[4].state, RouteState::Accepted);
        let route = &config.device_routes(|_| true)[1];
        assert_eq!(
            (route.prefix.to_string().as_str(), route.yields),
            ("203.0.113.0/24", false)
        );
    }

    #[test]
    fn bundle_zones() {
        use crate::{
            controlplane::status::RouteState::{self, Accepted, LeftOut, Rejected, Undecided},
            enroll::state::Decisions,
            node::resolver::zones::{Forward, MAX_ZONES},
        };
        let forward = |zones: &[&str], servers: &[&str]| Forward {
            zones: zones.iter().map(|z| z.to_string()).collect(),
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            fallback: true,
        };
        let base = |dns: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{dns}"
            ))
            .unwrap()
        };
        let accepting = |zones: &[&str]| {
            let mut decisions = Decisions::default();
            for zone in zones {
                decisions.decide_zone(zone.parse().unwrap(), true);
            }
            decisions
        };
        let states = |config: &Config| -> Vec<RouteState> {
            config.offered_zones.iter().map(|z| z.state).collect()
        };
        let used = |config: &Config| -> Vec<Vec<String>> {
            config.dns.forward.iter().map(|f| f.zones.clone()).collect()
        };
        let ours = "fd42::2/64";
        let zones_with = |config: &mut Config, forwards: &[Forward], decisions: &_, ours: &str| {
            let with = |n: &mut Network| n.dns_forward = forwards.to_vec();
            config.enrolled = Some(enrolled(ours, None, decisions, with));
            config.add_bundle_zones().unwrap();
        };
        let bundle = [
            forward(&["internal", "lab"], &["fd42::53"]),
            // not usable here: our own address
            forward(&["own"], &["fd42::2"]),
            forward(&["example.org"], &["192.0.2.53"]),
        ];
        let all = accepting(&["internal", "lab", "own", "example.org"]);
        // the profile's own zones win
        let mut config = base(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"lab\"]\nservers = [\"192.0.2.1\"]\n",
        );
        zones_with(&mut config, &bundle, &all, ours);
        assert_eq!(used(&config), [["lab"], ["internal"], ["example.org"]]);
        assert_eq!(states(&config), [Accepted, LeftOut, LeftOut, Accepted]);
        let reason = |i: usize| config.offered_zones[i].reason.as_deref().unwrap();
        assert!(reason(1).contains("the configuration has it"));
        assert!(reason(2).contains("our own address"));
        let public: Vec<bool> = config.offered_zones.iter().map(|z| z.public).collect();
        assert_eq!(public, [false, true, true, true]);
        // not decided on: not used, and the resolver stays off
        let mut config = base("");
        zones_with(&mut config, &bundle, &Decisions::default(), ours);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [Undecided, Undecided, LeftOut, Undecided]);
        // one of an entry's zones: only that one, which turns it on
        let mut decisions = accepting(&["internal"]);
        decisions.decide_zone("lab".parse().unwrap(), false);
        let mut config = base("");
        zones_with(&mut config, &bundle, &decisions, ours);
        assert_eq!(used(&config), [["internal"]]);
        assert_eq!(config.dns.forward[0].servers, bundle[0].servers);
        assert!(config.dns.resolver);
        assert_eq!(states(&config), [Accepted, Rejected, LeftOut, Undecided]);
        // a machine: all but those rejected
        let mut decisions = Decisions::machine();
        decisions.decide_zone("lab".parse().unwrap(), false);
        let mut config = base("");
        zones_with(&mut config, &bundle, &decisions, ours);
        assert_eq!(states(&config), [Accepted, Rejected, LeftOut, Accepted]);
        // where the resolver doesn't run, or can't: nothing
        let mut config = base("");
        config.no_resolver = Some("no DNS".into());
        zones_with(&mut config, &bundle, &all, ours);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [LeftOut; 4]);
        let mut config = base("");
        let covering = "100.100.0.2/16";
        zones_with(&mut config, &bundle, &all, covering);
        assert!(config.dns.forward.is_empty() && !config.dns.resolver);
        assert_eq!(states(&config), [LeftOut; 4]);
        // another network of ours has one: it keeps it, until the user
        // accepts this one knowing that
        let with_work = || {
            let mut config = base("[dns]\nresolver = true\n");
            let mut work = base("");
            work.name = Some("work".into());
            work.enrolled = Some(enrolled("fd0b::2/64", None, &Decisions::default(), |_| {}));
            work.dns.forward = vec![forward(&["internal"], &["fd0b::53"])];
            config.networks = vec![work];
            config
        };
        let mut decisions = accepting(&["internal", "lab"]);
        let mut config = with_work();
        zones_with(&mut config, &bundle, &decisions, ours);
        assert_eq!(states(&config), [LeftOut, Accepted, LeftOut, Undecided]);
        let taken = &config.offered_zones[0];
        assert_eq!(taken.reason.as_deref(), Some("the network work has it"));
        assert_eq!(taken.taken_by.as_deref(), Some("work"));
        assert_eq!(config.zones(), ["lab", "internal"]);
        decisions.prefer_zone("internal".parse().unwrap());
        let mut config = with_work();
        zones_with(&mut config, &bundle, &decisions, ours);
        assert_eq!(states(&config), [Accepted, Accepted, LeftOut, Undecided]);
        assert_eq!(config.offered_zones[0].taken_by, None);
        assert_eq!(config.zones(), ["internal", "lab"]);
        decisions.decide_zone("internal".parse().unwrap(), false);
        let mut config = with_work();
        zones_with(&mut config, &bundle, &decisions, ours);
        assert_eq!(states(&config), [Rejected, Accepted, LeftOut, Undecided]);
        // no more than fit, with the configuration's own
        let names: Vec<String> = (0..MAX_ZONES).map(|i| format!("z{i}.internal")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut config = base(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"lab\"]\nservers = [\"192.0.2.1\"]\n",
        );
        zones_with(
            &mut config,
            &[forward(&names, &["fd42::53"])],
            &accepting(&names),
            ours,
        );
        assert_eq!(config.dns.forward[1].zones.len(), MAX_ZONES - 1);
        assert_eq!(states(&config).last(), Some(&LeftOut));
    }

    #[test]
    fn split_dns() {
        let parse = |dns: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{dns}"
            ))
        };
        let config = parse(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"internal\"]\n\
             servers = [\"fd42::53\", \"192.0.2.53\"]\n\
             [[dns.forward]]\nzones = [\"corp.example.com\"]\nservers = [\"10.0.0.53\"]\n\
             fallback = false\n",
        )
        .unwrap();
        let forward = &config.dns.forward;
        assert_eq!(forward.len(), 2);
        assert_eq!(
            forward[0].servers[1],
            "192.0.2.53".parse::<std::net::IpAddr>().unwrap()
        );
        assert!(forward[0].fallback && !forward[1].fallback);
        let forward = "[[dns.forward]]\nzones = [\"internal\"]\nservers = [\"fd42::53\"]\n";
        let e = parse(&format!("[dns]\n{forward}")).unwrap_err();
        assert!(e.contains("resolver = true"), "{e}");
        let e =
            parse("[dns]\nresolver = true\n[[dns.forward]]\nzones = [\"x\"]\nservers = [\"x\"]\n")
                .unwrap_err();
        assert!(e.contains("not an IP address"), "{e}");
        let e = parse(
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = [\".\"]\nservers = [\"::1\"]\n",
        )
        .unwrap_err();
        assert!(e.contains("not a zone name"), "{e}");
    }

    #[test]
    fn firewall_prefixes() {
        let parse = |cidr: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[inbound]]\nproto = \"any\"\ncidrs = [\"{cidr}\"]"
            ))
        };
        assert!(parse("fd00::/120").is_ok());
        assert!(parse("10.0.0.0/8").is_ok());
        assert!(parse("fd00::/129").is_err());
        assert!(parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn suites_by_name() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        let c =
            parse("suite = \"efrodo976-p384\"\naccepted_suites = [\"efrodo976-p384\"]").unwrap();
        assert_eq!(c.suite, Suite::EFrodo976P384);
        assert_eq!(c.accepted_suites, [Suite::EFrodo976P384]);
        let err = parse("suite = \"efrodo976\"").unwrap_err();
        assert!(
            err.contains("mlkem768-x25519"),
            "lists the known suites: {err}"
        );
        assert!(parse("suite = 1").is_err());
        assert!(parse("accepted_suites = [\"mlkem768-x25519\", \"x\"]").is_err());
        assert!(parse("accepted_suites = []").is_err());
    }

    #[test]
    fn psk_settings() {
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        // without a PSK, nothing is required
        let c = parse("").unwrap();
        assert!(c.psk.is_none() && c.accepted_psks.is_empty() && !c.require_psk());
        // accepting PSKs alone (e.g. while one is rolled out) requires nothing
        assert!(
            !parse("accepted_psks = [\"new.psk\"]")
                .unwrap()
                .require_psk()
        );
        // with a PSK, it's used where the peer has it, but required only on request
        assert!(!parse("psk = \"n.psk\"").unwrap().require_psk());
        assert!(!parse("").unwrap().require_contact_key);
        // with lighthouses to report to, not as one, nor without reporting
        let required = |extra: &str| {
            parse(&format!(
                "require_contact_key = true\nlighthouses = [\"fd00::1\"]\n{extra}\n\
                 [hosts]\n\"fd00::1\" = [\"203.0.113.10:4242\"]\n"
            ))
        };
        assert!(required("").unwrap().require_contact_key);
        assert!(required("am_lighthouse = true").is_err());
        assert!(required("report_interval = 0").is_err());
        // nor if peers couldn't start hidden handshakes
        let err = required("accepted_suites = [\"mlkem1024-p384\"]").unwrap_err();
        assert!(err.contains("mlkem1024-p384-v3"), "{err}");
        assert!(required("accepted_suites = [\"mlkem1024-p384\", \"mlkem1024-p384-v3\"]").is_ok());
        assert!(parse("require_contact_key = true").is_err());
        assert!(
            parse("psk = \"n.psk\"\nrequire_psk = true")
                .unwrap()
                .require_psk()
        );
        // requiring a PSK without having one to send can't work
        assert!(parse("require_psk = true").is_err());
        assert!(!parse("require_psk = false").unwrap().require_psk());
    }

    #[test]
    fn aeads() {
        use AeadAlgorithm::{Aes256Gcm as Aes, ChaCha20Poly1305 as ChaCha};
        let parse = |extra: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n{extra}"
            ))
        };
        // by default, whatever runs in hardware, AES first
        assert_eq!(parse("").unwrap().aeads, AeadAlgorithm::defaults());
        let c = parse("aeads = [\"chacha20-poly1305\"]").unwrap();
        assert_eq!(c.aeads, [ChaCha]);
        let err = parse("aeads = [\"aes-128-gcm\"]").unwrap_err();
        assert!(err.contains("aes-256-gcm"), "lists the known AEADs: {err}");

        let all = |_| true;
        assert_eq!(validate_aeads(&[Aes, ChaCha], all), Ok(()));
        assert_eq!(validate_aeads(&[ChaCha, Aes], all), Ok(()));
        // ChaCha20-Poly1305 is mandatory
        assert!(validate_aeads(&[Aes], all).is_err());
        assert!(validate_aeads(&[], all).is_err());
        assert!(validate_aeads(&[ChaCha, Aes, ChaCha], all).is_err());
        // AES-GCM without hardware support refuses to start
        let no_aes = |a| a != Aes;
        let err = validate_aeads(&[Aes, ChaCha], no_aes).unwrap_err();
        assert!(err.contains("hardware"), "{err}");
        assert_eq!(validate_aeads(&[ChaCha], no_aes), Ok(()));
    }

    #[test]
    fn blocklist() {
        let id = "9c".repeat(32);
        let key = "0A".repeat(32);
        let c = Config::parse(&format!(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.crt"]

[[blocked]]
certificate = "{id}"
not_after = 2027-06-01

[[blocked]]
key = "{key}"
not_after = 2027-06-01T12:00:00+02:00
"#
        ))
        .unwrap();
        let blocklist = c.blocklist();
        assert_eq!(blocklist.certificates, [[0x9c; 32]].into());
        assert_eq!(blocklist.keys, [[0x0a; 32]].into());
        // 2027-06-01 is 1_811_808_000
        let expired: Vec<_> = c.expired_blocks(1_811_808_001).collect();
        assert_eq!(expired, [&c.blocked[0]]);
        assert_eq!(c.expired_blocks(1_811_808_000 + 10 * 3600 + 1).count(), 2);
        assert_eq!(c.expired_blocks(1_811_808_000).count(), 0);

        let with = |entry: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n[[blocked]]\n{entry}"
            ))
        };
        assert!(with(&format!("certificate = \"{id}\"")).is_ok());
        // both, neither, wrong length, not hex
        assert!(with(&format!("certificate = \"{id}\"\nkey = \"{key}\"")).is_err());
        assert!(with("not_after = 2027-06-01").is_err());
        assert!(with(&format!("key = \"{}\"", &key[2..])).is_err());
        assert!(with(&format!("key = \"{}zz\"", &key[2..])).is_err());
        assert!(with(&format!("key = \"{}+1\"", &key[2..])).is_err());
        // a time without time zone, a time without date
        assert!(with(&format!("key = \"{key}\"\nnot_after = 2027-06-01T12:00:00")).is_err());
        assert!(with(&format!("key = \"{key}\"\nnot_after = 12:00:00")).is_err());
        assert!(
            with(&format!(
                "key = \"{key}\"\nnot_after = 2027-06-01T12:00:00Z"
            ))
            .is_ok()
        );
        assert!(with(&format!("key = \"{key}\"\ncomment = \"x\"")).is_err());
    }

    #[test]
    fn unix_times() {
        let t = |s: &str| unix_time(&s.parse().unwrap());
        assert_eq!(t("1970-01-01"), Ok(0));
        assert_eq!(t("2000-03-01"), Ok(951_868_800));
        assert_eq!(t("2024-02-29T23:59:59Z"), Ok(1_709_251_199));
        assert_eq!(t("2024-03-01T01:00:00+01:00"), Ok(1_709_251_200));
        assert_eq!(t("2024-02-29T23:30:00-00:30"), Ok(1_709_251_200));
        assert!(t("1969-12-31").is_err());
        for unix in [0, 951_868_800, 1_709_251_199, 4_102_444_800 + 12_345] {
            let formatted = crate::node::files::format_time(unix);
            let iso = formatted.trim_end_matches(" UTC").replace(' ', "T") + "Z";
            assert_eq!(t(&iso), Ok(unix), "{formatted}");
        }
    }

    #[test]
    fn segments() {
        let with = |extra: &str| Config::parse(&format!("{EXAMPLE}\n{extra}"));
        let c = with(
            r#"
[segments.friends]
forward = ["224.0.0.167:53317", "10.42.0.255"]

[segments.printer]
forward = ["[ff02::fb]:5353"]
"#,
        )
        .unwrap();
        assert_eq!(
            c.segments(),
            [
                Configured {
                    name: "friends".into(),
                    forward: vec![
                        "224.0.0.167:53317".parse().unwrap(),
                        "10.42.0.255".parse().unwrap()
                    ],
                    open: false,
                },
                Configured {
                    name: "printer".into(),
                    forward: vec!["[ff02::fb]:5353".parse().unwrap()],
                    open: false,
                },
            ]
        );
        assert!(Config::parse(EXAMPLE).unwrap().segments().is_empty());
        for wrong in [
            // IPv6 has no broadcast
            "[segments.a]\nforward = [\"fd00::ff\"]",
            "[segments.a]\nforward = [\"224.0.0.1:x\"]",
            "[segments.a]\nforward = [\"224.0.0.1\", \"224.0.0.1\"]",
            "[segments.a]\nforwards = []",
            "[segments.\"\"]\nforward = []",
        ] {
            assert!(with(wrong).is_err(), "{wrong}");
        }
        assert!(with(&format!("[segments.{}]", "x".repeat(65))).is_err());
    }

    #[test]
    fn rejects_mistakes() {
        let with = |extra: &str| Config::parse(&format!("{EXAMPLE}\n{extra}"));
        // typo in a key
        assert!(Config::parse(&EXAMPLE.replace("threads", "thread")).is_err());
        // lighthouse without host entry
        assert!(
            Config::parse(
                &EXAMPLE.replace("lighthouses = [\"fd00::1\"]", "lighthouses = [\"fd00::9\"]")
            )
            .is_err()
        );
        // port on an icmp rule
        assert!(with("[[inbound]]\nproto = \"icmp\"\nport = 1\ngroups = []").is_err());
        assert!(with("[[inbound]]\nproto = \"sctp\"\ngroups = []").is_err());
        // ports: integers or strings with one port or a range
        let port = |port: &str| {
            with(&format!("[[inbound]]\nproto = \"tcp\"\nport = {port}"))
                .map(|c| c.inbound.last().unwrap().port.unwrap())
        };
        let range = |first, last| PortRange { first, last };
        assert_eq!(port("22"), Ok(range(22, 22)));
        assert_eq!(port("\"22\""), Ok(range(22, 22)));
        assert_eq!(port("\"8000-8999\""), Ok(range(8000, 8999)));
        assert_eq!(port("\"0-65535\""), Ok(range(0, 65535)));
        assert_eq!(port("\"5-5\""), Ok(range(5, 5)));
        for bad in [
            "65536",
            "-1",
            "\"9-8\"",
            "\"8000-\"",
            "\"-8999\"",
            "\" 1-2\"",
            "\"1 - 2\"",
            "\"1-2-3\"",
            "\"+1-2\"",
            "\"1-65536\"",
            "\"\"",
            "1.5",
            "[1, 2]",
        ] {
            assert!(port(bad).is_err(), "{bad}");
        }
        assert!(with("[[inbound]]\nproto = \"icmp\"\nport = \"1-2\"").is_err());
        // groups and cidrs in one rule, invalid prefix
        assert!(
            with("[[inbound]]\nproto = \"tcp\"\ngroups = [\"a\"]\ncidrs = [\"fd00::/64\"]")
                .is_err()
        );
        assert!(with("[[inbound]]\nproto = \"tcp\"\ncidrs = [\"fd00::/200\"]").is_err());
        assert!(Config::parse(&EXAMPLE.replace("threads = 4", "threads = 0")).is_err());
        // advertised addresses nobody can send to, too many of them
        let advertise = |list: &str| {
            Config::parse(&EXAMPLE.replace(r#"advertise = ["203.0.113.5:4242"]"#, list))
        };
        assert!(advertise(r#"advertise = ["127.0.0.1:4242", "[::1]:4242"]"#).is_ok());
        for bad in [
            "0.0.0.0:4242",
            "[ff02::1]:4242",
            "255.255.255.255:4242",
            "10.0.0.1:0",
        ] {
            assert!(
                advertise(&format!(r#"advertise = ["{bad}"]"#)).is_err(),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_ADDRS)
            .map(|i| format!(r#""10.0.0.{i}:4242""#))
            .collect();
        assert!(advertise(&format!("advertise = [{}]", many.join(", "))).is_err());
    }

    #[test]
    fn trusted_certificates() {
        let id = "9c".repeat(32);
        let with = |trust: &str| {
            Config::parse(&format!(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n{trust}"
            ))
        };
        // pins without any CA
        let c = with(&format!("trusted = [\"{id}\"]")).unwrap();
        assert!(c.ca.is_empty());
        assert_eq!(c.trusted, [[0x9c; 32]]);
        // CAs and pins together
        let c = with(&format!("ca = [\"ca.crt\"]\ntrusted = [\"{id}\"]")).unwrap();
        assert_eq!(c.ca.len(), 1);
        // nothing trusted at all, or not a certificate ID
        assert!(with("").is_err());
        assert!(with("trusted = []").is_err());
        assert!(with(&format!("trusted = [\"{}\"]", &id[2..])).is_err());
        assert!(with("trusted = [\"not hex\"]").is_err());
    }

    #[test]
    fn inline_values_or_paths() {
        let pem = "-----BEGIN WEFT CERTIFICATE-----\nAAAA\n-----END WEFT CERTIFICATE-----\n";
        let c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"\"\"\n{pem}\"\"\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\", \"\"\"\n  {pem}\"\"\"]\naccepted_psks = [\"old.psk\"]\n"
        ))
        .unwrap();
        assert_eq!(c.certificate.as_ref().unwrap().read().unwrap(), pem);
        assert_eq!(c.key, Some(Source::File("a.key".into())));
        assert_eq!(c.ca[0], Source::File("ca.crt".into()));
        assert!(c.ca[1].path().is_none());
        assert_eq!(c.ca[1].describe("CA"), "inline CA");
        // an inline certificate or CA isn't a secret
        assert!(!c.has_inline_secrets());
        let c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\nca = [\"ca.crt\"]\n\
             accepted_psks = [\"old.psk\", \"{}\"]\n",
            pem.replace('\n', "\\n")
        ))
        .unwrap();
        assert!(c.has_inline_secrets());
    }

    #[test]
    fn files_read_up_front() {
        let pem = "-----BEGIN WEFT CERTIFICATE-----\nAAAA\n-----END WEFT CERTIFICATE-----\n";
        let mut c = Config::parse(&format!(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
             ca = [\"ca.crt\", \"\"\"\n{pem}\"\"\"]\npsk = \"a.psk\"\n"
        ))
        .unwrap();
        let mut asked = Vec::new();
        c.read_files(|path| {
            asked.push(path.to_path_buf());
            Ok(Zeroizing::new(format!("text of {}", path.display())))
        })
        .unwrap();
        // each file once, inline values not at all
        assert_eq!(
            asked,
            ["a.crt", "a.key", "ca.crt", "a.psk"].map(PathBuf::from)
        );
        assert_eq!(
            c.key.as_ref().unwrap().read_secret().unwrap().as_str(),
            "text of a.key"
        );
        assert_eq!(c.ca[1].read().unwrap(), pem);
        // still files for messages, the sandbox's checks and reloads, and
        // not secrets in the configuration
        assert_eq!(c.key.as_ref().unwrap().path(), Some(Path::new("a.key")));
        assert_eq!(c.psk.as_ref().unwrap().describe("PSK"), "a.psk");
        assert!(!c.has_inline_secrets());
        assert!(!format!("{c:?}").contains("text of"));
        c.forget_files();
        assert_eq!(c.key, Some(Source::File("a.key".into())));
        assert_eq!(c.ca[1].read().unwrap(), pem);
        // a file that can't be read fails it
        let mut c = Config::parse(
            "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\nca = [\"ca.crt\"]\n",
        )
        .unwrap();
        assert!(
            c.read_files(|_| Err(io::ErrorKind::NotFound.into()))
                .is_err()
        );
    }
}
