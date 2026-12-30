//! Running a node: configuration, files, command line, and wiring the data
//! and control planes together.

// the command line, and running the node from it: on Linux, macOS, FreeBSD
// and Windows, where the TUN device is ours to create (on Android and
// iOS, the app has it)
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod api;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod cli;
pub mod config;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod daemon;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod devices;
pub mod dns;
pub mod files;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod full_tunnel;
// Weft's own proxy for served networks (`gateway_proxy`)
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod gateway;
pub mod inbound;
pub mod instance;
pub mod interfaces;
pub mod logging;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod networks;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod passphrase;
pub mod serve;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod status;
// privilege separation: with the command line (on Android and iOS,
// the app is the parent)
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod privsep;
pub mod resolver;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "macos")]
pub mod seatbelt;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod system_dns;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    controlplane::{
        cert::{CertError, Certificate, TrustAnchors},
        control::{
            Lighthouses, NetworkSettings, Relays, Server, Settings, Timers, WebSocketSettings,
            identities_error,
        },
        handshake::Identity,
        psk::{Psk, PskConfig},
        status::{EnrollmentStatus, NoticeStatus},
    },
    dataplane::aead::TAG_LEN,
    node::{
        config::{Config, Enrolled, HostAddr, Source, WebSocketMode},
        files::{LABEL_PRIVATE_KEY, decode_ca, decode_certificate, decode_key, decode_psk},
    },
    util::prefix::Prefix,
};

/// The current Unix time, in seconds.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Load our identity: certificate, key, CAs, pins and blocklist. Checks that they fit
/// together, so that misconfigurations show up at startup.
fn load_identity(config: &Config) -> io::Result<Identity> {
    let (certificate, key) = match (&config.certificate, &config.key) {
        (Some(certificate), Some(key)) if config.enrolled.is_none() => (
            decode_certificate(&certificate.read()?)?,
            decode_key(LABEL_PRIVATE_KEY, &key.read_secret()?)?,
        ),
        _ => {
            let enrolled = config
                .enrolled
                .as_ref()
                .ok_or_else(|| invalid("the enrollment's files weren't read"))?;
            let network = enrolled.bundle.bundle().network.as_ref().expect("applied");
            (
                network.certificate.clone(),
                decode_key(LABEL_PRIVATE_KEY, &enrolled.key)?,
            )
        }
    };
    let anchors = verify_own(config, &certificate)?;
    for entry in config.expired_blocks(now()) {
        log::warn!(
            entry = entry.describe();
            "a blocked certificate or key has expired, and could be removed from the configuration"
        );
    }
    if certificate.tbs().public_key != *key.public_key() {
        return Err(invalid("the key doesn't belong to the certificate"));
    }
    let load_psk = |source: &Source| {
        decode_psk(&source.read_secret()?)
            .map_err(|e| invalid(format!("{}: {e}", source.describe("PSK"))))
    };
    let send = config.psk.as_ref().map(load_psk).transpose()?;
    let mut accepted: Vec<Psk> = send.iter().map(Psk::duplicate).collect();
    for source in &config.accepted_psks {
        let psk = load_psk(source)?;
        if !accepted.iter().any(|p| p.id() == psk.id()) {
            accepted.push(psk);
        }
    }
    Ok(Identity {
        certificate,
        key: key.into(),
        anchors,
        suite: config.suite,
        accepted_suites: config.accepted_suites.clone(),
        aeads: config.aeads.clone(),
        psk: PskConfig {
            send,
            accepted,
            require: config.require_psk(),
        },
    })
}

/// The networks of the configuration, the first one first: who we are in
/// each (see `load_identity`), and its settings. Checks that they fit
/// together, too.
fn load_networks(config: &Config) -> io::Result<Vec<NetworkSettings>> {
    let networks = config
        .all_networks()
        .enumerate()
        .map(|(i, network)| {
            let identity = load_identity(network).map_err(|e| match (i, &network.name) {
                (1.., Some(name)) => io::Error::new(e.kind(), format!("network {name}: {e}")),
                _ => e,
            })?;
            Ok(NetworkSettings {
                name: network.name.clone(),
                identity,
                lighthouse: Lighthouses {
                    lighthouses: network.lighthouses.clone(),
                    am_lighthouse: network.am_lighthouse,
                    advertise: network.advertise.clone(),
                    report_interval: (network.report_interval > 0)
                        .then(|| Duration::from_secs(network.report_interval)),
                    require_contact_key: network.require_contact_key,
                },
                relay: Relays {
                    relays: network.relays.clone(),
                    am_relay: network.am_relay,
                },
                rules: network.rules(),
                segments: network.segments(),
                dns_zone: network.dns.serve.as_ref().map(|s| s.zone.clone()),
                // whoever has the devices says which
                device: 0,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let named = networks.iter().map(|n| (n.name.as_deref(), &n.identity));
    if let Some(e) = identities_error(named) {
        return Err(invalid(e));
    }
    // a route's packets have our address in its gateways' network
    for route in config.routes.iter().filter(|_| networks.len() > 1) {
        let mut gateways = route
            .via
            .iter()
            .map(|via| network_of(&networks, via.to_canonical()));
        let first = gateways.next().flatten();
        if gateways.any(|other| other != first) {
            return Err(invalid(format!(
                "[[routes]]: the gateways of {} are in different networks",
                route.prefix
            )));
        }
    }
    Ok(networks)
}

/// Which of several networks `addr` belongs to: whose CAs may sign for it.
fn network_of(networks: &[NetworkSettings], addr: IpAddr) -> Option<usize> {
    networks.iter().position(|n| {
        let scope = n.identity.anchors.networks();
        scope.is_some_and(|s| s.iter().any(|p| p.contains(addr)))
    })
}

/// Our addresses in all of the networks, the first one's first.
fn all_addresses(networks: &[NetworkSettings]) -> Vec<Prefix> {
    let certificates = networks.iter().map(|n| n.identity.certificate.tbs());
    certificates.flat_map(|c| c.addresses.clone()).collect()
}

/// The certificate of a configuration without enrollment, checked against
/// its CAs as `load_identity` does, without reading its key or PSKs: for
/// who only shows whose it is (see `instance::describe`).
fn load_certificate(config: &Config) -> io::Result<Certificate> {
    let source = config
        .certificate
        .as_ref()
        .ok_or_else(|| invalid("the configuration has no certificate"))?;
    let certificate = decode_certificate(&source.read()?)?;
    verify_own(config, &certificate)?;
    Ok(certificate)
}

/// The CAs, pins and blocklist, and whether our own `certificate` is valid
/// with them.
fn verify_own(config: &Config, certificate: &Certificate) -> io::Result<TrustAnchors> {
    let anchors = config
        .ca
        .iter()
        .map(|source| decode_ca(&source.read()?))
        .collect::<io::Result<Vec<_>>>()?;
    let anchors = TrustAnchors::new(anchors)
        .with_pinned(config.trusted.iter().copied())
        .with_blocklist(config.blocklist());
    // an unsigned certificate is for our peers to pin, not us
    match certificate.verify(&anchors, now()) {
        Ok(_) | Err(CertError::NotPinned) => {}
        Err(CertError::OutsideNetworks) => {
            return Err(invalid(
                "our own certificate has an address outside the networks its CA may sign for \
                 (see `peerlark print` of the CA)",
            ));
        }
        Err(e) => return Err(invalid(format!("our own certificate is not valid: {e:?}"))),
    }
    Ok(anchors)
}

/// Warn about routes over part of our overlay networks: they're kept for
/// the rest (if there is any), but overlay addresses never go through
/// their gateways (the overlay's addresses are the certificates' to give out; see
/// `Addressing::gateway`). A default route covers everything, as it's meant to.
fn warn_overlapping_routes(config: &Config, addresses: &[Prefix]) {
    for route in config.routes.iter().filter(|r| r.prefix.len() > 0) {
        let overlapping = addresses
            .iter()
            .map(|a| a.network())
            .find(|net| net.covers(route.prefix) || route.prefix.covers(*net));
        match overlapping {
            Some(net) if net.covers(route.prefix) => log::warn!(
                route:% = route.prefix, network:% = net;
                "a route inside our overlay network carries nothing: overlay addresses never go \
                 through a gateway"
            ),
            Some(net) => log::warn!(
                route:% = route.prefix, network:% = net;
                "a route overlaps our overlay network: overlay addresses never go through its gateway"
            ),
            None => {}
        }
    }
}

/// What a node needs from the system besides its configuration: for host
/// names, the system's DNS servers and the names in its hosts file. Read up
/// front, since a node in the sandbox can't read them.
#[derive(Debug, Default)]
pub struct SystemInfo {
    pub dns_servers: Vec<SocketAddr>,
    /// The hosts file's text (empty if there is none).
    pub hosts: String,
    /// For Weft's resolver: the DNS servers of the system's networks (not
    /// in the apps, which ask the system themselves).
    pub usual_servers: Vec<SocketAddr>,
}

impl SystemInfo {
    /// Read them now, as far as the configuration needs them.
    pub fn read(config: &Config) -> io::Result<SystemInfo> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let usual_servers = Vec::new();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let usual_servers = match config.runs_resolver() {
            true => crate::sys::dns::servers(),
            false => Vec::new(),
        };
        let enrollment = config.enrollments().next().is_some();
        if !config.has_host_names() && !enrollment {
            return Ok(SystemInfo {
                usual_servers,
                ..SystemInfo::default()
            });
        }
        let path = crate::sys::system::hosts_file();
        let hosts = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        Ok(SystemInfo {
            dns_servers: crate::sys::system::dns_servers(),
            hosts,
            usual_servers,
        })
    }
}

/// The enrollments of a running node, for whoever stores their bundles.
#[derive(Clone, Default)]
pub struct Enrollments {
    /// Their state directories.
    pub dirs: Vec<PathBuf>,
    /// We're also in a network without one.
    pub own_network: bool,
}

impl Enrollments {
    pub fn of(config: &Config) -> Enrollments {
        Enrollments {
            dirs: config.enrollment_dirs().map(Path::to_owned).collect(),
            own_network: config.has_own_network(),
        }
    }

    /// When the certificates of the enrollments but `dir`'s expire, where
    /// the server didn't remove the device.
    fn others(&self, dir: &Path) -> impl Iterator<Item = u64> {
        let others = self.dirs.iter().filter(move |other| *other != dir);
        others.filter_map(|dir| crate::enroll::state::certificate_expiry(dir).ok()?)
    }

    /// Whether the node goes on after it was removed from the network of
    /// the enrollment in `dir`: it's in another one.
    pub fn others_run(&self, dir: &Path) -> bool {
        self.own_network || self.others(dir).any(|expiry| expiry > now())
    }

    /// Whether a node that waits for a certificate (see `must_wait`) still
    /// waits for another one than that of the enrollment in `dir`.
    pub fn others_wait(&self, dir: &Path) -> bool {
        self.others(dir).next().is_some()
    }
}

/// Whether an enrolled node's certificate has expired (with several
/// networks: there's none it can be in): then it doesn't start yet, but waits for a new one from the enrollment server (renewed,
/// or after signing in again), with only its enrollment thread and the
/// local API running.
pub fn must_wait(config: &Config) -> bool {
    let expired = |e: &Enrolled| !crate::enroll::state::certificate_valid(&e.bundle, now());
    config.no_network || config.networks.is_empty() && config.enrolled.as_ref().is_some_and(expired)
}

/// The local API's answer while waiting (see `must_wait`).
pub const WAITING: &str =
    "waiting for a new certificate from the enrollment server: this node's has expired";

/// The DNS servers to ask: the configured ones, or the system's.
fn dns_servers(config: &Config, system: &[SocketAddr]) -> Vec<SocketAddr> {
    if config.dns_servers.is_empty() {
        system.to_vec()
    } else {
        config.dns_servers.clone()
    }
}

/// The enrollment thread's lookup of its servers' names, in the sandbox
/// (None without an enrollment). Without DNS servers, only the hosts file:
/// the node runs without the enrollment servers for a while.
pub fn enrollment_lookup(config: &Config, system: &SystemInfo) -> Option<dns::Blocking> {
    config.enrollments().next()?;
    Some(dns::Blocking::new(
        dns_servers(config, &system.dns_servers),
        dns::parse_hosts(&system.hosts),
    ))
}

/// The DNS client for host names: the configured servers, or the system's,
/// and the names in the hosts file.
fn dns_client(config: &Config, system: &SystemInfo) -> io::Result<dns::Client> {
    let servers = dns_servers(config, &system.dns_servers);
    if servers.is_empty() {
        return Err(invalid(format!(
            "[hosts] has host names, but there are no DNS servers: set dns_servers, or configure \
             the system's ({})",
            crate::sys::system::DNS_SETTINGS
        )));
    }
    let hosts = dns::parse_hosts(&system.hosts);
    let list: Vec<String> = servers.iter().map(ToString::to_string).collect();
    log::debug!(servers = list.join(",").as_str(), hosts = hosts.len(); "DNS client ready");
    dns::Client::new(servers, hosts)
}

/// The control thread's settings from the configuration, but the networks'
/// (see `load_networks`).
fn settings(config: &Config) -> Settings {
    let mut hosts = config.hosts();
    if config.websocket == WebSocketMode::Never {
        hosts.websockets.clear();
    }
    Settings {
        hosts,
        websocket: WebSocketSettings {
            always: config.websocket == WebSocketMode::Always,
            proxy: config.proxy.as_ref().and_then(|proxy| match proxy {
                HostAddr::Ip(addr) => Some(Server::Addr(*addr)),
                HostAddr::Name(name) => Some(Server::Name(name.clone())),
                // `proxy` is parsed from an http:// URL: never one
                HostAddr::WebSocket(_) => None,
            }),
        },
        timers: Timers::with_lifetime(Duration::from_secs(config.tunnel_lifetime)),
        max_ciphertext_len: usize::from(config.mtu) + TAG_LEN,
        routes: config.routes(),
        enrollments: enrollments(config),
    }
}

/// The enrollments of `config`, for `Settings`: the first network's first,
/// then the others', and those of networks left out.
fn enrollments(config: &Config) -> Vec<EnrollmentStatus> {
    let status = |name: &Option<String>, enrolled: &Enrolled| {
        let bundle = enrolled.bundle.bundle();
        let notices = bundle.notices.iter().map(|n| NoticeStatus {
            id: n.id,
            time: n.time,
            text: n.text.clone(),
        });
        EnrollmentStatus {
            network: name.clone(),
            server: bundle.server.clone(),
            bundle_expires: bundle.expires,
            notices: notices.collect(),
            dir: enrolled.dir.display().to_string(),
            // the enrollment thread knows `sign_in` (see `agent::SignIn`)
            ..EnrollmentStatus::default()
        }
    };
    let used = config.all_networks().filter_map(|network| {
        Some(EnrollmentStatus {
            machine: network.machine,
            routes: network.offered_routes.clone(),
            segments: network.offered_segments.clone(),
            zones: network.offered_zones.clone(),
            ..status(&network.name, network.enrolled.as_ref()?)
        })
    });
    let aside = config.aside.iter().map(|aside| EnrollmentStatus {
        machine: aside.enrolled.decisions.machine,
        left_out: Some(aside.reason.clone()),
        ..status(&aside.name, &aside.enrolled)
    });
    used.chain(aside).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::{
        cert::{Certificate, Tbs, TrustAnchor},
        sign::SigningKey,
    };
    use crate::node::files::{encode_ca, encode_certificate, encode_key, encode_psk};

    /// A whole identity inline in the configuration, or mixed with files.
    #[test]
    fn inline_and_mixed_identities() {
        let ca_key = SigningKey::generate();
        let ca = encode_ca(&TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: None,
            not_after: None,
            networks: None,
        });
        let key = SigningKey::generate();
        let cert = Certificate::issue(
            Tbs {
                name: "web1".into(),
                addresses: vec!["fd00::2/64".parse().unwrap()],
                groups: vec![],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: now() + 86_400,
                public_key: key.public_key().clone(),
            },
            &ca_key,
        );
        let psk = Psk::generate();
        let key_text = encode_key(LABEL_PRIVATE_KEY, &key);
        let config = |ca: &str| {
            Config::parse(&format!(
                "listen = \"[::]:4242\"\ncertificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\n\
                 ca = [{ca}]\npsk = \"\"\"\n{}\"\"\"\n",
                encode_certificate(&cert),
                *key_text,
                *encode_psk(&psk),
            ))
            .unwrap()
        };

        let inline = config(&format!("\"\"\"\n{ca}\"\"\""));
        assert!(inline.has_inline_secrets());
        let identity = load_identity(&inline).unwrap();
        assert_eq!(identity.certificate, cert);
        assert_eq!(identity.psk.send.unwrap().id(), psk.id());
        // inline secrets stay out of debug output
        assert!(!format!("{inline:?}").contains("PRIVATE KEY"));

        let dir = std::env::temp_dir().join(format!("weft-inline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.crt");
        std::fs::write(&ca_path, &ca).unwrap();
        let mixed = config(&format!("{:?}", ca_path.display().to_string()));
        assert_eq!(mixed.ca[0].path(), Some(ca_path.as_path()));
        load_identity(&mixed).unwrap();

        // a CA restricted to networks: our own certificate must be in them
        let restricted = |network: &str| {
            let mut ca = decode_ca(&ca).unwrap();
            ca.networks = Some(vec![network.parse().unwrap()]);
            config(&format!("\"\"\"\n{}\"\"\"", encode_ca(&ca)))
        };
        load_identity(&restricted("fd00::/64")).unwrap();
        let outside = load_identity(&restricted("fd01::/64")).err().unwrap();
        assert!(outside.to_string().contains("outside the networks"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
