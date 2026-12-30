//! The networks the node is in (see "Several Networks" in
//! docs/configuration.md): one, or several that have nothing to do with
//! each other. Each has its own certificate and key, CAs, lighthouses,
//! relays, firewall rules and segments.
//!
//! Which network an address belongs to is settled by the CAs: with several
//! networks, each network's CAs may only sign for networks of their own
//! (see `networks_error`), and a certificate only counts in the network
//! whose CAs signed it. So everything about a peer follows from its address,
//! and what one network's lighthouses and peers say is only taken for that
//! network's addresses (see `Control::within`).

use std::sync::Arc;

use super::*;
use crate::{
    controlplane::cert::TrustAnchors,
    dataplane::{addressing::Own, multicast::Configured},
    util::prefix::{Prefix, PrefixSet},
};

/// One of the node's networks, as configured.
pub struct NetworkSettings {
    /// For `status` and logs; the first network may have none.
    pub name: Option<String>,
    pub identity: Identity,
    pub lighthouse: Lighthouses,
    pub relay: Relays,
    /// Firewall rules: for this network's peers, and our addresses in it.
    pub rules: Rules,
    /// The configured segments and what they forward.
    pub segments: Vec<Configured>,
    /// With `[dns.serve]`: the zone of the hostnames we answer for (see
    /// `hostnames`).
    pub dns_zone: Option<String>,
    /// Its TUN device (see `tun::Devices`): 0 if all networks share one.
    pub device: u8,
}

/// The addresses that are `identity`'s network's: those its CAs may sign
/// for. Nothing if one of the CAs may sign for any address.
fn scope(identity: &Identity) -> Option<Vec<Prefix>> {
    identity.anchors.networks()
}

/// Our addresses in the networks where we answer DNS queries.
fn serving(networks: &[Network]) -> PrefixSet {
    let serving = networks.iter().filter(|n| n.dns_zone.is_some());
    let ours = serving.flat_map(|n| n.identity.certificate.tbs().ips());
    PrefixSet::new(ours.map(Prefix::host))
}

/// `networks_error` with what a node is in each of its networks.
pub fn identities_error<'i>(
    networks: impl IntoIterator<Item = (Option<&'i str>, &'i Identity)>,
) -> Option<String> {
    networks_error(networks.into_iter().map(|(name, identity)| {
        let addresses = &identity.certificate.tbs().addresses;
        (name, &identity.anchors, addresses.as_slice())
    }))
}

/// Why a node can't be in all of these networks at once, if so: with
/// several, every address must be one network's. Of each: its name, its CAs,
/// and our addresses there.
pub fn networks_error<'i>(
    networks: impl IntoIterator<Item = (Option<&'i str>, &'i TrustAnchors, &'i [Prefix])>,
) -> Option<String> {
    let networks: Vec<_> = networks.into_iter().collect();
    if networks.len() < 2 {
        return None;
    }
    let describe = |name: Option<&str>| match name {
        Some(name) => format!("network {name}"),
        None => "the first network".into(),
    };
    let mut scopes: Vec<(Option<&str>, Vec<Prefix>)> = Vec::new();
    for (name, anchors, addresses) in networks {
        let this = describe(name);
        let Some(scope) = anchors.networks() else {
            return Some(format!(
                "{this} has a CA that may sign for any address (or none, only pinned \
                 certificates): with several networks, each one's CAs must be restricted to its \
                 own (see peerlark restrict-ca)"
            ));
        };
        for address in addresses {
            let ours = address.network();
            if !scope.iter().any(|s| s.covers(ours)) {
                return Some(format!(
                    "{this}: our certificate's network {ours} is larger than what its CAs may \
                     sign for"
                ));
            }
        }
        for (other, theirs) in &scopes {
            let overlap = scope
                .iter()
                .flat_map(|a| theirs.iter().map(move |b| (a, b)))
                .find(|(a, b)| a.covers(**b) || b.covers(**a));
            if let Some((a, b)) = overlap {
                return Some(format!(
                    "{this} ({a}) and {} ({b}) have addresses in common: a node can't be in both \
                     at once",
                    describe(*other)
                ));
            }
        }
        scopes.push((name, scope));
    }
    None
}

/// One of the networks the node is in.
pub(super) struct Network {
    /// Tells it apart from the others for as long as the node runs, whatever
    /// comes and goes (see `segment_names`).
    pub(super) id: u64,
    pub(super) name: Option<String>,
    pub(super) identity: Identity,
    /// Its addresses (see the module docs); only with several networks.
    scope: Vec<Prefix>,
    /// The other networks' (see `Sources::is_foreign`).
    pub(super) foreign: Arc<[Prefix]>,
    /// Our addresses in it.
    pub(super) own: PrefixSet,
    pub(super) lighthouse: Lighthouses,
    pub(super) relay: Relays,
    pub(super) rules: Rules,
    /// What the rules let through since `Control::rules_since` (the last
    /// reload).
    pub(super) rule_counters: Arc<RuleCounters>,
    /// Which certificate each address belongs to, when several claim it.
    pub(super) claims: Claims,
    /// Our contact keys (see "Contact Keys" in docs/wire-format.md): others
    /// in each network, so that nobody can tell by them that a node in two
    /// networks is the same.
    pub(super) contact_keys: ContactKeys,
    /// Our segments, and as a lighthouse, everyone's.
    pub(super) segments: SegmentState,
    /// See `NetworkSettings`.
    pub(super) dns_zone: Option<String>,
    pub(super) device: u8,
    /// Counts our certificate's changes on reloads. A handshake keeps the
    /// certificate it started with, so one that was running during a
    /// reload brings up a tunnel with the old one, which is rekeyed at once
    /// (see `Control::install`).
    pub(super) certificate_generation: u64,
    /// Node: when to report to the lighthouses next.
    pub(super) next_report: Instant,
    /// Node: when to register with our relays next.
    pub(super) next_registration: Instant,
}

impl Network {
    /// The network, and its configured segments, which `Control` applies.
    pub(super) fn new(
        settings: NetworkSettings,
        id: u64,
        now: Instant,
    ) -> (Network, Vec<Configured>) {
        let NetworkSettings {
            name,
            identity,
            lighthouse,
            relay,
            rules,
            segments,
            dns_zone,
            device,
        } = settings;
        let network = Network {
            id,
            name,
            scope: Vec::new(),
            foreign: Arc::default(),
            own: PrefixSet::new(identity.certificate.tbs().ips().map(Prefix::host)),
            identity,
            lighthouse,
            relay,
            rule_counters: Arc::new(RuleCounters::new(&rules, 0)),
            rules,
            claims: Claims::default(),
            contact_keys: ContactKeys::new(now),
            segments: SegmentState::default(),
            dns_zone,
            device,
            certificate_generation: 0,
            // connect to the lighthouses and relays right away
            next_report: now,
            next_registration: now,
        };
        (network, segments)
    }

    /// Whether everyone we accept plain handshakes from can start hidden
    /// ones, too (see `Suite::missing_hidden`).
    pub(super) fn takes_hidden(&self) -> bool {
        Suite::missing_hidden(&self.identity.accepted_suites).is_empty()
    }

    /// The same network with other settings, and its configured segments;
    /// and whether we have a new certificate in it.
    fn update(&mut self, settings: NetworkSettings, now: Instant) -> (Vec<Configured>, bool) {
        let NetworkSettings {
            name,
            identity,
            lighthouse,
            relay,
            rules,
            segments,
            dns_zone,
            device,
        } = settings;
        self.name = name;
        self.dns_zone = dns_zone;
        self.device = device;
        let recertified = identity.certificate.as_bytes() != self.identity.certificate.as_bytes();
        if recertified {
            self.certificate_generation += 1;
        }
        let took_hidden = self.takes_hidden();
        self.identity = identity;
        // the lighthouses hand out our contact key, or not anymore
        if self.takes_hidden() != took_hidden {
            self.next_report = now;
        }
        // counted from scratch: the rules may be others now
        let generation = self.rule_counters.generation.wrapping_add(1);
        self.rule_counters = Arc::new(RuleCounters::new(&rules, generation));
        self.rules = rules;
        let lighthouses_changed = lighthouse.lighthouses != self.lighthouse.lighthouses
            || lighthouse.am_lighthouse != self.lighthouse.am_lighthouse
            || lighthouse.advertise != self.lighthouse.advertise
            || lighthouse.report_interval != self.lighthouse.report_interval;
        if lighthouses_changed {
            // report to the (new) lighthouses right away
            self.next_report = now;
        }
        self.lighthouse = lighthouse;
        if relay != self.relay {
            // register with the (new) relays right away
            self.next_registration = now;
        }
        self.relay = relay;
        (segments, recertified)
    }

    /// Whether all addresses of a certificate are this network's.
    pub(super) fn has_all(&self, tbs: &Tbs) -> bool {
        tbs.ips()
            .all(|a| !self.foreign.iter().any(|f| f.contains(a)))
            && (self.scope.is_empty()
                || tbs.ips().all(|a| self.scope.iter().any(|s| s.contains(a))))
    }

    /// Whether we ask lighthouses where peers are.
    pub(super) fn uses_lighthouses(&self) -> bool {
        !self.lighthouse.am_lighthouse && !self.lighthouse.lighthouses.is_empty()
    }

    /// Whether we also report to them (and keep tunnels to them for that).
    pub(super) fn reports_to_lighthouses(&self) -> bool {
        self.uses_lighthouses() && self.lighthouse.report_interval.is_some()
    }
}

/// Give each network its scope, and what's foreign to it.
pub(super) fn separate(networks: &mut [Network]) {
    if networks.len() < 2 {
        for network in networks {
            network.scope.clear();
            network.foreign = Arc::default();
        }
        return;
    }
    // `networks_error` made sure there is one; without, nothing is in it
    let scopes: Vec<Vec<Prefix>> = networks
        .iter()
        .map(|n| scope(&n.identity).unwrap_or_default())
        .collect();
    for (i, network) in networks.iter_mut().enumerate() {
        let others = scopes.iter().enumerate().filter(|&(j, _)| j != i);
        network.foreign = others.flat_map(|(_, s)| s.iter().copied()).collect();
        network.scope = scopes[i].clone();
    }
}

/// Addresses, for logs.
fn join(addresses: &[Prefix]) -> String {
    let addresses: Vec<String> = addresses.iter().map(Prefix::to_string).collect();
    addresses.join(",")
}

impl Control<'_, '_> {
    /// Be in `networks` from now on: those we're in already stay, with their
    /// new settings (see `Reload::networks`). Returns the configured
    /// segments of each, and which ones we have a new certificate in.
    pub(super) fn change_networks(
        &mut self,
        networks: Vec<NetworkSettings>,
        now: Instant,
    ) -> (Vec<Vec<Configured>>, Vec<usize>) {
        let ours = |identity: &Identity| identity.certificate.tbs().addresses.clone();
        let same = |new: &NetworkSettings| {
            let new = ours(&new.identity);
            self.networks.iter().position(|n| ours(&n.identity) == new)
        };
        let kept: Vec<Option<usize>> = networks.iter().map(same).collect();
        let left: Vec<bool> = (0..self.networks.len())
            .map(|n| !kept.contains(&Some(n)))
            .collect();
        if left.contains(&true) {
            self.leave(&left, now);
        }
        // the handshakes that are left are for networks that stay
        for session in self.sessions.values_mut() {
            let new = kept.iter().position(|&k| k == Some(session.network));
            session.network = new.unwrap_or(0);
        }
        let mut old: Vec<Option<Network>> = std::mem::take(&mut self.networks)
            .into_iter()
            .map(Some)
            .collect();
        let (mut segments, mut recertified) = (Vec::new(), Vec::new());
        for (n, (settings, kept)) in networks.into_iter().zip(&kept).enumerate() {
            let (network, configured) = match kept.and_then(|k| old[k].take()) {
                Some(mut network) => {
                    let (configured, new_certificate) = network.update(settings, now);
                    if new_certificate {
                        recertified.push(n);
                    }
                    (network, configured)
                }
                None => {
                    let id = self.next_network;
                    self.next_network += 1;
                    let (network, configured) = Network::new(settings, id, now);
                    let addresses = &network.identity.certificate.tbs().addresses;
                    log::info!(
                        network = network.name.as_deref().unwrap_or_default(),
                        addresses = join(addresses).as_str();
                        "in this network now"
                    );
                    (network, configured)
                }
            };
            self.networks.push(network);
            segments.push(configured);
        }
        separate(&mut self.networks);
        if left.contains(&true) || kept.contains(&None) || !kept.iter().flatten().is_sorted() {
            let networks = self.networks.iter();
            let ours: Vec<Prefix> = networks.flat_map(|n| ours(&n.identity)).collect();
            self.shared.addressing.set_own(Own::new(&ours));
        }
        if let Some(tap) = &self.shared.serve_tap {
            tap.set_own(serving(&self.networks));
        }
        (segments, recertified)
    }

    /// We're not in the networks anymore that are `left` (by their index):
    /// tell their peers, and forget everything about them.
    fn leave(&mut self, left: &[bool], now: Instant) {
        for (network, _) in self.networks.iter().zip(left).filter(|(_, left)| **left) {
            log::info!(
                network = network.name.as_deref().unwrap_or_default(),
                addresses = join(&network.identity.certificate.tbs().addresses).as_str();
                "not in this network anymore"
            );
        }
        // see `network_of`: the only network has everyone
        let scopes = self.networks.iter().zip(left).filter(|(_, left)| **left);
        let scopes: Vec<Prefix> = scopes.flat_map(|(n, _)| n.scope.clone()).collect();
        let all = self.networks.len() == 1;
        let gone = |peer: &Ipv6Addr| all || scopes.iter().any(|s| s.contains(peer.to_canonical()));
        let handshakes: Vec<HandshakeId> = self
            .sessions
            .iter()
            // until its message 1 is there, one isn't for any network
            .filter(|(_, s)| match s.role {
                Role::Responding => s.tunnel_id.is_some() && left[s.network],
                Role::Initiating { .. } => left[s.network],
            })
            .map(|(&id, _)| id)
            .collect();
        for id in handshakes {
            self.fail(&id, None, now);
        }
        let peers: Vec<Ipv6Addr> = self.peers.keys().copied().collect();
        for peer in peers {
            if !gone(&peer) {
                continue;
            }
            while let Some(tunnel) = self.peers.get(&peer).and_then(|p| p.tunnels.first()) {
                let id = tunnel.tunnel.id();
                self.send_close(id, now);
                self.remove_tunnel(peer, 0, "not in its network anymore");
            }
        }
        for peer in self.shared.pending.peers() {
            if gone(&peer) {
                self.shared.pending.abandon(&peer);
            }
        }
        // what's kept by a peer's address
        self.peers.retain(|p, _| !gone(p));
        self.records.retain(|p, _| !gone(p));
        self.lookups.retain(|p, _| !gone(p));
        self.punches_from.retain(|p, _| !gone(p));
        self.punches_to.retain(|p, _| !gone(p));
        self.reverse_connects.retain(|p, _| !gone(p));
        self.last_direct.retain(|p, _| !gone(p));
        self.aliases.retain(|p, _| !gone(p));
        self.report_acks.retain(|p, _| !gone(p));
        self.alt_paths.retain(|p, _| !gone(p));
        self.unreachable.retain(|p| !gone(p));
        self.not_relays.retain(|p| !gone(p));
        self.unconfirmed.retain(|p| !gone(p));
        let targets = self.shared.relay.targets.pin();
        self.registrations.retain(|p, _| {
            if gone(p) {
                targets.remove(p);
            }
            !gone(p)
        });
    }

    /// Which of our networks `addr` belongs to, by its index: the only one
    /// if we're in one, and none if it's in none of several.
    pub(super) fn network_of(&self, addr: Ipv6Addr) -> Option<usize> {
        if self.networks.len() == 1 {
            return Some(0);
        }
        let addr = addr.to_canonical();
        self.networks
            .iter()
            .position(|n| n.scope.iter().any(|s| s.contains(addr)))
    }

    /// The network `peer` is in.
    pub(super) fn network(&self, peer: Ipv6Addr) -> Option<&Network> {
        self.network_of(peer).map(|n| &self.networks[n])
    }

    /// The lighthouses that know `peer`: its network's.
    pub(super) fn lighthouses_for(&self, peer: Ipv6Addr) -> Vec<Ipv6Addr> {
        let network = self.network(peer);
        network.map_or(Vec::new(), |n| n.lighthouse.lighthouses.clone())
    }

    /// Whether we're a lighthouse in `peer`'s network.
    pub(super) fn am_lighthouse_for(&self, peer: Ipv6Addr) -> bool {
        self.network(peer)
            .is_some_and(|n| n.lighthouse.am_lighthouse)
    }

    /// Whether we ask lighthouses where `peer` is.
    pub(super) fn uses_lighthouses_for(&self, peer: Ipv6Addr) -> bool {
        self.network(peer).is_some_and(Network::uses_lighthouses)
    }

    /// Whether we report to the lighthouses of `peer`'s network.
    pub(super) fn reports_to_lighthouses_for(&self, peer: Ipv6Addr) -> bool {
        self.network(peer)
            .is_some_and(Network::reports_to_lighthouses)
    }

    /// Whether `addr` is one of ours.
    pub(super) fn is_ours(&self, addr: Ipv6Addr) -> bool {
        self.shared.addressing.own().contains(addr.to_canonical())
    }

    /// `message`, which came from a peer in `network`, without what it says
    /// about other networks' addresses, or nothing if it's about one of
    /// those: a lighthouse only speaks for its own network, and a node only
    /// gets to know who's in its own.
    pub(super) fn within(&self, network: usize, mut message: Message) -> Option<Message> {
        if self.networks.len() == 1 {
            return Some(message);
        }
        let inside = |addr: &Ipv6Addr| self.network_of(*addr) == Some(network);
        let about = match &mut message {
            Message::Report { relays, .. } => {
                relays.retain(inside);
                true
            }
            Message::SegmentAnswer { members, .. } => {
                members.retain(inside);
                true
            }
            Message::Query { overlay, .. } | Message::RelayTooBig { overlay, .. } => {
                inside(overlay)
            }
            Message::Answer {
                overlay,
                node,
                relays,
                ..
            } => {
                relays.retain(inside);
                inside(overlay) && inside(node)
            }
            Message::Punch {
                overlay, relays, ..
            } => {
                relays.retain(inside);
                inside(overlay)
            }
            Message::ReportAck { .. }
            | Message::SegmentQuery { .. }
            | Message::RelayRegister
            | Message::NotARelay
            | Message::Probe { .. }
            | Message::ProbeAck { .. }
            | Message::AltPath
            | Message::Close => true,
        };
        about.then_some(message)
    }
}
