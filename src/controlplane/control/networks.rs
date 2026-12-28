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
    dataplane::multicast::Configured,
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
}

/// The addresses that are `identity`'s network's: those its CAs may sign
/// for. Nothing if one of the CAs may sign for any address.
fn scope(identity: &Identity) -> Option<Vec<Prefix>> {
    identity.anchors.networks()
}

/// Why a node can't be in all of these networks at once, if so: with
/// several, every address must be one network's.
pub fn networks_error<'i>(
    networks: impl IntoIterator<Item = (Option<&'i str>, &'i Identity)>,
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
    for (name, identity) in networks {
        let this = describe(name);
        let Some(scope) = scope(identity) else {
            return Some(format!(
                "{this} has a CA that may sign for any address (or none, only pinned \
                 certificates): with several networks, each one's CAs must be restricted to its \
                 own (see peerlark restrict-ca)"
            ));
        };
        for address in &identity.certificate.tbs().addresses {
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
    pub(super) fn new(settings: NetworkSettings, now: Instant) -> (Network, Vec<Configured>) {
        let NetworkSettings {
            name,
            identity,
            lighthouse,
            relay,
            rules,
            segments,
        } = settings;
        let network = Network {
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
            certificate_generation: 0,
            // connect to the lighthouses and relays right away
            next_report: now,
            next_registration: now,
        };
        (network, segments)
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

impl Control<'_, '_> {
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
        self.shared.addressing.own.contains(addr.to_canonical())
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
