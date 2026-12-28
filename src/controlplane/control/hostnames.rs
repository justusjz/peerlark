//! As a lighthouse with `[dns.serve]`: which nodes have which hostname,
//! from the certificates of those that report to us, for the thread that
//! answers DNS queries (see `node::serve`).

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use arc_swap::ArcSwap;

use super::Control;

/// The names we answer for in one of our networks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hostnames {
    /// Our addresses there: queries to them get these names.
    pub own: Vec<IpAddr>,
    /// Lowercase, without a trailing dot.
    pub zone: String,
    /// By hostname, without the zone: the addresses of the nodes that have
    /// it, sorted.
    pub nodes: HashMap<String, Vec<IpAddr>>,
}

/// The current names, of each network with a zone: the control thread replaces them, and whoever
/// answers queries reads them.
pub type Published = Arc<ArcSwap<Vec<Hostnames>>>;

impl Control<'_, '_> {
    /// Publish the names to `published` from now on.
    pub fn publish_hostnames(&mut self, published: Published) {
        self.hostnames = Some(published);
        self.update_hostnames();
    }

    /// Publish the names if they changed: ours, and those of the nodes that
    /// report to us. Put together from scratch with every scan, so that no
    /// way for a node to leave, or for its certificate to change, can be
    /// missed.
    pub(super) fn update_hostnames(&self) {
        let Some(published) = &self.hostnames else {
            return;
        };
        let names = self.networks.iter().enumerate().filter_map(|(n, network)| {
            let mut nodes: HashMap<String, Vec<IpAddr>> = HashMap::new();
            let zone = network.dns_zone.clone()?;
            let ours = network.identity.certificate.tbs();
            let reporting = self.records.keys().copied();
            let reporting = reporting
                .filter(|&node| self.network_of(node) == Some(n))
                .filter_map(|node| self.peer_tbs(node));
            for tbs in reporting.chain([ours]) {
                for hostname in &tbs.hostnames {
                    nodes.entry(hostname.clone()).or_default().extend(tbs.ips());
                }
            }
            for addresses in nodes.values_mut() {
                addresses.sort();
                addresses.dedup();
            }
            let own = ours.ips().collect();
            Some(Hostnames { own, zone, nodes })
        });
        let names: Vec<_> = names.collect();
        if **published.load() != names {
            published.store(Arc::new(names));
        }
    }
}
