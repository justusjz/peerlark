//! Contact keys and the lighthouses' part in hidden handshakes (see
//! "Hidden Handshake" and "Tokens" in docs/wire-format.md): our own keys,
//! the peers' from the lighthouses, the Query before a rekey, and the
//! endpoints a lighthouse vouched for.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use zeroize::{Zeroize, Zeroizing};

use super::*;
use crate::controlplane::handshake::{ContactKey, OPEN_KEY};

/// How often we replace our contact key.
pub(super) const CONTACT_KEY_ROTATION: Duration = Duration::from_secs(3600);
/// How many of our contact keys we accept: the current one and the ones
/// before it, so that a key works for two rotations after it was
/// replaced.
const CONTACT_KEYS_KEPT: usize = 3;
/// How long we use a peer's contact key after the lighthouses gave it to
/// us: less than the time the peer accepts it after replacing it.
pub(super) const CONTACT_KEY_MAX_AGE: Duration = Duration::from_secs(3600);
const _: () = assert!(
    CONTACT_KEY_MAX_AGE.as_secs()
        <= CONTACT_KEY_ROTATION.as_secs() * (CONTACT_KEYS_KEPT as u64 - 1)
);
/// How long a rekey waits for the lighthouses' Answer with the peer's
/// contact key.
pub(super) const REKEY_QUERY_WAIT: Duration = Duration::from_secs(5);
/// How long a lighthouse's word for an endpoint waits for a handshake
/// from there.
const VOUCHED_FOR: Duration = Duration::from_secs(10);
/// Endpoints vouched for that we remember at most: Punches are limited by
/// the lighthouses, this only bounds memory.
const MAX_VOUCHED: usize = 1024;

/// Our contact keys, newest first. Never stored: a restarted node has new
/// ones. Wiped when they go, like the initiator's copy of a peer's: the
/// buffer has room for all of them from the start, so that it never moves
/// and leaves keys behind where `Zeroizing` can't reach.
pub(super) struct ContactKeys {
    keys: Zeroizing<Vec<ContactKey>>,
    next_rotation: Instant,
}

fn random_key() -> ContactKey {
    loop {
        let mut key = [0u8; 32];
        aws_lc_rs::rand::fill(&mut key).expect("system randomness unavailable");
        if key != OPEN_KEY {
            return key;
        }
    }
}

impl ContactKeys {
    pub(super) fn new(now: Instant) -> ContactKeys {
        let mut keys = Zeroizing::new(Vec::with_capacity(CONTACT_KEYS_KEPT + 1));
        keys.push(random_key());
        ContactKeys {
            keys,
            next_rotation: now + CONTACT_KEY_ROTATION,
        }
    }

    /// The key we report.
    pub(super) fn current(&self) -> ContactKey {
        self.keys[0]
    }

    /// The keys a hidden message 1 may be encrypted with, in the order to
    /// try them: ours, newest first, then the open key unless we require
    /// ours.
    pub(super) fn accepted(&self, require: bool) -> Zeroizing<Vec<ContactKey>> {
        let mut keys = Zeroizing::new(Vec::with_capacity(self.keys.len() + 1));
        keys.extend_from_slice(&self.keys);
        if !require {
            keys.push(OPEN_KEY);
        }
        keys
    }

    pub(super) fn next_rotation(&self) -> Instant {
        self.next_rotation
    }

    /// Replace the current key if it's time. Returns whether it was.
    pub(super) fn rotate(&mut self, now: Instant) -> bool {
        if now < self.next_rotation {
            return false;
        }
        self.keys.insert(0, random_key());
        for key in self.keys.iter_mut().skip(CONTACT_KEYS_KEPT) {
            key.zeroize();
        }
        self.keys.truncate(CONTACT_KEYS_KEPT);
        self.next_rotation = now + CONTACT_KEY_ROTATION;
        true
    }
}

/// Whether two underlay addresses are the same, whether IPv4 comes as
/// such or IPv4-mapped.
fn same_addr(a: SocketAddr, b: SocketAddr) -> bool {
    let canonical = |ip: IpAddr| ip.to_canonical();
    canonical(a.ip()) == canonical(b.ip()) && a.port() == b.port()
}

/// Endpoints lighthouses vouched for recently, by when. Each Punch is good
/// for one handshake (see `take`): the requester can have the lighthouse
/// name an address that isn't its own (see "Tokens" in
/// docs/wire-format.md), so what one Punch makes us send there is one
/// message 2.
#[derive(Default)]
pub(super) struct Vouched {
    addrs: HashMap<SocketAddr, Instant>,
}

impl Vouched {
    pub(super) fn insert(&mut self, addr: SocketAddr, now: Instant) {
        self.addrs.retain(|_, &mut at| now < at + VOUCHED_FOR);
        if self.addrs.len() < MAX_VOUCHED {
            self.addrs.insert(addr, now);
        }
    }

    /// The entry for `endpoint`, if it was vouched for recently.
    fn find(&self, endpoint: &Endpoint, now: Instant) -> Option<SocketAddr> {
        let Endpoint::Udp(udp) = endpoint else {
            return None;
        };
        self.addrs
            .iter()
            .find(|&(&addr, &at)| now < at + VOUCHED_FOR && same_addr(addr, udp.remote))
            .map(|(&addr, _)| addr)
    }

    /// Whether `endpoint` was vouched for recently, and no handshake used
    /// that yet.
    pub(super) fn contains(&self, endpoint: &Endpoint, now: Instant) -> bool {
        self.find(endpoint, now).is_some()
    }

    /// Use what a lighthouse said for `endpoint`, if it did recently: only
    /// once.
    pub(super) fn take(&mut self, endpoint: &Endpoint, now: Instant) -> bool {
        let found = self.find(endpoint, now);
        if let Some(addr) = found {
            self.addrs.remove(&addr);
        }
        found.is_some()
    }
}

impl Control<'_, '_> {
    /// Whether handshakes with `peer` are hidden with its contact key: for
    /// peers we find through the lighthouses, not those at fixed addresses
    /// (`[hosts]`, which includes the lighthouses), nor for us as a
    /// lighthouse (we have every node's key in its Report).
    pub(super) fn found_through_lighthouses(&self, peer: Ipv6Addr) -> bool {
        !self.is_lighthouse(peer) && self.host_addrs(peer).is_empty()
    }

    /// The key to start a hidden handshake with `peer` with, if any: the
    /// one the lighthouses gave us last, while it's fresh. Until the
    /// breaking release, we only start hidden handshakes with peers whose
    /// key we have (which shows that they support them).
    pub(super) fn contact_key_for(&self, peer: Ipv6Addr, now: Instant) -> Option<ContactKey> {
        if self.am_lighthouse_for(peer) {
            return self.records.get(&peer).and_then(|r| r.contact_key);
        }
        if !self.found_through_lighthouses(peer) {
            return None;
        }
        let (key, at) = self.peers.get(&peer)?.contact_key?;
        (now < at + CONTACT_KEY_MAX_AGE).then_some(key)
    }

    /// The lighthouses gave us `peer`'s contact key, or said it has none
    /// (e.g. it runs an older version): we trust them either way.
    pub(super) fn learn_contact_key(
        &mut self,
        peer: Ipv6Addr,
        key: Option<ContactKey>,
        now: Instant,
    ) {
        match key {
            Some(key) => self.peers.entry(peer).or_default().contact_key = Some((key, now)),
            None => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.contact_key = None;
                }
            }
        }
    }

    /// Rekey through `current`: for a peer found through the lighthouses,
    /// after asking them for its contact key (which changes when the peer
    /// restarts), with `rekey` so that they send no Punch.
    pub(super) fn rekey_after_query(&mut self, peer: Ipv6Addr, current: Endpoint, now: Instant) {
        if !self.uses_lighthouses_for(peer) || !self.found_through_lighthouses(peer) {
            self.rekey(peer, current, now);
            return;
        }
        let mut sent = false;
        for lighthouse in self.lighthouses_for(peer) {
            let query = Message::Query {
                overlay: peer,
                connect: false,
                rekey: true,
            };
            sent |= self.send_message(lighthouse, &query, now);
        }
        if !sent {
            // no lighthouse to ask: with the key we have, if it's fresh
            self.rekey(peer, current, now);
            return;
        }
        self.peers.entry(peer).or_default().pending_rekey = Some((current, now + REKEY_QUERY_WAIT));
    }

    /// An Answer for `peer` arrived: a rekey waiting for it goes ahead,
    /// with the key the Answer had (learned already), or plain without one.
    pub(super) fn answered_for_rekey(&mut self, peer: Ipv6Addr, now: Instant) {
        if let Some((current, _)) = self
            .peers
            .get_mut(&peer)
            .and_then(|p| p.pending_rekey.take())
            && !self.connecting(peer)
        {
            self.rekey(peer, current, now);
        }
    }

    /// Rekeys whose wait for the lighthouses ended: with the key we have, if
    /// it's still fresh.
    pub(super) fn rekey_timeouts(&mut self, now: Instant) {
        let due: Vec<(Ipv6Addr, Endpoint)> = self
            .peers
            .iter()
            .filter_map(|(&peer, p)| {
                let (current, deadline) = p.pending_rekey?;
                (now >= deadline).then_some((peer, current))
            })
            .collect();
        for (peer, current) in due {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.pending_rekey = None;
            }
            if !self.connecting(peer) {
                self.rekey(peer, current, now);
            }
        }
    }

    /// Replace our contact keys if it's time, and report the new ones to
    /// the lighthouses right away.
    pub(super) fn rotate_contact_key(&mut self, now: Instant) {
        for network in &mut self.networks {
            if network.contact_keys.rotate(now) {
                network.next_report = now;
            }
        }
    }

    /// A lighthouse vouched for `addr` (a Punch's `addr`): one handshake
    /// from there gets its message 2 without waiting for the token. The
    /// newest one in progress (an older one more likely has its token
    /// back, or was given up), or else the next to arrive; none while its
    /// source has more in progress than it gets under load (see
    /// `accept_new`).
    pub(super) fn vouch(&mut self, addr: SocketAddr, now: Instant) {
        let from_there =
            |e: &Endpoint| matches!(e, Endpoint::Udp(udp) if same_addr(udp.remote, addr));
        let source = Some(source_of(addr));
        let responding = || {
            let sessions = self.sessions.iter();
            sessions.filter(|(_, s)| matches!(s.role, Role::Responding) && s.finished_at.is_none())
        };
        let from_source = responding()
            .filter(|(_, s)| {
                let first = s.transport.endpoints().next();
                first.and_then(|e| e.remote()).map(source_of) == source
            })
            .count();
        let waiting = responding()
            .filter(|(_, s)| !s.spent)
            .filter_map(|(&id, s)| {
                let src = s.transport.endpoints().find(from_there)?;
                Some((s.transport.started(), id, src))
            })
            .max_by_key(|&(started, id, _)| (started, id));
        let Some((_, id, src)) = waiting else {
            self.vouched.insert(addr, now);
            return;
        };
        if from_source > MAX_RESPONDERS_PER_SOURCE {
            return;
        }
        if let Some(session) = self.sessions.get_mut(&id) {
            session.transport.vouch(&src);
        }
        self.flush(&id, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_keys_rotate() {
        let now = Instant::now();
        let mut keys = ContactKeys::new(now);
        let first = keys.current();
        assert_ne!(first, OPEN_KEY);
        assert_eq!(keys.accepted(false)[..], [first, OPEN_KEY]);
        assert_eq!(keys.accepted(true)[..], [first]);
        assert!(!keys.rotate(now + CONTACT_KEY_ROTATION / 2));
        let mut at = now;
        let mut all = vec![first];
        for _ in 0..4 {
            at = keys.next_rotation();
            assert!(keys.rotate(at));
            all.insert(0, keys.current());
        }
        // the newest three, newest first
        assert_eq!(keys.accepted(true)[..], all[..CONTACT_KEYS_KEPT]);
        assert_eq!(keys.next_rotation(), at + CONTACT_KEY_ROTATION);
    }

    #[test]
    fn vouched_endpoints_expire() {
        let now = Instant::now();
        let mut vouched = Vouched::default();
        vouched.insert("192.0.2.1:4242".parse().unwrap(), now);
        let v4 = Endpoint::from("192.0.2.1:4242".parse::<SocketAddr>().unwrap());
        let mapped = Endpoint::from("[::ffff:192.0.2.1]:4242".parse::<SocketAddr>().unwrap());
        let other = Endpoint::from("192.0.2.1:4243".parse::<SocketAddr>().unwrap());
        assert!(vouched.contains(&v4, now));
        assert!(vouched.contains(&mapped, now));
        assert!(!vouched.contains(&other, now));
        assert!(!vouched.contains(&v4, now + VOUCHED_FOR));
        // good for one handshake
        assert!(!vouched.take(&other, now));
        assert!(vouched.take(&mapped, now));
        assert!(!vouched.contains(&v4, now));
        assert!(!vouched.take(&v4, now));
        vouched.insert("192.0.2.1:4242".parse().unwrap(), now);
        assert!(!vouched.take(&v4, now + VOUCHED_FOR));
    }
}
