//! Contact keys and the lighthouses' part in hidden handshakes (see
//! "Hidden Handshake" and "Tokens" in docs/wire-format.md): our own keys,
//! the peers' from the lighthouses, the Query before a rekey, the endpoints
//! a lighthouse vouched for, and what a lighthouse vouches for.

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

/// How long a lighthouse vouches for an endpoint after the node showed
/// that it receives there: about as long as a token is good for.
const PROVEN_FOR: Duration = Duration::from_secs(120);
/// How long the answer to a Probe that asks for that counts.
const PROOF_WAIT: Duration = Duration::from_secs(5);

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

/// Lighthouse: where a node showed that it receives (see "Hole Punching"
/// in docs/wire-format.md). The endpoint of its tunnel to us alone shows
/// nothing: that follows the node's packets, which it can send from an
/// address it only spoofs.
#[derive(Default)]
pub(super) struct Proven {
    /// The address, and when the node showed it.
    at: Option<(SocketAddr, Instant)>,
    /// The Probe we sent to ask, if its answer still counts.
    asked: Option<Asked>,
}

struct Asked {
    addr: SocketAddr,
    /// What only who received the Probe can answer with.
    seq: u32,
    sent: Instant,
}

impl Proven {
    /// The node received at `addr`: it echoed a handshake's token from
    /// there, or answered our Probe to it.
    pub(super) fn shown(&mut self, addr: SocketAddr, now: Instant) {
        self.at = Some((addr, now));
    }

    /// Whether the node showed recently that it receives at `addr`.
    pub(super) fn holds(&self, addr: SocketAddr, now: Instant) -> bool {
        self.fresh(addr, now, PROVEN_FOR)
    }

    fn fresh(&self, addr: SocketAddr, now: Instant, within: Duration) -> bool {
        self.at
            .is_some_and(|(shown, at)| same_addr(shown, addr) && now < at + within)
    }

    /// The sequence number of a Probe to send to `addr`, the node's
    /// endpoint, if it's time to ask: nothing shows that the node receives
    /// there, or not for much longer, and no Probe is on its way.
    pub(super) fn ask(&mut self, addr: SocketAddr, now: Instant) -> Option<u32> {
        let asking = self
            .asked
            .as_ref()
            .is_some_and(|a| same_addr(a.addr, addr) && now < a.sent + PROOF_WAIT);
        if asking || self.fresh(addr, now, PROVEN_FOR / 2) {
            return None;
        }
        let mut seq = [0u8; 4];
        aws_lc_rs::rand::fill(&mut seq).expect("system randomness unavailable");
        let seq = u32::from_le_bytes(seq);
        let sent = now;
        self.asked = Some(Asked { addr, seq, sent });
        Some(seq)
    }

    /// A ProbeAck with `seq` arrived. Returns whether it answers the Probe
    /// we asked with: the node receives where that went.
    pub(super) fn answered(&mut self, seq: u32, now: Instant) -> bool {
        match self.asked.take() {
            Some(asked) if asked.seq == seq && now < asked.sent + PROOF_WAIT => {
                self.shown(asked.addr, now);
                true
            }
            asked => {
                self.asked = asked;
                false
            }
        }
    }
}

/// Endpoints lighthouses vouched for recently, by when. Each Punch is good
/// for one handshake (see `take`): an older lighthouse names an
/// address without knowing that the requester receives there (see
/// "Tokens" in docs/wire-format.md), so what one Punch makes us send
/// there is one message 2.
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

    /// Lighthouse: the UDP endpoint of `node`'s tunnel to us (none if
    /// relayed, or a WebSocket path).
    fn udp_endpoint(&self, node: Ipv6Addr) -> Option<SocketAddr> {
        let endpoint = self.shared.table.with_overlay(&node, |t| t.endpoint());
        match endpoint {
            Some(Endpoint::Udp(udp)) => Some(udp.remote),
            _ => None,
        }
    }

    /// Lighthouse: have `node` show that it receives at the endpoint of
    /// its tunnel to us, if nothing recent does: with a Probe to there,
    /// whose sequence number only who receives it can send back.
    pub(super) fn ask_for_proof(&mut self, node: Ipv6Addr, now: Instant) {
        let Some(addr) = self.udp_endpoint(node) else {
            return;
        };
        let asked = self.peers.get_mut(&node).map(|p| p.proven.ask(addr, now));
        if let Some(Some(seq)) = asked {
            self.send_through(node, &[addr], &Message::Probe { seq: Some(seq) }, now);
        }
    }

    /// Lighthouse: the endpoint of `node`'s tunnel to us, if we vouch for
    /// it in a Punch: only while the node showed that it receives there.
    pub(super) fn vouched_endpoint(&self, node: Ipv6Addr, now: Instant) -> Option<SocketAddr> {
        let addr = self.udp_endpoint(node)?;
        let proven = &self.peers.get(&node)?.proven;
        proven.holds(addr, now).then_some(addr)
    }

    /// Lighthouse: whether `node`'s ProbeAck answers the Probe we asked it
    /// with (see `ask_for_proof`).
    pub(super) fn proof_answered(&mut self, node: Ipv6Addr, seq: u32, now: Instant) -> bool {
        let peer = self.peers.get_mut(&node);
        peer.is_some_and(|p| p.proven.answered(seq, now))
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
    fn proof_of_an_endpoint() {
        let now = Instant::now();
        let (here, there): (SocketAddr, SocketAddr) = (
            "192.0.2.1:4242".parse().unwrap(),
            "192.0.2.2:4242".parse().unwrap(),
        );
        let mut proven = Proven::default();
        assert!(!proven.holds(here, now));
        // one Probe at a time, and only its answer counts, in time
        let seq = proven.ask(here, now).unwrap();
        assert_eq!(proven.ask(here, now + PROOF_WAIT / 2), None);
        assert!(!proven.answered(seq.wrapping_add(1), now));
        assert!(!proven.holds(here, now));
        assert!(proven.answered(seq, now));
        assert!(!proven.answered(seq, now));
        assert!(proven.holds(here, now) && !proven.holds(there, now));
        let late = proven.ask(there, now).unwrap();
        assert!(!proven.answered(late, now + PROOF_WAIT));
        assert!(!proven.holds(there, now + PROOF_WAIT));
        // asked again before it runs out, and gone without an answer
        assert_eq!(proven.ask(here, now + PROVEN_FOR / 2 - PROOF_WAIT), None);
        let again = proven.ask(here, now + PROVEN_FOR / 2).unwrap();
        assert!(proven.holds(here, now + PROVEN_FOR - PROOF_WAIT));
        assert!(!proven.holds(here, now + PROVEN_FOR));
        assert!(proven.answered(again, now + PROVEN_FOR / 2 + PROOF_WAIT / 2));
        assert!(proven.holds(here, now + PROVEN_FOR));
        // another address replaces it
        proven.shown(there, now);
        assert!(proven.holds(there, now) && !proven.holds(here, now));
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
