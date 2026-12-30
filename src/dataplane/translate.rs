//! Our address in the right network, for packets to its peers and through
//! its gateways.
//!
//! In several networks, we have an address in each. Where each network has a
//! TUN device of its own (see `node::devices`), the system chooses the right
//! one, and nothing here is used: a packet from the wrong one is dropped.
//! But Android and iOS have room for one device only. For a destination
//! behind a gateway, the system can't know in which network the gateway is,
//! and can't be told. For a peer's address, it may take the one in the same
//! network, but not always: the routes of Android's VPNs are in a table of
//! their own, without a source, and Linux then takes the device's first
//! IPv4 address, wherever the packet goes. The peer's network has nothing
//! to do with our other addresses, so such a packet gets our address there
//! instead, and the replies the application's again, which only knows that
//! one.
//!
//! Only the address changes, never the port. Two applications with the same
//! port, each at another of our addresses, that talk to the same port of the
//! same host get in each other's way: the last one to send gets the replies.
//! The system picks the ports, so that's rare.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

use super::firewall::TICKS_PER_SECOND;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
/// IPv6's fragment header; here also for the keys of fragments.
const FRAGMENT: u8 = 44;

/// More flows aren't translated: their packets are dropped.
const MAX: usize = 65536;

/// A flow as it is in the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    proto: u8,
    ours: IpAddr,
    theirs: IpAddr,
    /// The ports, or what identifies the flow otherwise: an echo's ID and
    /// 0, a fragmented packet's ID, or nothing.
    our_port: u16,
    their_port: u16,
}

struct Entry {
    /// The application's address.
    original: IpAddr,
    /// When the last packet came, in seconds.
    seen: AtomicU32,
}

/// The flows whose packets have another address of ours in the tunnel. Empty
/// unless we're in several networks with one device.
#[derive(Default)]
pub struct Translations {
    map: papaya::HashMap<Key, Entry>,
    len: AtomicUsize,
}

fn seconds(tick: u64) -> u32 {
    (tick / TICKS_PER_SECOND) as u32
}

/// How long a flow is remembered without packets, in seconds: longer than
/// the firewall does (see `firewall::timeout`).
fn timeout(proto: u8) -> u32 {
    match proto {
        TCP => 900,
        FRAGMENT => 30,
        _ => 240,
    }
}

impl Translations {
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Relaxed) == 0
    }

    /// Give a packet of ours the source address `ours` instead of its own.
    /// With `partial`, its transport checksum is only the pseudo-header's
    /// sum yet. `false` if it can't be: it's malformed, or there are too
    /// many flows.
    pub fn out(&self, packet: &mut [u8], partial: bool, ours: IpAddr, tick: u64) -> bool {
        let Some(parts) = Parts::of(packet) else {
            return false;
        };
        let (original, theirs) = addresses(packet);
        // a later fragment has no ports; the replies to the first one's
        // find the way
        if parts.first {
            let Some((our_port, their_port)) = parts.ports(packet, true) else {
                return false;
            };
            let key = Key {
                proto: parts.proto,
                ours,
                theirs,
                our_port,
                their_port,
            };
            if !self.remember(key, original, tick) {
                return false;
            }
            // an error about a packet to the application's address, which
            // had the other one in the tunnel
            if let Some(inner) = parts.embedded(packet)
                && addresses(&packet[inner..]).1 == original
            {
                parts.replace_embedded(packet, inner, false, ours);
            }
        }
        parts.replace(packet, true, ours, partial);
        true
    }

    fn remember(&self, key: Key, original: IpAddr, tick: u64) -> bool {
        let map = self.map.pin();
        let now = seconds(tick);
        match map.get(&key) {
            Some(entry) if entry.original == original => {
                if entry.seen.load(Ordering::Relaxed) != now {
                    entry.seen.store(now, Ordering::Relaxed);
                }
                return true;
            }
            Some(_) => {}
            None if self.len.load(Ordering::Relaxed) >= MAX => return false,
            None => {}
        }
        let entry = Entry {
            original,
            seen: AtomicU32::new(now),
        };
        if map.insert(key, entry).is_none() {
            self.len.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// A packet of ours comes from the right address already: so
    /// the replies are for that one, whoever had the ports before.
    pub fn as_is(&self, packet: &[u8]) {
        if self.is_empty() {
            return;
        }
        if let Some(key) = Key::of(packet, true)
            && self.map.pin().remove(&key).is_some()
        {
            // not below zero, should `expire` have counted meanwhile
            let _ = self
                .len
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        }
    }

    /// Give a packet for us that belongs to a flow of `out` the
    /// application's address again.
    pub fn back(&self, packet: &mut [u8], tick: u64) {
        if self.is_empty() {
            return;
        }
        let Some(parts) = Parts::of(packet) else {
            return;
        };
        let (theirs, ours) = addresses(packet);
        let fragment = parts.fragment.map(|(our_port, their_port)| Key {
            proto: FRAGMENT,
            ours,
            theirs,
            our_port,
            their_port,
        });
        let map = self.map.pin();
        let original = |key: Key| {
            let entry = map.get(&key)?;
            entry.seen.store(seconds(tick), Ordering::Relaxed);
            Some(entry.original)
        };
        if !parts.first {
            if let Some(to) = fragment.and_then(original) {
                parts.replace(packet, false, to, false);
            }
            return;
        }
        // an error about a packet of ours
        if let Some(inner) = parts.embedded(packet)
            && let Some(key) = Key::of(&packet[inner..], true)
            && key.ours == ours
        {
            if let Some(to) = original(key) {
                parts.replace_embedded(packet, inner, true, to);
                parts.replace(packet, false, to, false);
            }
            return;
        }
        let Some((our_port, their_port)) = parts.ports(packet, false) else {
            return;
        };
        let to = original(Key {
            proto: parts.proto,
            ours,
            theirs,
            our_port,
            their_port,
        });
        if let Some(to) = to {
            if let Some(fragment) = fragment {
                self.remember(fragment, to, tick);
            }
            parts.replace(packet, false, to, false);
        }
    }

    /// Forget the flows without packets for a while.
    pub fn expire(&self, tick: u64) {
        if self.is_empty() {
            return;
        }
        let now = seconds(tick);
        let map = self.map.pin();
        map.retain(|key, entry| {
            let idle = now.saturating_sub(entry.seen.load(Ordering::Relaxed));
            idle < timeout(key.proto)
        });
        // counted again rather than by what `retain` removed: it may ask
        // about an entry twice, when the table grows meanwhile, and a
        // count too low would wrap around one day
        self.len.store(map.len(), Ordering::Relaxed);
    }
}

/// Undo `Translations::out` for a packet that isn't sent after all: what
/// the application is told about it has to have its address.
pub fn undo(packet: &mut [u8], original: IpAddr, partial: bool) {
    if let Some(parts) = Parts::of(packet) {
        parts.replace(packet, true, original, partial);
    }
}

impl Key {
    /// The flow of `packet`, from us (`outbound`) or to us. `None` for a
    /// later fragment, which doesn't say.
    fn of(packet: &[u8], outbound: bool) -> Option<Key> {
        let parts = Parts::of(packet).filter(|p| p.first)?;
        let (our_port, their_port) = parts.ports(packet, outbound)?;
        let (src, dst) = addresses(packet);
        let (ours, theirs) = if outbound { (src, dst) } else { (dst, src) };
        Some(Key {
            proto: parts.proto,
            ours,
            theirs,
            our_port,
            their_port,
        })
    }
}

/// The source and destination of a packet whose header is complete (see
/// `Parts::of`).
fn addresses(packet: &[u8]) -> (IpAddr, IpAddr) {
    if packet[0] >> 4 == 4 {
        let at = |i: usize| <[u8; 4]>::try_from(&packet[i..i + 4]).unwrap();
        (Ipv4Addr::from(at(12)).into(), Ipv4Addr::from(at(16)).into())
    } else {
        let at = |i: usize| <[u8; 16]>::try_from(&packet[i..i + 16]).unwrap();
        (Ipv6Addr::from(at(8)).into(), Ipv6Addr::from(at(24)).into())
    }
}

/// Where a packet's parts are.
struct Parts {
    /// The transport protocol, and where its header starts.
    proto: u8,
    at: usize,
    /// Whether it has the transport header: it's not a later fragment.
    first: bool,
    /// The ID, if it's a fragment.
    fragment: Option<(u16, u16)>,
}

impl Parts {
    /// `None` if a header isn't complete.
    fn of(packet: &[u8]) -> Option<Parts> {
        let word = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
        if packet.first()? >> 4 == 4 {
            let at = usize::from(packet[0] & 0x0f) * 4;
            if at < 20 || packet.len() < at {
                return None;
            }
            let flags = word(6)?;
            let (more, offset) = (flags & 0x2000 != 0, flags & 0x1fff);
            return Some(Parts {
                proto: packet[9],
                at,
                first: offset == 0,
                fragment: (more || offset != 0).then_some((word(4)?, 0)),
            });
        }
        if packet.len() < 40 {
            return None;
        }
        let (mut proto, mut at) = (packet[6], 40);
        let (mut first, mut fragment) = (true, None);
        // as many extension headers as the firewall looks through at most
        for _ in 0..8 {
            let len = match proto {
                0 | 43 | 60 => 8 * (usize::from(*packet.get(at + 1)?) + 1),
                FRAGMENT => {
                    first = word(at + 2)? & 0xfff8 == 0;
                    fragment = Some((word(at + 4)?, word(at + 6)?));
                    8
                }
                _ => break,
            };
            proto = packet[at];
            at += len;
            if !first {
                break;
            }
        }
        Some(Parts {
            proto,
            at,
            first,
            fragment,
        })
    }

    /// What identifies the flow besides the addresses, ours first (see
    /// `Key`).
    fn ports(&self, packet: &[u8], outbound: bool) -> Option<(u16, u16)> {
        let word = |at: usize| {
            let bytes = packet.get(self.at + at..self.at + at + 2)?;
            Some(u16::from_be_bytes(bytes.try_into().unwrap()))
        };
        match self.proto {
            TCP | UDP => {
                let (src, dst) = (word(0)?, word(2)?);
                Some(if outbound { (src, dst) } else { (dst, src) })
            }
            ICMP | ICMPV6 => match (self.proto, *packet.get(self.at)?) {
                (ICMP, 0 | 8) | (ICMPV6, 128 | 129) => Some((word(4)?, 0)),
                _ => Some((0, 0)),
            },
            _ => Some((0, 0)),
        }
    }

    /// Where the packet starts that an ICMP error is about.
    fn embedded(&self, packet: &[u8]) -> Option<usize> {
        let error = match (self.proto, *packet.get(self.at)?) {
            (ICMP, 3 | 11 | 12) => packet[0] >> 4 == 4,
            (ICMPV6, 1..=4) => packet[0] >> 4 == 6,
            _ => false,
        };
        let inner = self.at + 8;
        (error
            && packet.get(inner).is_some_and(|b| b >> 4 == packet[0] >> 4)
            && Parts::of(&packet[inner..]).is_some())
        .then_some(inner)
    }

    /// Where the checksum is that covers the addresses, too (in the
    /// pseudo-header).
    fn checksum(&self) -> Option<usize> {
        let offset = match self.proto {
            TCP => 16,
            UDP => 6,
            ICMPV6 => 2,
            _ => return None,
        };
        self.first.then_some(self.at + offset)
    }

    /// Change the source (or the destination) to `to`, and the checksums
    /// with it.
    fn replace(&self, packet: &mut [u8], source: bool, to: IpAddr, partial: bool) {
        let Some(change) = write_address(packet, source, to) else {
            return;
        };
        let Some(at) = self.checksum() else {
            return;
        };
        let Some(field) = packet.get_mut(at..at + 2) else {
            return;
        };
        let old = u16::from_be_bytes([field[0], field[1]]);
        let new = match partial {
            // the sum itself
            true => fold(u32::from(old) + u32::from(change)),
            // UDP over IPv4 without a checksum
            false if self.proto == UDP && old == 0 => return,
            false => match adjusted(old, change) {
                0 if self.proto == UDP => 0xffff,
                new => new,
            },
        };
        field.copy_from_slice(&new.to_be_bytes());
    }

    /// Change the source (or the destination) of the packet at `inner`,
    /// which an ICMP error is about. ICMPv6's checksum covers it. ICMP's
    /// does, too, but the inner header's own checksum makes up for the
    /// change.
    fn replace_embedded(&self, packet: &mut [u8], inner: usize, source: bool, to: IpAddr) {
        let Some(change) = write_address(&mut packet[inner..], source, to) else {
            return;
        };
        if self.proto == ICMPV6 {
            let field = &mut packet[self.at + 2..self.at + 4];
            let new = adjusted(u16::from_be_bytes([field[0], field[1]]), change);
            field.copy_from_slice(&new.to_be_bytes());
        }
    }
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// A checksum after the sum of what it covers changed by `change` (RFC
/// 1624).
fn adjusted(checksum: u16, change: u16) -> u16 {
    !fold(u32::from(!checksum) + u32::from(change))
}

/// Write the source (or destination) address, and IPv4's header checksum;
/// returns by how much the sum of the addresses changed. `None` if it's of
/// the other family.
fn write_address(packet: &mut [u8], source: bool, to: IpAddr) -> Option<u16> {
    let v4 = packet[0] >> 4 == 4;
    let (at, octets) = match to {
        IpAddr::V4(a) if v4 => (12, a.octets().to_vec()),
        IpAddr::V6(a) if !v4 => (8, a.octets().to_vec()),
        _ => return None,
    };
    let at = if source { at } else { at + octets.len() };
    let field = &mut packet[at..at + octets.len()];
    let mut change = 0u32;
    for (old, new) in field
        .as_chunks::<2>()
        .0
        .iter()
        .zip(octets.as_chunks::<2>().0)
    {
        change += u32::from(!u16::from_be_bytes(*old)) + u32::from(u16::from_be_bytes(*new));
    }
    field.copy_from_slice(&octets);
    let change = fold(change);
    if v4 {
        let new = adjusted(u16::from_be_bytes([packet[10], packet[11]]), change);
        packet[10..12].copy_from_slice(&new.to_be_bytes());
    }
    Some(change)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{icmp, segment};

    const V4: [&str; 3] = ["10.1.0.2", "10.2.0.2", "192.168.7.9"];
    const V6: [&str; 3] = ["fd0a::2", "fd0b::2", "2001:db8::9"];

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A packet with correct checksums.
    fn packet(src: IpAddr, dst: IpAddr, proto: u8, transport: &[u8]) -> Vec<u8> {
        let mut p = match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut p = vec![0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 64, proto, 0, 0];
                p.extend(src.octets());
                p.extend(dst.octets());
                p
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut p = vec![0x60, 0, 0, 0, 0, 0, proto, 64];
                p.extend(src.octets());
                p.extend(dst.octets());
                p
            }
            _ => unreachable!(),
        };
        p.extend(transport);
        let len = p.len();
        segment::set_ip_length(&mut p, len);
        complete(&mut p);
        p
    }

    fn complete(p: &mut [u8]) {
        let parts = Parts::of(p).unwrap();
        let at = match parts.checksum() {
            Some(at) => at,
            None if parts.proto == ICMP => parts.at + 2,
            None => return,
        };
        p[at..at + 2].fill(0);
        let sum = match parts.proto {
            ICMP => 0,
            proto => segment::pseudo_header_sum(p, proto, p.len() - parts.at),
        };
        let sum = segment::checksum(&p[parts.at..], sum.into());
        p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    }

    fn assert_valid(p: &[u8]) {
        let mut expected = p.to_vec();
        if p[0] >> 4 == 4 {
            segment::set_ipv4_header_checksum(&mut expected);
        }
        complete(&mut expected);
        assert_eq!(p, expected);
    }

    fn ports(src: u16, dst: u16, len: usize) -> Vec<u8> {
        let mut t = [src.to_be_bytes(), dst.to_be_bytes()].concat();
        t.resize(len, 0x5a);
        t
    }

    #[test]
    fn there_and_back() {
        for addresses in [V4, V6] {
            let [app, ours, host] = addresses.map(ip);
            let (request, reply) = match host {
                IpAddr::V4(_) => ((ICMP, 8), (ICMP, 0)),
                IpAddr::V6(_) => ((ICMPV6, 128), (ICMPV6, 129)),
            };
            let echo = |t: u8| vec![t, 0, 0, 0, 7, 7, 0, 1, 9, 9, 9];
            for (proto, there, back) in [
                (TCP, ports(5000, 443, 33), ports(443, 5000, 40)),
                (UDP, ports(5000, 53, 21), ports(53, 5000, 9)),
                (request.0, echo(request.1), echo(reply.1)),
                // e.g. GRE
                (47, vec![0; 8], vec![1; 8]),
            ] {
                let t = Translations::default();
                let sent = packet(app, host, proto, &there);
                let mut p = sent.clone();
                assert!(t.out(&mut p, false, ours, 0));
                assert_eq!(p, packet(ours, host, proto, &there));
                assert_valid(&p);
                // not sent after all
                undo(&mut p, app, false);
                assert_eq!(p, sent);
                let mut p = packet(host, ours, proto, &back);
                t.back(&mut p, 1);
                assert_eq!(p, packet(host, app, proto, &back));
                assert_valid(&p);
            }
        }
    }

    /// Only the flow's packets change, until it's forgotten, or its ports
    /// are used from the right address.
    #[test]
    fn others_stay_as_they_are() {
        let [app, ours, host] = V4.map(ip);
        let t = Translations::default();
        let there = packet(app, host, UDP, &ports(5000, 53, 12));
        assert!(t.out(&mut there.clone(), false, ours, 0));
        for other in [
            packet(host, ours, UDP, &ports(53, 5001, 12)),
            packet(host, ours, UDP, &ports(54, 5000, 12)),
            packet(host, ours, TCP, &ports(53, 5000, 20)),
            packet(ip("192.168.7.8"), ours, UDP, &ports(53, 5000, 12)),
            vec![0x45, 0, 0],
            vec![0x60; 41],
        ] {
            let mut p = other.clone();
            t.back(&mut p, 1);
            assert_eq!(p, other);
        }
        let reply = packet(host, ours, UDP, &ports(53, 5000, 12));
        let changes = |t: &Translations| {
            let mut p = reply.clone();
            t.back(&mut p, 10);
            p != reply
        };
        assert!(changes(&t));
        t.expire(100);
        assert!(changes(&t));
        t.expire(10 + 240 * TICKS_PER_SECOND);
        assert!(!changes(&t) && t.is_empty());
        assert!(t.out(&mut there.clone(), false, ours, 0));
        t.as_is(&packet(ours, host, UDP, &ports(5000, 53, 12)));
        assert!(!changes(&t) && t.is_empty());
    }

    /// The kernel leaves the checksum to us: only the pseudo-header's sum
    /// is there.
    #[test]
    fn partial_checksums() {
        for addresses in [V4, V6] {
            let [app, ours, host] = addresses.map(ip);
            let partial = |src| {
                let mut p = packet(src, host, TCP, &ports(5000, 443, 30));
                let parts = Parts::of(&p).unwrap();
                let sum = segment::pseudo_header_sum(&p, TCP, p.len() - parts.at);
                let at = parts.checksum().unwrap();
                p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
                p
            };
            let t = Translations::default();
            let mut p = partial(app);
            assert!(t.out(&mut p, true, ours, 0));
            assert_eq!(p, partial(ours));
            undo(&mut p, app, true);
            assert_eq!(p, partial(app));
        }
    }

    /// Errors find the way back by the packet they're about, whoever sends
    /// them; and ours have the address in the tunnel.
    #[test]
    fn icmp_errors() {
        for (addresses, router) in [(V4, "192.168.7.1"), (V6, "2001:db8::1")] {
            let [app, ours, host] = addresses.map(ip);
            let router = ip(router);
            let t = Translations::default();
            let there = packet(app, host, UDP, &ports(5000, 53, 400));
            let mut sent = there.clone();
            assert!(t.out(&mut sent, false, ours, 0));
            // from a router to the packet's source, with these addresses
            let error = |about: &[u8], from: IpAddr, to: IpAddr| {
                let mut p = icmp::too_big(about, 1280);
                let parts = Parts::of(&p).unwrap();
                parts.replace(&mut p, true, from, false);
                parts.replace(&mut p, false, to, false);
                assert_valid(&p);
                p
            };
            let mut p = error(&sent, router, ours);
            t.back(&mut p, 1);
            assert_valid(&p);
            let mut expected = error(&there, router, app);
            // the checksum of the packet inside is the one it was sent with
            let at = |p: &[u8]| Parts::of(p).unwrap().at + 8;
            let inner = at(&expected);
            let udp = Parts::of(&there).unwrap().at + 6;
            expected[inner + udp..inner + udp + 2].copy_from_slice(&sent[udp..udp + 2]);
            complete(&mut expected);
            assert_eq!(p, expected);

            // ours, about the reply
            let mut reply = packet(host, ours, UDP, &ports(53, 5000, 400));
            t.back(&mut reply, 1);
            let mut p = error(&reply, app, host);
            assert!(t.out(&mut p, false, ours, 0));
            assert_valid(&p);
            let inner = at(&p);
            assert_eq!(super::addresses(&p[inner..]), (host, ours));
            assert_eq!(super::addresses(&p), (ours, host));
        }
    }

    #[test]
    fn fragments() {
        let [app, ours, host] = V4.map(ip);
        let t = Translations::default();
        let there = packet(app, host, UDP, &ports(5000, 53, 40));
        let fragments = |p: &[u8]| {
            let mut fragments = Vec::new();
            assert!(segment::fragment_ipv4(p, 48, |f| fragments.push(f.to_vec())));
            assert!(fragments.len() > 1);
            fragments
        };
        let expected = packet(ours, host, UDP, &ports(5000, 53, 40));
        for (mut p, expected) in fragments(&there).into_iter().zip(fragments(&expected)) {
            assert!(t.out(&mut p, false, ours, 0));
            assert_eq!(p, expected);
        }
        let reply = |to| packet(host, to, UDP, &ports(53, 5000, 40));
        for (mut p, expected) in fragments(&reply(ours))
            .into_iter()
            .zip(fragments(&reply(app)))
        {
            t.back(&mut p, 0);
            assert_eq!(p, expected);
        }
    }

    #[test]
    fn not_more_than_the_limit() {
        let [app, ours, host] = V4.map(ip);
        let t = Translations::default();
        t.len.store(MAX, Ordering::Relaxed);
        let there = packet(app, host, UDP, &ports(5000, 53, 12));
        let mut p = there.clone();
        assert!(!t.out(&mut p, false, ours, 0));
        assert_eq!(p, there);
    }
}
