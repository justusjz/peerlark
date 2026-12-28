//! Nodes with addresses in both families (see `alt_path`).

use super::*;

const L4: &str = "203.0.113.1:4242";
const L6: &str = "[2001:db8:1::1]:4242";
const A4: &str = "198.51.100.2:30002";
const B4: &str = "198.51.100.3:30003";
const B6: &str = "[2001:db8:3::3]:4242";

/// `lighthouse_net` where the lighthouse and B have both families, and A
/// only IPv4. B reaches the lighthouse over IPv6 first; its IPv4 address is
/// behind a NAT, its IPv6 address behind a firewall.
fn dual_net(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    lighthouse_net(|i, s| {
        match i {
            0 => {
                s.addr = L4;
                s.aliases = vec![L6];
            }
            1 => s.hosts = vec![("fd00::1", vec![L4])],
            _ => {
                s.hosts = vec![("fd00::1", vec![L6])];
                s.addr = B6;
                s.aliases = vec!["192.168.3.10:4242"];
            }
        }
        f(i, s);
    })
}

/// B learns the lighthouse's IPv4 addresses, too: only now, so that its
/// tunnel is over IPv6.
fn tell_b(sim: &mut Sim, addrs: &'static [&'static str]) {
    sim.advance(Duration::from_secs(1));
    assert_eq!(path(sim, 2, 0).unwrap().remote(), Some(addr(L6)));
    let hosts = [L6].iter().chain(addrs).copied().collect::<Vec<_>>();
    sim.reload(2, false, move |s| s.hosts = vec![("fd00::1", hosts)]);
}

fn alt_addr(sim: &Sim) -> Option<SocketAddr> {
    sim.nodes[0].control.alt_addr(sim.nodes[2].overlay)
}

/// The lighthouses' and nodes' ReportAcks lose the fields of AltPath, as if
/// the lighthouse didn't know it.
fn old_lighthouse(sim: &mut Sim) {
    sim.tamper = Some(Box::new(|_, event| {
        if let ControlEvent::Message { message, .. } = event
            && let Some(Message::ReportAck { addr, .. }) = Message::decode(message)
        {
            let ack = Message::ReportAck {
                addr,
                alt_path: false,
                alt_addr: None,
            };
            *message = ack.encode()[1..].to_vec();
        }
    }));
}

#[test]
fn an_ipv4_only_peer_connects_directly() {
    for from in [1, 2] {
        let to = 3 - from;
        let mut sim = dual_net(|_, _| {});
        tell_b(&mut sim, &[L4]);
        sim.advance(Duration::from_secs(20));
        // the lighthouse knows both, and its tunnel didn't move
        assert_eq!(path(&sim, 0, 2).unwrap().remote(), Some(addr(B6)));
        assert_eq!(path(&sim, 2, 0).unwrap().remote(), Some(addr(L6)));
        assert_eq!(alt_addr(&sim), Some(addr(B4)));
        let b = sim.nodes[2].overlay;
        assert_eq!(sim.nodes[0].control.locate(b)[..2], [addr(B6), addr(B4)]);
        // so does B
        let ack = &sim.nodes[2].control.report_acks[&sim.nodes[0].overlay];
        assert_eq!((ack.addr, ack.alt_addr), (Some(addr(B6)), Some(addr(B4))));
        // and A gets through both NATs
        sim.send(from, to, b"hello");
        sim.advance(Duration::from_secs(3));
        assert_eq!(sim.payloads(to), [b"hello".to_vec()]);
        assert_eq!(path(&sim, 1, 2).unwrap().remote(), Some(addr(B4)));
        assert_eq!(path(&sim, 2, 1).unwrap().remote(), Some(addr(A4)));
    }
}

#[test]
fn old_lighthouses_get_no_alt_paths() {
    let mut sim = dual_net(|_, _| {});
    old_lighthouse(&mut sim);
    tell_b(&mut sim, &[L4]);
    sim.advance(Duration::from_secs(60));
    assert_eq!(alt_addr(&sim), None);
    assert!(!sim.nodes[2].opened.contains(&addr(L4)));
    // it's updated: within one Report
    sim.tamper = None;
    sim.advance(Duration::from_secs(11));
    assert_eq!(alt_addr(&sim), Some(addr(B4)));
    // and downgraded: they stop, and the address is forgotten
    old_lighthouse(&mut sim);
    sim.advance(Duration::from_secs(60));
    assert_eq!(alt_addr(&sim), None);
}

#[test]
fn addresses_that_dont_work_are_passed_over() {
    let mut sim = dual_net(|_, _| {});
    tell_b(&mut sim, &["203.0.113.99:4242", "203.0.113.98:4242", L4]);
    sim.advance(Duration::from_secs(70));
    assert_eq!(alt_addr(&sim), Some(addr(B4)));
    // and it stays with the one that does
    for _ in 0..12 {
        sim.advance(Duration::from_secs(10));
        assert_eq!(alt_addr(&sim), Some(addr(B4)));
    }
}

#[test]
fn the_newest_alt_path_counts() {
    let mut sim = dual_net(|_, _| {});
    tell_b(&mut sim, &[L4]);
    sim.advance(Duration::from_secs(2));
    let now = sim.now;
    let lighthouse = &mut sim.nodes[0].control;
    let tunnel = lighthouse
        .shared
        .table
        .with_overlay(&"fd00::3".parse().unwrap(), |t| t.id())
        .unwrap();
    let at = |a: &str| Endpoint::new(addr(a), None);
    lighthouse.handle_alt_path(tunnel, at("198.51.100.8:1"), 1 << 40, now);
    // late, or a copy of one whose original was lost
    lighthouse.handle_alt_path(tunnel, at("198.51.100.9:1"), (1 << 40) - 1, now);
    let relayed = Endpoint::Relay {
        relay: "fd00::9".parse().unwrap(),
        peer: "fd00::3".parse().unwrap(),
    };
    lighthouse.handle_alt_path(tunnel, relayed, 1 << 41, now);
    assert_eq!(alt_addr(&sim), Some(addr("198.51.100.8:1")));
}

#[test]
fn a_moved_node_has_no_old_alt_addr() {
    let mut sim = dual_net(|_, _| {});
    tell_b(&mut sim, &[L4]);
    sim.advance(Duration::from_secs(12));
    assert_eq!(alt_addr(&sim), Some(addr(B4)));
    // B moves to a network that only has IPv6
    let moved = addr("[2001:db8:7::3]:4242");
    let b = &mut sim.nodes[2];
    (b.addr, b.public) = (moved, None);
    b.aliases.clear();
    b.opened.clear();
    let now = sim.now;
    b.control.network_changed(now);
    sim.pump(2);
    sim.advance(Duration::from_millis(200));
    assert_eq!(path(&sim, 0, 2).unwrap().remote(), Some(moved));
    assert_eq!(alt_addr(&sim), None);
    // and to one with both
    let b = &mut sim.nodes[2];
    b.addr = addr("[2001:db8:8::3]:4242");
    b.aliases = vec![addr("192.168.8.10:4242")];
    b.public = Some(addr("198.51.100.88:30088"));
    b.opened.clear();
    let now = sim.now;
    b.control.network_changed(now);
    sim.pump(2);
    sim.advance(Duration::from_secs(1));
    assert_eq!(alt_addr(&sim), Some(addr("198.51.100.88:30088")));
}

#[test]
fn moving_to_the_other_family_is_quick() {
    // B's new network only has IPv4: the tunnels to the lighthouse and to
    // A's IPv6 address don't work from there
    let a6 = "[2001:db8:2::2]:4242";
    let mut sim = dual_net(|i, s| {
        if i == 1 {
            s.aliases = vec!["[2001:db8:2::2]:4242"];
            s.hosts = vec![("fd00::1", vec![L4, L6])];
        }
    });
    tell_b(&mut sim, &[L4]);
    sim.advance(Duration::from_secs(12));
    sim.send(2, 1, b"hello");
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.payloads(1), [b"hello".to_vec()]);
    let before = path(&sim, 2, 1).unwrap().remote().unwrap();
    assert!([addr(a6), addr(A4)].contains(&before));
    let b = &mut sim.nodes[2];
    b.addr = addr("192.168.8.10:4242");
    b.aliases.clear();
    b.public = Some(addr("198.51.100.88:30088"));
    b.opened.clear();
    let now = sim.now;
    b.control.network_changed(now);
    sim.pump(2);
    sim.advance(Duration::from_secs(2));
    assert_eq!(path(&sim, 2, 0).unwrap().remote(), Some(addr(L4)));
    assert_eq!(path(&sim, 2, 1).unwrap().remote(), Some(addr(A4)));
    sim.send(1, 2, b"found you");
    sim.advance(Duration::from_millis(200));
    assert_eq!(sim.payloads(2), [b"found you".to_vec()]);
}
