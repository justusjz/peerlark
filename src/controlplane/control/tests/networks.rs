//! A node in several networks: each works like the only one, and nothing
//! gets from one to the other.

use super::*;

const LIGHTHOUSE_A: usize = 0;
const LIGHTHOUSE_B: usize = 1;
/// In both networks: fd0a::2 and fd0b::2.
const BOTH: usize = 2;
const IN_A: usize = 3;
const IN_B: usize = 4;

/// Our node's address in network B.
fn both_in_b() -> Ipv6Addr {
    "fd0b::2".parse().unwrap()
}

/// `spec`, in network A (fd0a::/64) or B (fd0b::/64), with the lighthouse
/// at `::1`.
fn in_network(ca: usize, spec: NodeSpec) -> NodeSpec {
    let lighthouse = ["fd0a::1", "fd0b::1"][ca].parse().unwrap();
    NodeSpec {
        issuer: ca,
        trusted: vec![(ca, None)],
        ca_networks: vec![(ca, ["fd0a::/64", "fd0b::/64"][ca])],
        lighthouse: Lighthouses {
            lighthouses: vec![lighthouse],
            ..Lighthouses::default()
        },
        ..spec
    }
}

/// Two networks, each with a lighthouse that is a relay, too, and a node;
/// and a node in both.
fn two_networks(f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let lighthouse = |ca, overlay, addr| NodeSpec {
        hosts: vec![],
        lighthouse: Lighthouses {
            am_lighthouse: true,
            ..Lighthouses::default()
        },
        relay: Relays {
            relays: vec![],
            am_relay: true,
        },
        ..in_network(ca, spec(overlay, addr, overlay, addr))
    };
    let (a, b) = (("fd0a::1", "10.0.0.1:4242"), ("fd0b::1", "10.0.0.2:4242"));
    let mut specs = vec![
        lighthouse(0, a.0, a.1),
        lighthouse(1, b.0, b.1),
        NodeSpec {
            hosts: vec![(a.0, vec![a.1]), (b.0, vec![b.1])],
            further: vec![in_network(1, spec("fd0b::2", "10.0.0.3:4242", b.0, b.1))],
            ..in_network(0, spec("fd0a::2", "10.0.0.3:4242", a.0, a.1))
        },
        in_network(0, spec("fd0a::3", "10.0.0.4:4242", a.0, a.1)),
        in_network(1, spec("fd0b::3", "10.0.0.5:4242", b.0, b.1)),
    ];
    for (i, spec) in specs.iter_mut().enumerate() {
        f(i, spec);
    }
    Sim::new(specs)
}

/// Like `Sim::send_to`, but from `src`.
fn send_from(sim: &mut Sim, from: usize, src: Ipv6Addr, to: Ipv6Addr, payload: &[u8]) {
    sim.send_packet(from, ipv6(src, to, payload));
}

fn identities<'s>(sim: &Sim, specs: &'s [NodeSpec]) -> Vec<(Option<&'s str>, Identity)> {
    let named = specs.iter().enumerate();
    named
        .map(|(i, s)| ((i > 0).then_some(s.overlay), make_identity(&sim.cas, s)))
        .collect()
}

#[test]
fn a_node_works_in_both_networks() {
    let mut sim = two_networks(|_, s| hiding(s));
    // the further network's settings are the whole node's
    hiding(&mut sim.nodes[BOTH].spec.further[0]);
    sim.reload(BOTH, false, |_| {});
    sim.advance(Duration::from_secs(6));
    // each lighthouse knows it by its address there, with other contact
    // keys: nobody can tell by them that it's the same node
    let (a, b) = (sim.nodes[BOTH].overlay, both_in_b());
    let key = |i: usize, addr| sim.nodes[i].control.records[&addr].contact_key;
    assert!(key(LIGHTHOUSE_A, a).is_some() && key(LIGHTHOUSE_B, b).is_some());
    assert_ne!(key(LIGHTHOUSE_A, a), key(LIGHTHOUSE_B, b));
    assert!(!sim.nodes[LIGHTHOUSE_A].control.records.contains_key(&b));
    assert!(!sim.nodes[LIGHTHOUSE_B].control.records.contains_key(&a));
    // it connects to the peers in both
    let (peer_a, peer_b) = (sim.nodes[IN_A].overlay, sim.nodes[IN_B].overlay);
    sim.send_to(BOTH, peer_a, b"to A");
    send_from(&mut sim, BOTH, b, peer_b, b"to B");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(IN_A), [b"to A".to_vec()]);
    assert_eq!(sim.payloads(IN_B), [b"to B".to_vec()]);
    // with hidden handshakes, by the key each lighthouse gave out
    assert_eq!(hidden_tunnels(&sim, BOTH, IN_A), [true]);
    assert_eq!(hidden_tunnels(&sim, BOTH, IN_B), [true]);
    sim.send_to(IN_A, a, b"from A");
    sim.send_to(IN_B, b, b"from B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(BOTH), [b"from A".to_vec(), b"from B".to_vec()]);
    // and shows them by network
    let status = sim.nodes[BOTH].control.status(sim.now);
    assert_eq!(status.node.addresses, ["fd0a::2/64"]);
    assert_eq!(status.networks.len(), 1);
    assert_eq!(status.networks[0].name, "network of fd0b::2");
    assert_eq!(status.networks[0].node.addresses, ["fd0b::2/64"]);
    let network = |addr: &str| {
        let mut peers = status.peers.iter();
        peers.find(|p| p.address == addr).unwrap().network.clone()
    };
    assert_eq!(network("fd0a::3"), None);
    assert_eq!(network("fd0b::3"), Some("network of fd0b::2".into()));
}

/// Peers find the node, too, and it answers with the right certificate,
/// with plain and hidden handshakes.
#[test]
fn a_node_is_reached_in_both_networks() {
    for hide in [false, true] {
        let mut sim = two_networks(|_, s| {
            if hide {
                hiding(s);
                s.further.iter_mut().for_each(hiding);
            }
        });
        sim.advance(Duration::from_secs(6));
        let a = sim.nodes[BOTH].overlay;
        sim.send_to(IN_B, both_in_b(), b"from B");
        sim.advance(Duration::from_secs(2));
        sim.send_to(IN_A, a, b"from A");
        sim.advance(Duration::from_secs(2));
        assert_eq!(sim.payloads(BOTH), [b"from B".to_vec(), b"from A".to_vec()]);
        assert_eq!(hidden_tunnels(&sim, BOTH, IN_A), [hide]);
        assert_eq!(hidden_tunnels(&sim, BOTH, IN_B), [hide]);
        // IN_B got the certificate for network B
        let peer = &sim.nodes[IN_B].control.peers[&both_in_b()];
        let tbs = peer.tunnels[0].peer_certificate.tbs();
        assert_eq!(tbs.address(), both_in_b());
        assert!(!tbs.has_address(a));
    }
}

/// A group is only what the network's own CA says: B's CA can't put anyone
/// into A's groups.
#[test]
fn rules_count_in_their_network_only() {
    let admins = |s: &mut NodeSpec| {
        s.rules.inbound[0].peers = Peers::Groups(vec!["admin".into()]);
    };
    let mut sim = two_networks(|i, s| match i {
        BOTH => {
            admins(s);
            s.further[0].rules.inbound.clear();
        }
        _ => s.groups = vec!["admin"],
    });
    sim.advance(Duration::from_secs(6));
    let a = sim.nodes[BOTH].overlay;
    sim.send_to(IN_A, a, b"from A");
    sim.send_to(IN_B, both_in_b(), b"from B");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.tunnels(BOTH, IN_B), 1);
    assert_eq!(sim.payloads(BOTH), [b"from A".to_vec()]);
    // a reload gives the rules to the right tunnels, too
    sim.reload(BOTH, false, |s| {
        s.rules.inbound.clear();
        s.further[0].rules = allow_all();
        admins(&mut s.further[0]);
    });
    sim.send_to(IN_A, a, b"again from A");
    sim.send_to(IN_B, both_in_b(), b"again from B");
    sim.advance(Duration::from_secs(1));
    let expected = [b"from A".to_vec(), b"again from B".to_vec()];
    assert_eq!(sim.payloads(BOTH), expected);
}

/// The node isn't a way from one network into the other, even with routes
/// through it, and rules that allow everything.
#[test]
fn nothing_passes_between_the_networks() {
    let mut sim = two_networks(|i, s| match i {
        IN_A => s.routes = vec![("fd0b::/64", "fd0a::2")],
        IN_B => s.routes = vec![("fd0a::/64", "fd0b::2")],
        // it even serves them, and has a route for more of B through A
        BOTH => {
            s.routes = vec![("fd0b::/48", "fd0a::3")];
            s.further[0].ca_networks = vec![(1, "fd0b::/48")];
            let everything = || Some(vec!["::/0".parse().unwrap()]);
            s.rules.inbound[0].local = everything();
            s.further[0].rules.inbound[0].local = everything();
        }
        _ => {}
    });
    sim.advance(Duration::from_secs(6));
    let peers = [IN_A, IN_B].map(|i| sim.nodes[i].overlay);
    let (a, b) = (sim.nodes[BOTH].overlay, both_in_b());
    // the tunnels are up
    sim.send_to(IN_A, a, b"x");
    sim.send_to(IN_B, b, b"x");
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.payloads(BOTH).len(), 2);
    let dropped = |sim: &Sim| sim.nodes[BOTH].rx.wrong_destination;
    // to its address in the other network, and to who is there
    let before = dropped(&sim);
    for to in [b, peers[1]] {
        sim.send_to(IN_A, to, b"from A into B");
    }
    for to in [a, peers[0]] {
        sim.send_to(IN_B, to, b"from B into A");
    }
    sim.advance(Duration::from_secs(1));
    assert_eq!(dropped(&sim) - before, 4);
    assert_eq!(sim.payloads(BOTH).len(), 2);
    // nor does it send for a peer in one into the other, as a served
    // network's
    let before = sim.nodes[BOTH].tx.bad_source;
    send_from(&mut sim, BOTH, peers[0], peers[1], b"forwarded into B");
    // or by a route, to an address in B, although none of its peers
    let elsewhere = "fd0b:0:0:7::1".parse().unwrap();
    sim.send_to(BOTH, elsewhere, b"for B through A");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.nodes[BOTH].tx.bad_source - before, 2);
    assert!(sim.payloads(IN_A).is_empty() && sim.payloads(IN_B).is_empty());
}

/// As a lighthouse and relay of both, the node keeps them apart.
#[test]
fn a_lighthouse_of_both_introduces_nobody_across() {
    let serves = |s: &mut NodeSpec| {
        s.lighthouse = Lighthouses {
            am_lighthouse: true,
            ..Lighthouses::default()
        };
        s.relay.am_relay = true;
    };
    let mut sim = two_networks(|i, s| match i {
        BOTH => {
            serves(s);
            serves(&mut s.further[0]);
        }
        IN_A | IN_B => {
            let both = ["fd0a::2", "fd0b::2"][i - IN_A];
            s.hosts = vec![(both, vec!["10.0.0.3:4242"])];
            s.lighthouse.lighthouses = vec![both.parse().unwrap()];
            s.relay.relays = vec![both.parse().unwrap()];
            s.hostnames = vec!["web"];
        }
        _ => {}
    });
    let published = hostnames::Published::default();
    let control = &mut sim.nodes[BOTH].control;
    control.publish_hostnames(published.clone());
    sim.advance(Duration::from_secs(6));
    let peers = [IN_A, IN_B].map(|i| sim.nodes[i].overlay);
    // both nodes have the name `web`: each network has its own
    let web = |n: usize| {
        let names = published.load();
        let names = &names[n];
        assert_eq!(
            names.own,
            [["fd0a::2", "fd0b::2"][n].parse::<IpAddr>().unwrap()]
        );
        names.nodes.get("web").cloned()
    };
    for (n, peer) in peers.into_iter().enumerate() {
        assert_eq!(web(n), Some(vec![IpAddr::from(peer)]));
    }
    let control = &sim.nodes[BOTH].control;
    for peer in peers {
        assert!(control.records.contains_key(&peer));
        assert!(control.registrations.contains_key(&peer));
    }
    sim.send_to(IN_A, peers[1], b"into B");
    sim.send_to(IN_B, peers[0], b"into A");
    sim.advance(Duration::from_secs(4));
    assert_eq!(sim.tunnels(IN_A, IN_B), 0);
    assert!(sim.payloads(IN_A).is_empty() && sim.payloads(IN_B).is_empty());
    // nor does the relay forward
    let (before, relay) = (sim.nodes[BOTH].rx.relayed, sim.nodes[BOTH].overlay);
    sim.nodes[IN_A].control.start_handshake(
        peers[1],
        vec![Endpoint::Relay {
            relay,
            peer: peers[1],
        }],
        sim.now,
    );
    sim.pump(IN_A);
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.nodes[BOTH].rx.relayed, before);
    assert!(sim.nodes[BOTH].rx.relay_dropped > 0);
    assert_eq!(sim.tunnels(IN_A, IN_B), 0);
    // no longer a lighthouse in B: what it knew there goes, A's stays
    sim.reload(BOTH, false, |s| {
        s.further[0].lighthouse.am_lighthouse = false;
        s.further[0].relay.am_relay = false;
    });
    // and answers no queries there anymore
    assert_eq!(published.load().len(), 1);
    assert_eq!(web(0), Some(vec![IpAddr::from(peers[0])]));
    let control = &sim.nodes[BOTH].control;
    assert!(control.records.contains_key(&peers[0]));
    assert!(control.registrations.contains_key(&peers[0]));
    assert!(!control.records.contains_key(&peers[1]));
    assert!(!control.registrations.contains_key(&peers[1]));
}

/// A network's lighthouse and peers have no say about the other's nodes.
#[test]
fn messages_only_count_for_their_network() {
    let sim = two_networks(|_, _| {});
    let control = &sim.nodes[BOTH].control;
    let (a, b): (Ipv6Addr, Ipv6Addr) = ("fd0a::9".parse().unwrap(), "fd0b::9".parse().unwrap());
    let outside: Ipv6Addr = "fd0c::9".parse().unwrap();
    let too_big = |overlay| Message::RelayTooBig {
        overlay,
        size: 1300,
    };
    assert_eq!(control.within(0, too_big(a)), Some(too_big(a)));
    assert_eq!(control.within(1, too_big(b)), Some(too_big(b)));
    assert_eq!(control.within(0, too_big(b)), None);
    assert_eq!(control.within(1, too_big(a)), None);
    assert_eq!(control.within(0, too_big(outside)), None);
    let members = |members: Vec<Ipv6Addr>| Message::SegmentAnswer {
        segment: "friends".into(),
        members,
    };
    let all = members(vec![a, b, outside]);
    assert_eq!(control.within(0, all.clone()), Some(members(vec![a])));
    assert_eq!(control.within(1, all), Some(members(vec![b])));
    // in one network only, there's nothing to keep apart
    let control = &sim.nodes[IN_A].control;
    assert_eq!(control.within(0, too_big(b)), Some(too_big(b)));
}

/// Pinned certificates have no CA whose networks would tell: their
/// addresses must be the network's all the same.
#[test]
fn a_pinned_certificate_cant_claim_the_other_networks_addresses() {
    let mut sim = two_networks(|i, s| {
        if i == IN_A {
            // pinned in A, with an address in B
            s.overlay = "fd0b::7";
            s.unsigned = true;
            s.hosts = vec![("fd0a::2", vec!["10.0.0.3:4242"])];
            s.lighthouse = Lighthouses::default();
        }
    });
    let id = *sim.nodes[IN_A].control.networks[0]
        .identity
        .certificate
        .id();
    sim.reload(BOTH, false, |s| s.pinned = vec![id]);
    sim.advance(Duration::from_secs(6));
    let a = sim.nodes[BOTH].overlay;
    sim.send_to(IN_A, a, b"x");
    sim.advance(Duration::from_secs(3));
    assert_eq!(sim.tunnels(BOTH, IN_A), 0);
    assert!(sim.payloads(BOTH).is_empty());
    let control = &sim.nodes[BOTH].control;
    let refused = &control.handshake_counters.refused;
    assert!(refused.contains_key("PeerNotAllowed"), "{refused:?}");
}

/// The node hides in one network only: there, it doesn't answer plain
/// handshakes, in the other it does.
#[test]
fn contact_keys_are_required_by_network() {
    let mut sim = two_networks(|i, s| {
        hiding(s);
        match i {
            BOTH => {
                hiding(&mut s.further[0]);
                s.further[0].lighthouse.require_contact_key = true;
            }
            IN_A | IN_B => {
                // no lighthouse, so no key
                let both = ["fd0a::2", "fd0b::2"][i - IN_A];
                s.hosts = vec![(both, vec!["10.0.0.3:4242"])];
                s.lighthouse = Lighthouses::default();
            }
            _ => {}
        }
    });
    sim.advance(Duration::from_secs(6));
    let a = sim.nodes[BOTH].overlay;
    sim.send_to(IN_A, a, b"from A");
    sim.send_to(IN_B, both_in_b(), b"from B");
    sim.advance(Duration::from_secs(4));
    assert_eq!(sim.payloads(BOTH), [b"from A".to_vec()]);
    assert_eq!(sim.tunnels(BOTH, IN_B), 0);
}

/// Segments of the same name in both networks are two.
#[test]
fn segments_of_the_same_name_are_apart() {
    const FORWARD: &str = "[ff02::167]:53317";
    let mut sim = two_networks(|_, s| {
        let friends = vec![("friends", vec![FORWARD])];
        s.further
            .iter_mut()
            .for_each(|f| f.segments = friends.clone());
        s.segments = friends;
    });
    sim.advance(Duration::from_secs(16));
    let members = |i: usize| -> Vec<Vec<Ipv6Addr>> {
        let segments = sim.nodes[i].shared.addressing.segments();
        let mut members: Vec<Vec<Ipv6Addr>> =
            segments.0.iter().map(|s| s.members.clone()).collect();
        members.sort();
        members
    };
    let overlay = |i: usize| sim.nodes[i].overlay;
    assert_eq!(members(BOTH), [vec![overlay(IN_A)], vec![overlay(IN_B)]]);
    assert_eq!(members(IN_A), [vec![overlay(BOTH)]]);
    assert_eq!(members(IN_B), [vec![both_in_b()]]);
    // from its address in A: only A's members get it
    let mut udp = vec![0u8; 8];
    udp[2..4].copy_from_slice(&53317u16.to_be_bytes());
    udp[5] = 8 + 5;
    udp.extend_from_slice(b"hello");
    let (a, group) = (overlay(BOTH), "ff02::167".parse().unwrap());
    sim.send_packet(BOTH, ipv6_with(17, a, group, &udp));
    sim.advance(Duration::from_secs(2));
    assert_eq!(sim.nodes[IN_A].delivered.len(), 1);
    assert!(sim.nodes[IN_B].delivered.is_empty());
}

/// A new certificate in one network only rekeys that one's tunnels.
#[test]
fn networks_reload_by_themselves() {
    let mut sim = two_networks(|_, _| {});
    sim.advance(Duration::from_secs(6));
    let id = |sim: &Sim, i: usize| {
        let peer = sim.nodes[i].overlay;
        let peer = &sim.nodes[BOTH].control.peers[&peer];
        peer.tunnels.last().unwrap().tunnel.id()
    };
    let before = [LIGHTHOUSE_A, LIGHTHOUSE_B].map(|i| id(&sim, i));
    // `reload` makes a new certificate for the further networks only
    sim.reload(BOTH, false, |_| {});
    sim.advance(Duration::from_secs(3));
    assert_eq!(id(&sim, LIGHTHOUSE_A), before[0]);
    assert_ne!(id(&sim, LIGHTHOUSE_B), before[1]);
}

/// A reload takes the node out of a network, and back into it, while the
/// other one goes on.
#[test]
fn networks_come_and_go() {
    let mut sim = two_networks(|_, s| {
        let friends = vec![("friends", vec!["[ff02::167]:53317"])];
        s.further
            .iter_mut()
            .for_each(|f| f.segments = friends.clone());
        s.segments = friends;
    });
    sim.advance(Duration::from_secs(6));
    let b = both_in_b();
    let (peer_a, peer_b) = (sim.nodes[IN_A].overlay, sim.nodes[IN_B].overlay);
    let exchange = |sim: &mut Sim| {
        sim.send_to(BOTH, peer_a, b"to A");
        send_from(sim, BOTH, b, peer_b, b"to B");
        sim.advance(Duration::from_secs(2));
        [IN_A, IN_B].map(|i| {
            let got = sim.payloads(i);
            sim.nodes[i].delivered.clear();
            got
        })
    };
    let (to_a, to_b) = (vec![b"to A".to_vec()], vec![b"to B".to_vec()]);
    assert_eq!(exchange(&mut sim), [to_a.clone(), to_b.clone()]);
    let id = |sim: &Sim, peer| {
        let peer = &sim.nodes[BOTH].control.peers[&peer];
        peer.tunnels.last().unwrap().tunnel.id()
    };
    let before = id(&sim, peer_a);
    // a packet waits for someone in B who isn't there
    send_from(&mut sim, BOTH, b, "fd0b::9".parse().unwrap(), b"nobody");

    // out of B: its peers are told, and nothing of it is left
    let further = sim.nodes[BOTH].spec.further.clone();
    sim.reload(BOTH, false, |s| s.further.clear());
    sim.advance(Duration::from_secs(1));
    for i in [LIGHTHOUSE_B, IN_B] {
        assert!(!sim.nodes[i].control.peers.contains_key(&b));
    }
    let control = &sim.nodes[BOTH].control;
    let in_b = |p: &Ipv6Addr| p.segments()[0] == 0xfd0b;
    assert!(!control.peers.keys().any(in_b) && !control.lookups.keys().any(in_b));
    assert!(!control.aliases.keys().any(in_b) && !control.last_direct.keys().any(in_b));
    assert!(sim.nodes[BOTH].shared.pending.peers().is_empty());
    let status = control.status(sim.now);
    assert!(status.networks.is_empty());
    assert!(status.peers.iter().all(|p| p.network.is_none()));
    // its address there isn't ours anymore
    assert_eq!(exchange(&mut sim), [to_a.clone(), vec![]]);
    assert_eq!(sim.nodes[BOTH].tx.bad_source, 1);
    // A didn't notice
    assert_eq!(id(&sim, peer_a), before);

    // back in B, which comes first now
    sim.reload(BOTH, true, |s| {
        let mut b = further[0].clone();
        let hosts = std::mem::take(&mut s.hosts);
        b.further = vec![s.clone()];
        *s = NodeSpec { hosts, ..b };
    });
    assert_eq!(sim.nodes[BOTH].control.networks[1].id, 0);
    sim.advance(Duration::from_secs(6));
    assert_eq!(exchange(&mut sim), [to_a, to_b]);
    let control = &sim.nodes[BOTH].control;
    assert_eq!(control.status(sim.now).node.addresses, ["fd0b::2/64"]);
    sim.send_to(IN_B, b, b"from B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(BOTH), [b"from B".to_vec()]);
    // the segments are still apart, and have their members
    sim.advance(Duration::from_secs(16));
    let segments = sim.nodes[BOTH].shared.addressing.segments();
    let members: Vec<Vec<Ipv6Addr>> = segments.0.iter().map(|s| s.members.clone()).collect();
    assert_eq!(members, [vec![peer_b], vec![peer_a]]);
}

/// With one device for all networks, the system can't know which network a
/// gateway is in: whichever of our addresses it chooses, the packet gets the
/// one there, and the application gets the reply.
#[test]
fn gateways_work_in_any_network() {
    let lan = "2001:db8:5::/64";
    let mut sim = two_networks(|i, s| match i {
        BOTH => {
            s.routes = vec![(lan, "fd0b::3")];
            s.one_device = true;
        }
        IN_B => {
            s.rules = Rules {
                inbound: vec![Rule {
                    protocol: Protocol::Any,
                    port: None,
                    peers: Peers::All,
                    local: Some(vec![lan.parse().unwrap()]),
                }],
                ..Rules::default()
            };
        }
        _ => {}
    });
    sim.advance(Duration::from_secs(6));
    let (a, b) = (sim.nodes[BOTH].overlay, both_in_b());
    let host: Ipv6Addr = "2001:db8:5::9".parse().unwrap();
    let addresses = |sim: &mut Sim, i: usize| {
        let delivered = std::mem::take(&mut sim.nodes[i].delivered);
        let at = |p: &[u8], i: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&p[i..i + 16]).unwrap());
        let ends = delivered.iter().map(|p| (at(p, 8), at(p, 24)));
        ends.collect::<Vec<_>>()
    };
    // the first one waits for the tunnel
    for us in [a, a, b] {
        send_from(&mut sim, BOTH, us, host, b"to the LAN");
        sim.advance(Duration::from_secs(2));
        assert_eq!(addresses(&mut sim, IN_B), [(b, host)]);
        send_from(&mut sim, IN_B, host, b, b"answer");
        sim.advance(Duration::from_secs(1));
        assert_eq!(addresses(&mut sim, BOTH), [(host, us)]);
    }
    assert_eq!(sim.nodes[BOTH].tx.bad_source, 0);
}

/// Nor does every system choose the right address for a peer itself
/// (Android doesn't, with IPv4): the peer only sees the one in its network.
#[test]
fn peers_are_reached_from_any_of_our_addresses() {
    let mut sim = two_networks(|_, s| s.one_device = true);
    sim.advance(Duration::from_secs(6));
    let ours = [sim.nodes[BOTH].overlay, both_in_b()];
    let ends = |sim: &mut Sim, i: usize| {
        let delivered = std::mem::take(&mut sim.nodes[i].delivered);
        let at = |p: &[u8], i: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&p[i..i + 16]).unwrap());
        let ends = delivered.iter().map(|p| (at(p, 8), at(p, 24)));
        ends.collect::<Vec<_>>()
    };
    for (n, peer) in [IN_A, IN_B].into_iter().enumerate() {
        let there = sim.nodes[peer].overlay;
        // the wrong one, the right one, and the wrong one again
        for us in [ours[1 - n], ours[n], ours[1 - n]] {
            send_from(&mut sim, BOTH, us, there, b"hello");
            sim.advance(Duration::from_secs(2));
            assert_eq!(ends(&mut sim, peer), [(ours[n], there)]);
            send_from(&mut sim, peer, there, ours[n], b"answer");
            sim.advance(Duration::from_secs(1));
            assert_eq!(ends(&mut sim, BOTH), [(there, us)]);
        }
    }
    assert_eq!(sim.nodes[BOTH].tx.bad_source, 0);
}

/// With a device for each network, packets come out of their network's, and
/// one with our address in the wrong network isn't sent: only an application
/// that asked for that has it.
#[test]
fn every_network_has_its_device() {
    let mut sim = two_networks(|_, _| {});
    sim.advance(Duration::from_secs(6));
    let ours = [sim.nodes[BOTH].overlay, both_in_b()];
    let peers = [sim.nodes[IN_A].overlay, sim.nodes[IN_B].overlay];
    for _ in 0..2 {
        send_from(&mut sim, BOTH, ours[0], peers[0], b"to A");
        send_from(&mut sim, BOTH, ours[1], peers[1], b"to B");
        sim.advance(Duration::from_secs(2));
        sim.send_to(IN_A, ours[0], b"from A");
        sim.send_to(IN_B, ours[1], b"from B");
        sim.advance(Duration::from_secs(1));
        assert_eq!(sim.payloads(IN_A), [b"to A".to_vec()]);
        assert_eq!(sim.payloads(IN_B), [b"to B".to_vec()]);
        let got = std::mem::take(&mut sim.nodes[BOTH].devices);
        assert_eq!(got, [0, 1]);
        for i in [BOTH, IN_A, IN_B] {
            sim.nodes[i].delivered.clear();
        }
    }
    for (n, peer) in [IN_A, IN_B].into_iter().enumerate() {
        send_from(&mut sim, BOTH, ours[1 - n], peers[n], b"astray");
        sim.advance(Duration::from_secs(2));
        assert!(sim.payloads(peer).is_empty());
        assert_eq!(sim.nodes[BOTH].tx.bad_source, n as u64 + 1);
    }
}

/// A new certificate with another address is like another network: the
/// peers hear that the old address is gone, and find the new one.
#[test]
fn addresses_change_with_a_reload() {
    let mut sim = Sim::pair();
    sim.send(0, 1, b"before");
    sim.advance(Duration::from_secs(1));
    let old = sim.nodes[1].overlay;
    sim.reload(1, true, |s| s.overlay = "fd00::7");
    sim.advance(Duration::from_secs(1));
    assert!(!sim.nodes[0].control.peers.contains_key(&old));
    let new: Ipv6Addr = "fd00::7".parse().unwrap();
    let to = sim.nodes[0].overlay;
    send_from(&mut sim, 1, new, to, b"after");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(0), [b"after".to_vec()]);
    assert!(sim.nodes[0].control.peers.contains_key(&new));
}

/// Which networks a node can be in at once.
#[test]
fn networks_must_be_apart() {
    let sim = Sim::new(vec![]);
    let check = |specs: &[NodeSpec]| {
        let identities = identities(&sim, specs);
        identities_error(identities.iter().map(|(name, i)| (*name, i)))
    };
    let a = in_network(
        0,
        spec("fd0a::2", "10.0.0.3:4242", "fd0a::1", "10.0.0.1:4242"),
    );
    let b = in_network(
        1,
        spec("fd0b::2", "10.0.0.3:4242", "fd0b::1", "10.0.0.2:4242"),
    );
    assert_eq!(check(&[a.clone(), b.clone()]), None);
    let says = |specs: &[NodeSpec], what: &str| {
        let error = check(specs).unwrap();
        assert!(error.contains(what), "{error}");
    };
    // one by itself may be anything
    let mut open = a.clone();
    open.ca_networks.clear();
    assert_eq!(check(std::slice::from_ref(&open)), None);
    says(
        &[open.clone(), b.clone()],
        "the first network has a CA that",
    );
    says(&[b.clone(), open], "network fd0a::2 has a CA that");
    // CAs that may sign for the same addresses
    let mut wide = b.clone();
    wide.ca_networks = vec![(1, "fd00::/8")];
    says(&[a.clone(), wide], "addresses in common");
    // our network is larger than the CA's
    let mut larger = b;
    larger.addresses = vec!["fd0b::2/48"];
    says(&[a, larger], "is larger than");
}
