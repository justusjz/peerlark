//! A lighthouse's DNS server (`[dns.serve]`): answers its peers' queries for
//! the hostnames in the certificates of the nodes that report to it (see
//! `controlplane::control::hostnames`).
//!
//! The receive path hands us what comes to our own addresses on port 53
//! (see `dataplane::resolver::ServeTap`), a small IP stack takes it, and the
//! replies go into the send path like packets from TUN. So the system has no
//! socket on that port, and the firewall sees all of it.
//!
//! What we don't know, we refuse, rather than say that it doesn't exist:
//! peers ask their usual resolvers then (see `resolver::query::Fallback`),
//! so that a zone like `internal` can have names elsewhere, too.

use std::{
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crossbeam_channel::{Receiver, after, never, select};

use crate::{
    controlplane::control::hostnames::{Hostnames, Published},
    dataplane::resolver::{Injector, QUEUE},
};

use super::resolver::{
    query::{NotForwarded, Query, RCODE_REFUSED},
    stack::{Stack, allow_fragments},
};

/// How long clients may keep an answer: nodes come and go.
const TTL: u32 = 10;
/// Addresses in an answer at most: of more, a random selection.
const MAX_ANSWERS: usize = 16;

const CLASS_IN: u16 = 1;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Answer the queries in `packets`, each with the peer it came from, until
/// `quit` closes.
pub fn run(
    names: &Published,
    packets: Receiver<(Ipv6Addr, Vec<u8>)>,
    mut injector: Injector,
    quit: Receiver<()>,
) {
    let random = SystemRandom::new();
    let mut seed = [0; 8];
    // only for TCP's initial sequence numbers
    let _ = random.fill(&mut seed);
    let mut stack = Stack::for_peers(u64::from_ne_bytes(seed));
    loop {
        for query in stack.poll(smoltcp::time::Instant::now()) {
            let mut order = [0; 4 * MAX_ANSWERS];
            // without randomness, always the same order
            let _ = random.fill(&mut order);
            match answer(&names.load(), query.to, &query.msg, &order) {
                Some(reply) => {
                    stack.reply(&reply, query.from);
                }
                None => stack.forget(query.from),
            }
        }
        // send the replies
        stack.flush(smoltcp::time::Instant::now());
        let mut replies = stack.output();
        for packet in &mut replies {
            allow_fragments(packet);
        }
        let mut rest = &replies[..];
        while !rest.is_empty() {
            let sent = injector.send(rest);
            if sent == 0 {
                // no room: the client asks again
                break;
            }
            rest = &rest[sent..];
        }
        let delay = stack
            .poll_delay(smoltcp::time::Instant::now())
            .map(Duration::from);
        let timer = delay.map_or_else(never, after);
        select! {
            recv(packets) -> packet => {
                let Ok((peer, packet)) = packet else { return };
                stack.input_from(packet, peer);
                take(&packets, &mut stack);
            }
            recv(timer) -> _ => {}
            recv(quit) -> _ => return,
        }
    }
}

/// Whatever else is in `packets`, into the stack: as much as the queue
/// holds, then it's the answers' turn. What a peer sends beyond its share
/// (see `stack::PEER_INPUT`) is dropped here rather than left in the queue,
/// where it would keep the others' queries out.
fn take(packets: &Receiver<(Ipv6Addr, Vec<u8>)>, stack: &mut Stack) {
    for _ in 0..QUEUE {
        if stack.is_full() {
            break;
        }
        let Ok((peer, packet)) = packets.try_recv() else {
            break;
        };
        stack.input_from(packet, peer);
    }
}

/// The reply to `msg`, if it's a query, with the names of the network where
/// we have the address `to` that it was sent to: only peers there reach it.
/// `order`: random, to shuffle by.
fn answer(
    networks: &[Hostnames],
    to: Option<IpAddr>,
    msg: &[u8],
    order: &[u8; 4 * MAX_ANSWERS],
) -> Option<Vec<u8>> {
    let query = match Query::parse(msg) {
        Ok(query) => query,
        Err(NotForwarded::Reply(reply)) => return Some(reply),
        Err(NotForwarded::Drop) => return None,
    };
    let names = to.and_then(|to| networks.iter().find(|n| n.own.contains(&to)));
    let Some(nodes) = names.and_then(|names| lookup(names, &query)) else {
        return Some(query.error(RCODE_REFUSED));
    };
    // other types: the name exists, but has no such records
    let mut addresses: Vec<IpAddr> = nodes
        .iter()
        .copied()
        .filter(|a| match query.qtype {
            TYPE_A => a.is_ipv4(),
            TYPE_AAAA => a.is_ipv6(),
            _ => false,
        })
        .collect();
    shuffle(&mut addresses, order);
    Some(query.addresses(&addresses, TTL))
}

/// The addresses of the nodes with the query's name; None if we don't know
/// it.
fn lookup<'a>(names: &'a Hostnames, query: &Query) -> Option<&'a [IpAddr]> {
    let name = query.name.strip_suffix(names.zone.as_str())?;
    let hostname = name.strip_suffix('.')?;
    let nodes = names.nodes.get(hostname)?;
    (query.class() == CLASS_IN).then_some(nodes)
}

/// Move a random selection to the front, in random order, and drop the
/// rest: `MAX_ANSWERS`, or all if there are fewer.
fn shuffle(addresses: &mut Vec<IpAddr>, order: &[u8; 4 * MAX_ANSWERS]) {
    let len = addresses.len();
    for (i, random) in order.as_chunks::<4>().0.iter().enumerate().take(len) {
        let random = u32::from_ne_bytes(*random) as usize;
        addresses.swap(i, i + random % (len - i));
    }
    addresses.truncate(MAX_ANSWERS);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::resolver::{
        query::{Header, tests::query},
        stack::{PEER_INPUT, tests::packet},
    };
    use crossbeam_channel::bounded;

    const ORDER: [u8; 4 * MAX_ANSWERS] = [0; 4 * MAX_ANSWERS];

    fn names() -> Hostnames {
        let ips = |list: &[&str]| list.iter().map(|a| a.parse().unwrap()).collect();
        Hostnames {
            own: ips(&["10.42.0.1", "fd00::1"]),
            zone: "weft.internal".into(),
            nodes: [
                ("web".into(), ips(&["10.42.0.2", "10.42.0.3", "fd00::2"])),
                ("six".into(), ips(&["fd00::6"])),
            ]
            .into(),
        }
    }

    /// The reply's code, and its answers' data.
    fn ask(msg: &[u8]) -> (u16, Vec<IpAddr>) {
        ask_at("fd00::1", &[names()], msg)
    }

    /// `ask`, at the address `to` of a node with `networks`.
    fn ask_at(to: &str, networks: &[Hostnames], msg: &[u8]) -> (u16, Vec<IpAddr>) {
        let reply = answer(networks, to.parse().ok(), msg, &ORDER).unwrap();
        let header = Header::parse(&reply).unwrap();
        assert!(header.is_reply());
        assert_eq!(reply[..2], msg[..2]);
        let mut pos = Query::parse(msg).unwrap().question_end();
        let mut addresses = Vec::new();
        for _ in 0..header.answers {
            // the question's name, IN, the TTL
            assert_eq!(reply[pos..pos + 2], [0xc0, 12]);
            assert_eq!(reply[pos + 4..pos + 10], [0, 1, 0, 0, 0, 10]);
            let data = &reply[pos + 12..][..usize::from(reply[pos + 11])];
            addresses.push(match <[u8; 4]>::try_from(data) {
                Ok(v4) => IpAddr::from(v4),
                Err(_) => IpAddr::from(<[u8; 16]>::try_from(data).unwrap()),
            });
            pos += 12 + data.len();
        }
        (header.flags & 0xf, addresses)
    }

    /// `query`, but for `qtype`.
    fn typed(name: &str, qtype: u16) -> Vec<u8> {
        let mut msg = query(7, name, None);
        let end = msg.len();
        msg[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
        msg
    }

    #[test]
    fn answers_for_the_nodes_with_a_name() {
        let v4: Vec<IpAddr> = vec!["10.42.0.2".parse().unwrap(), "10.42.0.3".parse().unwrap()];
        let v6: IpAddr = "fd00::2".parse().unwrap();
        for edns in [None, Some(1232)] {
            assert_eq!(ask(&query(1, "web.weft.internal", edns)), (0, v4.clone()));
        }
        assert_eq!(ask(&query(1, "WEB.Weft.Internal", None)), (0, v4));
        assert_eq!(ask(&typed("web.weft.internal", 28)), (0, vec![v6]));
        // the name is there, but no such records: no error
        assert_eq!(ask(&query(1, "six.weft.internal", None)), (0, vec![]));
        assert_eq!(ask(&typed("web.weft.internal", 65)), (0, vec![]));
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for name in [
            "db.weft.internal",
            "a.web.weft.internal",
            "weft.internal",
            "web",
            "webweft.internal",
            "web.internal",
            "example.com",
            "",
        ] {
            assert_eq!(ask(&query(1, name, None)), (5, vec![]), "{name}");
        }
        // another class
        let mut chaos = query(1, "web.weft.internal", None);
        *chaos.last_mut().unwrap() = 3;
        assert_eq!(ask(&chaos), (5, vec![]));
        // not a query
        let mut reply = query(1, "web.weft.internal", None);
        reply[2] |= 0x80;
        assert_eq!(
            answer(&[names()], "fd00::1".parse().ok(), &reply, &ORDER),
            None
        );
    }

    /// The same name and zone in two networks: each gets its own.
    #[test]
    fn answers_by_network() {
        let other: IpAddr = "fd0b::7".parse().unwrap();
        let work = Hostnames {
            own: vec!["fd0b::1".parse().unwrap()],
            zone: "weft.internal".into(),
            nodes: [("six".into(), vec![other]), ("db".into(), vec![other])].into(),
        };
        let both = [names(), work];
        let six = typed("six.weft.internal", 28);
        let ours: IpAddr = "fd00::6".parse().unwrap();
        for to in ["fd00::1", "10.42.0.1"] {
            assert_eq!(ask_at(to, &both, &six), (0, vec![ours]));
        }
        assert_eq!(ask_at("fd0b::1", &both, &six), (0, vec![other]));
        // a name of the other network's doesn't exist here
        let db = typed("db.weft.internal", 28);
        assert_eq!(ask_at("fd0b::1", &both, &db), (0, vec![other]));
        assert_eq!(ask_at("fd00::1", &both, &db), (5, vec![]));
        assert_eq!(ask_at("fd0c::1", &both, &six), (5, vec![]));
    }

    /// A peer that fills the queue gets its share of the answers, and the
    /// queue is free for the others again.
    #[test]
    fn a_peers_flood_leaves_the_queue() {
        let peer = |n: u16| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n);
        let (tx, rx) = bounded(QUEUE);
        for port in 1..QUEUE as u16 {
            tx.try_send((peer(2), packet(17, port, 53, b"flood")))
                .unwrap();
        }
        tx.try_send((peer(3), packet(17, 4000, 53, b"query")))
            .unwrap();
        let mut stack = Stack::for_peers(1);
        take(&rx, &mut stack);
        assert!(rx.is_empty());
        let queries = stack.poll(smoltcp::time::Instant::now());
        assert_eq!(queries.len(), PEER_INPUT + 1);
        assert_eq!(queries.last().unwrap().msg, b"query");
        // no more than the queue holds in one go, whoever keeps sending
        let (tx, rx) = bounded(2 * QUEUE);
        for n in 0..2 * QUEUE as u16 {
            tx.try_send((peer(n), packet(17, n, 53, b"q"))).unwrap();
        }
        take(&rx, &mut stack);
        assert_eq!(rx.len(), QUEUE);
    }

    #[test]
    fn shuffles_and_selects() {
        let all: Vec<IpAddr> = (1..=40u8).map(|i| IpAddr::from([10, 0, 0, i])).collect();
        let mut order = [0; 4 * MAX_ANSWERS];
        SystemRandom::new().fill(&mut order).unwrap();
        let mut some = all.clone();
        shuffle(&mut some, &order);
        assert_eq!(some.len(), MAX_ANSWERS);
        let mut distinct = some.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), MAX_ANSWERS);
        // fewer: all of them
        for n in 0..4 {
            let mut few = all[..n].to_vec();
            shuffle(&mut few, &order);
            few.sort();
            assert_eq!(few, all[..n]);
        }
    }
}
