//! Finding a direct path again after a node changed networks (see "Path
//! Migration" in docs/wire-format.md). The peer's NAT or firewall doesn't
//! know the node's new address, and the peer keeps sending to the old one,
//! until the tunnel would be dead. So both sides probe all of the other's
//! addresses at once: the node when it notices the change, the peer when a
//! lighthouse's Punch shows that the node isn't where the tunnel goes.

use super::*;

/// One round of Probes to a peer's addresses, with an acknowledgement each:
/// unlike any other packet of the peer, it proves that a path works in both
/// directions, and the tunnel is on that path then.
pub(super) struct Moved {
    /// The tunnel's endpoint first.
    addrs: Vec<SocketAddr>,
    /// The Probes' sequence number.
    seq: u32,
    /// Probes left to send to each address, and when.
    left: u32,
    next_probe: Instant,
    /// The tunnel's endpoint and private addresses have a head start until
    /// then: whoever answers last gets the tunnel, and that shouldn't be a
    /// public address if a local one still works.
    others_from: Instant,
    /// A path works: only late answers are waited for.
    found: bool,
}

impl Moved {
    pub(super) fn searching(&self) -> bool {
        !self.found
    }

    pub(super) fn deadline(&self) -> Instant {
        self.next_probe
    }
}

impl Control<'_, '_> {
    /// Look for `peer` at all of its addresses, if the tunnel is direct:
    /// the ones we know, and `addrs`.
    pub(super) fn find_again(&mut self, peer: Ipv6Addr, addrs: Vec<SocketAddr>, now: Instant) {
        let Some(Endpoint::Udp(udp)) = self.shared.table.with_overlay(&peer, |t| t.endpoint())
        else {
            return;
        };
        let near = self.on_link(udp.remote.ip());
        let configured = self.host_addrs(peer);
        let seq = self.next_probe_seq;
        let (interval, probes) = (self.timers.probe_interval, self.timers.probes);
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if !p.moved.as_ref().is_some_and(Moved::searching) {
            self.next_probe_seq = seq.wrapping_add(1);
            p.moved = Some(Moved {
                addrs: vec![udp.remote],
                seq,
                left: probes,
                next_probe: now,
                others_from: if near { now + interval } else { now },
                found: false,
            });
        }
        let known = p.addrs.clone();
        let addrs = addrs.into_iter().chain(configured).chain(known).collect();
        self.find_again_at(peer, addrs, now);
    }

    /// Look for `peer` at `addrs`, too, if we're looking for it.
    pub(super) fn find_again_at(&mut self, peer: Ipv6Addr, addrs: Vec<SocketAddr>, now: Instant) {
        let addrs = self.worth_probing(peer, addrs, now);
        let Some(moved) = self.peers.get_mut(&peer).and_then(|p| p.moved.as_mut()) else {
            return;
        };
        if moved.found || moved.left == 0 {
            return;
        }
        for addr in addrs {
            if !moved.addrs.contains(&addr) && moved.addrs.len() < MAX_ADDRS {
                moved.addrs.push(addr);
                moved.next_probe = now;
            }
        }
        self.send_moved_probes(peer, now);
    }

    fn send_moved_probes(&mut self, peer: Ipv6Addr, now: Instant) {
        let interval = self.timers.probe_interval;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(moved) = p.moved.as_mut() else {
            return;
        };
        if now < moved.next_probe {
            return;
        }
        if moved.found || moved.left == 0 {
            p.moved = None;
            return;
        }
        moved.left -= 1;
        moved.next_probe = now + interval;
        let others = now >= moved.others_from;
        let addrs: Vec<SocketAddr> = moved
            .addrs
            .iter()
            .enumerate()
            .filter(|&(i, a)| i == 0 || others || is_private(a.ip()))
            .map(|(_, &a)| a)
            .collect();
        let seq = moved.seq;
        self.send_through(peer, &addrs, &Message::Probe { seq: Some(seq) }, now);
    }

    /// Probes that are due. The search ends when the tunnel falls back to a
    /// relay, which looks for a direct path in its own way.
    pub(super) fn moved_timeouts(&mut self, now: Instant) {
        let peers: Vec<Ipv6Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| p.moved.as_ref().is_some_and(|m| now >= m.next_probe))
            .map(|(&peer, _)| peer)
            .collect();
        for peer in peers {
            if matches!(self.path_to(peer), None | Some(Path::Indirect)) {
                self.peers.get_mut(&peer).unwrap().moved = None;
            } else {
                self.send_moved_probes(peer, now);
            }
        }
    }

    /// `peer` acknowledged the Probe `seq`: if it's one of ours, the tunnel
    /// is on a path that works.
    pub(super) fn found_again(&mut self, peer: Ipv6Addr, seq: u32, now: Instant) {
        let Some(moved) = self.peers.get_mut(&peer).and_then(|p| p.moved.as_mut()) else {
            return;
        };
        if moved.seq != seq {
            return;
        }
        let private = moved.addrs.iter().any(|a| is_private(a.ip()));
        let first = !std::mem::replace(&mut moved.found, true);
        if private {
            // a public address may have answered after a local one
            self.look_for_local_path(peer, now);
        }
        if !first {
            return;
        }
        // the peer's endpoint follows with our next packet: now, in case we
        // have nothing else to send
        self.send_keepalive(peer, now);
        if self.is_lighthouse(peer) && self.uses_lighthouses_for(peer) {
            // it may have missed what we told and asked it when the network
            // changed
            if self.reports_to_lighthouses_for(peer) {
                self.report_to(peer, now);
            }
            let searching: Vec<Ipv6Addr> = self
                .peers
                .iter()
                .filter(|(_, p)| p.moved.as_ref().is_some_and(Moved::searching))
                .map(|(&peer, _)| peer)
                .collect();
            for other in searching {
                self.ask_again(peer, other, now);
            }
        }
    }

    fn send_keepalive(&mut self, peer: Ipv6Addr, now: Instant) {
        let tick = self.tick(now);
        let Some(mut output) = Output::new(self.shared.output_pool) else {
            return;
        };
        let sealed = self.shared.table.with_overlay(&peer, |t| {
            seal_payload(&self.shared.table, t, &[], &mut output, tick)
        });
        if sealed == Some(true) {
            self.io.send_data(output);
        }
    }

    /// Whether `peer` isn't where our direct tunnel to it goes, by the
    /// addresses a lighthouse has for it now.
    pub(super) fn is_elsewhere(&self, peer: Ipv6Addr, addrs: &[SocketAddr]) -> bool {
        match self.shared.table.with_overlay(&peer, |t| t.endpoint()) {
            Some(Endpoint::Udp(udp)) => !addrs.is_empty() && !addrs.contains(&udp.remote),
            _ => false,
        }
    }

    /// Ask `lighthouse` where `peer` is, which also tells the peer to probe
    /// us. A lighthouse itself is no node to ask lighthouses for.
    pub(super) fn ask_again(&mut self, lighthouse: Ipv6Addr, peer: Ipv6Addr, now: Instant) {
        if self.uses_lighthouses_for(peer) && !self.is_lighthouse(peer) {
            let query = Message::Query {
                overlay: peer,
                connect: false,
                rekey: false,
            };
            self.send_message(lighthouse, &query, now);
        }
    }
}
