//! Showing the lighthouses our address in the other address family than the
//! tunnel to them uses, and as a lighthouse, remembering it (see "Second
//! Address Family" in docs/wire-format.md).

use super::*;

/// Node: a lighthouse that supports AltPaths (by its last ReportAck).
#[derive(Default)]
pub(super) struct Lighthouse {
    /// Which of its addresses in the other family we send to, counting on.
    choice: usize,
    /// ReportAcks in a row that had no second address of ours, although we
    /// had sent an AltPath.
    missed: usize,
    sent: bool,
}

/// After this many of them, the next address is tried. More than one: the
/// AltPath may take longer than the Report sent after it.
const MISSED: usize = 2;

/// Lighthouse: a node's address in the other family.
pub(super) struct AltAddr {
    addr: SocketAddr,
    /// The AltPath it came from: later ones of the same tunnel have higher
    /// counters.
    tunnel: TunnelId,
    counter: u64,
    expires: Instant,
    /// Whether it came since the node's last Report.
    since_report: bool,
}

impl Control<'_, '_> {
    /// Node: send `lighthouse` an AltPath, if it supports them and has an
    /// address in the family that our tunnel to it doesn't use.
    pub(super) fn send_alt_path(&mut self, lighthouse: Ipv6Addr, now: Instant) {
        if !self.alt_paths.contains_key(&lighthouse) {
            return;
        }
        let Some(Endpoint::Udp(udp)) = self
            .shared
            .table
            .with_overlay(&lighthouse, |t| t.endpoint())
        else {
            return;
        };
        let mut addrs = self.host_addrs(lighthouse);
        addrs.retain(|a| a.is_ipv4() != udp.remote.is_ipv4());
        let Some(state) = self.alt_paths.get_mut(&lighthouse) else {
            return;
        };
        if addrs.is_empty() {
            return;
        }
        state.sent = true;
        let addr = addrs[state.choice % addrs.len()];
        self.send_through(lighthouse, &[addr], &Message::AltPath, now);
    }

    /// Node: `lighthouse` acknowledged a Report, and saw us at `alt_addr`,
    /// too, if it `supported` AltPaths.
    pub(super) fn alt_path_acked(
        &mut self,
        lighthouse: Ipv6Addr,
        supported: bool,
        alt_addr: Option<SocketAddr>,
        now: Instant,
    ) {
        if !supported {
            self.alt_paths.remove(&lighthouse);
            return;
        }
        let new = !self.alt_paths.contains_key(&lighthouse);
        let state = self.alt_paths.entry(lighthouse).or_default();
        if alt_addr.is_some() {
            state.missed = 0;
        } else if state.sent {
            state.missed += 1;
            if state.missed >= MISSED {
                state.missed = 0;
                state.choice = state.choice.wrapping_add(1);
            }
        }
        if new {
            self.send_alt_path(lighthouse, now);
        }
    }

    /// Lighthouse: an AltPath arrived through `tunnel` from `src`.
    pub(super) fn handle_alt_path(
        &mut self,
        tunnel: TunnelId,
        src: Endpoint,
        counter: u64,
        now: Instant,
    ) {
        let Endpoint::Udp(udp) = src else {
            return;
        };
        let Some(from) = self.shared.table.with_id(tunnel, |t| t.peer_overlay()) else {
            return;
        };
        // only lighthouses have records
        let Some(record) = self.records.get_mut(&from) else {
            return;
        };
        if record
            .alt
            .as_ref()
            .is_some_and(|alt| alt.tunnel == tunnel && alt.counter > counter)
        {
            return;
        }
        record.alt = Some(AltAddr {
            addr: udp.remote,
            tunnel,
            counter,
            expires: now + record.lasts,
            since_report: true,
        });
    }

    /// Lighthouse: what to keep of `old` in the record of a Report that came
    /// from `seen`. From another address, the node moved: an address we
    /// haven't heard of since is one in the network it left.
    pub(super) fn keep_alt(old: Option<Record>, seen: Option<SocketAddr>) -> Option<AltAddr> {
        let old = old?;
        let moved = old.seen.map(|a| a.ip()) != seen.map(|a| a.ip());
        let alt = old.alt.filter(|alt| !moved || alt.since_report)?;
        Some(AltAddr {
            since_report: false,
            ..alt
        })
    }

    /// Lighthouse: where `node` is besides the endpoint of our tunnel to it.
    pub(super) fn alt_addr(&self, node: Ipv6Addr) -> Option<SocketAddr> {
        let alt = self.records.get(&node)?.alt.as_ref()?;
        let endpoint = self.shared.table.with_overlay(&node, |t| t.endpoint())?;
        let Endpoint::Udp(udp) = endpoint else {
            return None;
        };
        (alt.addr.is_ipv4() != udp.remote.is_ipv4()).then_some(alt.addr)
    }

    pub(super) fn expire_alt_addrs(&mut self, now: Instant) {
        for record in self.records.values_mut() {
            record.alt.take_if(|alt| now >= alt.expires);
        }
    }
}
