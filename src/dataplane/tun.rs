//! TUN device, the TUN I/O thread, and the TUN sink.
//!
//! A device we create on Linux is opened with `IFF_VNET_HDR` and TSO/checksum
//! offload, so every read and write starts with a virtio-net header (see
//! `sys::tun`).
//!
//! A device we're handed (Android's `VpnService`) has no headers. For one,
//! the TUN thread puts a zeroed header in front of every packet it reads
//! (a complete packet, no offloads), so the rest of the data path sees the
//! same as with headers. The receive path merges nothing for it
//! (`TunOffload::None`), but still leaves TCP and UDP checksums partial
//! with `NEEDS_CSUM`, as for any device: the TUN sink completes them, as
//! the kernel would, and writes the packet without the header.
//!
//! In several networks, a node has a device for each where the system lets
//! it (`Devices`), so that the system chooses our address in the right one
//! for every packet. They share everything else: input thread `j` reads
//! queue `j` of every device, and a sink writes each record to the device
//! it's for (`Output::push_to`). So another device takes no more threads
//! and no more buffers, and can come and go while the node runs.

use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use arrayvec::ArrayVec;

use crate::dataplane::{
    buffer::{Buffer, BufferPool},
    gro::TunOffload,
    pipeline::{
        MAX_MESSAGES, Message, MessageMeta, Output, Pipeline, PipelineProducer, Sink, Work,
    },
    segment::checksum,
    vnet::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_LEN, VirtioNetHdr},
};
use crate::sys::event::StopEvent;
use crate::sys::tun::{self, Device, Reader};
use crate::util::stop::Stop;
use crate::util::work_queue;

const WORK_ITEM_BYTES: usize = 64 * 1024;
const BACKOFF: Duration = Duration::from_micros(50);

/// One queue of a TUN device, and what it supports.
pub struct TunDevice {
    device: Device,
    /// Every read and write starts with a virtio-net header, and reads may
    /// be superpackets (TSO).
    pub vnet_hdr: bool,
    /// Which superpackets the device takes.
    pub offload: TunOffload,
    /// The interface's name, if we know it.
    pub name: Option<String>,
}

impl TunDevice {
    /// A device someone else set up, e.g. Android's `VpnService`, with
    /// its addresses and routes: plain IP packets, no virtio-net headers.
    #[cfg(unix)]
    pub fn from_fd(fd: std::os::fd::OwnedFd) -> io::Result<TunDevice> {
        Ok(TunDevice {
            device: Device::from_fd(fd)?,
            vnet_hdr: false,
            offload: TunOffload::None,
            name: None,
        })
    }

    /// The queues of a device we created.
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    pub fn created(created: tun::Created) -> Vec<Arc<TunDevice>> {
        let queues = created.queues.into_iter();
        let queue = |device| TunDevice {
            device,
            vnet_hdr: created.vnet_hdr,
            offload: offload(created.vnet_hdr, created.udp_offload),
            name: Some(created.name.clone()),
        };
        queues.map(queue).map(Arc::new).collect()
    }

    /// The queues of a device the privileged parent created and handed over,
    /// each as its handles (see `node::privsep`), with the headers and
    /// offloads it created it with.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn given(
        queues: Vec<Vec<crate::sys::channel::OwnedHandle>>,
        vnet_hdr: bool,
        udp_offload: bool,
        name: String,
    ) -> io::Result<Vec<Arc<TunDevice>>> {
        let queues = queues.into_iter().map(Device::from_handles);
        Ok(TunDevice::created(tun::Created {
            queues: queues.collect::<io::Result<_>>()?,
            vnet_hdr,
            udp_offload,
            name,
        }))
    }
}

impl TunDevice {
    /// Write one plain IP packet, checksums complete (e.g. the resolver's
    /// answers); `false` if the system rejected it.
    pub fn write_packet(&self, packet: &[u8]) -> bool {
        if self.vnet_hdr {
            self.device.write(&[&[0; VIRTIO_NET_HDR_LEN], packet])
        } else {
            self.device.write(&[packet])
        }
    }
}

/// The superpackets a device takes, from how it was created.
#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
fn offload(vnet_hdr: bool, udp_offload: bool) -> TunOffload {
    match (vnet_hdr, udp_offload) {
        (false, _) => TunOffload::None,
        (true, false) => TunOffload::Tcp,
        (true, true) => TunOffload::TcpUdp,
    }
}

/// The most devices at once: twice the networks a node can be in, since
/// others may come before the old ones go. (Windows waits for at most 64
/// objects at once.)
pub const MAX_DEVICES: usize = 32;

/// How long to wait for the threads to let go of a removed device.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// A device's queues.
pub type Queues = Vec<Arc<TunDevice>>;

/// The node's TUN devices, each with a number it keeps for as long as it's
/// there: one per network, or one for all. Number 0 is always there.
pub struct Devices {
    current: ArcSwap<Current>,
    /// What all of them take.
    pub offload: TunOffload,
    /// Held while changing them.
    changing: Mutex<()>,
}

/// The devices until the next change.
struct Current {
    /// By their numbers.
    devices: Vec<Option<Queues>>,
    /// Set once there are others: wakes the input threads.
    superseded: StopEvent,
}

impl Current {
    fn device(&self, number: u8, queue: usize) -> Option<&Arc<TunDevice>> {
        let queues = self.devices.get(usize::from(number))?.as_ref()?;
        queues.get(queue % queues.len())
    }
}

impl Devices {
    /// The devices with their queues, numbered from 0.
    pub fn new(devices: Vec<Queues>) -> io::Result<Devices> {
        let first = devices.first().and_then(|queues| queues.first());
        let offload = first
            .ok_or_else(|| io::Error::other("no TUN device"))?
            .offload;
        let new = Devices {
            current: ArcSwap::from_pointee(Current {
                devices: Vec::new(),
                superseded: StopEvent::new()?,
            }),
            offload,
            changing: Mutex::new(()),
        };
        new.add((0..).zip(devices).collect())?;
        Ok(new)
    }

    /// The numbers of the devices.
    pub fn numbers(&self) -> Vec<u8> {
        let current = self.current.load();
        let devices = (0..).zip(&current.devices);
        devices
            .filter(|(_, d)| d.is_some())
            .map(|(n, _)| n)
            .collect()
    }

    /// How many queues each device has.
    pub fn queues(&self) -> usize {
        let current = self.current.load();
        current.devices[0].as_ref().map_or(1, Vec::len)
    }

    /// The first device's first queue.
    pub fn first(&self) -> Arc<TunDevice> {
        let current = self.current.load();
        let first = current.device(0, 0);
        first.expect("the first device stays").clone()
    }

    /// Add devices with these numbers: one that's there already, but not the
    /// first, is left over from a change that failed, and goes.
    pub fn add(&self, devices: Vec<(u8, Queues)>) -> io::Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        let _changing = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.current.load().devices.clone();
        for (number, queues) in devices {
            let at = usize::from(number);
            if at >= MAX_DEVICES || queues.is_empty() || (at == 0 && !all.is_empty()) {
                return Err(io::Error::other(format!("no room for TUN device {number}")));
            }
            // what the workers coalesce is for any of them
            if queues.iter().any(|q| q.offload != self.offload) {
                return Err(io::Error::other(
                    "the system's TUN devices don't have the same offloads",
                ));
            }
            all.resize(all.len().max(at + 1), None);
            all[at] = Some(queues);
        }
        self.change(all)
    }

    /// Remove the devices whose numbers aren't in `keep`, and wait until
    /// nothing uses them anymore, so that whoever created them can take them
    /// down.
    pub fn retain(&self, keep: &[u8]) -> io::Result<()> {
        let _changing = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.current.load().devices.clone();
        let mut gone: Queues = Vec::new();
        for (number, device) in all.iter_mut().enumerate().skip(1) {
            if !keep.iter().any(|&k| usize::from(k) == number) {
                gone.extend(device.take().into_iter().flatten());
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        self.change(all)?;
        let start = Instant::now();
        // ours are the last ones then, so that they are closed right here
        while gone.iter().any(|device| Arc::strong_count(device) > 1) {
            if start.elapsed() > RELEASE_TIMEOUT {
                return Err(io::Error::other("a TUN device is still in use"));
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    fn change(&self, devices: Vec<Option<Queues>>) -> io::Result<()> {
        let new = Current {
            devices,
            superseded: StopEvent::new()?,
        };
        self.current.swap(Arc::new(new)).superseded.set();
        Ok(())
    }
}

/// A device's queue, as its input thread has it.
struct Source {
    device: Arc<TunDevice>,
    /// The queue's one reader: this thread's.
    reader: Reader,
}

/// The I/O thread for one queue of every TUN device: reads packets and
/// dispatches them as work items to the work queue, in order through its
/// pipeline.
pub struct TunInput<'n, 'a> {
    devices: Arc<Devices>,
    queue: usize,
    /// What `sources` are from.
    current: Arc<Current>,
    sources: Vec<Source>,
    /// Which of `sources` the next work item starts with: each in turn, so
    /// that a busy one doesn't keep the others waiting.
    next: usize,
    pool: &'a BufferPool,
    pipeline: &'n Pipeline<'a>,
    producer: PipelineProducer<'a>,
    work: work_queue::Sender<Work<'n, 'a>>,
    stop: &'n Stop,
    /// A packet that didn't fit into the previous work item anymore. The
    /// size of a TUN read is only known after reading it.
    carry: Option<Message<'a>>,
    /// Buffers taken from the pool for the next reads, many at once: the
    /// next one last.
    spare: ArrayVec<Buffer<'a>, SPARE_BUFFERS>,
}

/// How many buffers a TUN input takes from its pool at once.
const SPARE_BUFFERS: usize = 16;

impl<'n, 'a> TunInput<'n, 'a> {
    pub fn new(
        devices: Arc<Devices>,
        queue: usize,
        pool: &'a BufferPool,
        pipeline: &'n Pipeline<'a>,
        producer: PipelineProducer<'a>,
        work: work_queue::Sender<Work<'n, 'a>>,
        stop: &'n Stop,
    ) -> TunInput<'n, 'a> {
        let mut input = TunInput {
            current: devices.current.load_full(),
            devices,
            queue,
            sources: Vec::new(),
            next: 0,
            pool,
            pipeline,
            producer,
            work,
            stop,
            carry: None,
            spare: ArrayVec::new(),
        };
        input.take_sources();
        input
    }

    /// The queues of the devices there are: with the readers of those we had
    /// already.
    fn take_sources(&mut self) {
        let mut old = std::mem::take(&mut self.sources);
        for queues in self.current.devices.iter().flatten() {
            // (every device has as many as there are threads)
            let Some(device) = queues.get(self.queue) else {
                continue;
            };
            let had = old.iter().position(|s| Arc::ptr_eq(&s.device, device));
            self.sources.push(match had {
                Some(at) => old.swap_remove(at),
                None => Source {
                    reader: device.device.reader(),
                    device: device.clone(),
                },
            });
        }
        self.next = 0;
    }

    /// Follow a change of the devices.
    fn follow(&mut self) {
        let current = self.devices.current.load();
        if Arc::ptr_eq(&current, &self.current) {
            return;
        }
        let current = arc_swap::Guard::into_inner(current);
        self.current = current;
        self.take_sources();
    }

    /// Run until stopped or the work queue is closed.
    pub fn run(mut self) -> io::Result<()> {
        while !self.stop.is_stopped() {
            if !self.run_once()? {
                break;
            }
        }
        Ok(())
    }

    /// Wait for packets, read as many as fit into one work item, and
    /// dispatch it. Returns `false` once the work queue is closed, or when
    /// stopped while waiting for room in the pipeline.
    pub fn run_once(&mut self) -> io::Result<bool> {
        self.follow();
        // which of the sources may have packets, as bits
        let mut ready = match self.carry {
            None => self.wait_readable()?,
            Some(_) => !0,
        };
        let mut messages = ArrayVec::<Message, MAX_MESSAGES>::new();
        let mut bytes = 0;
        if let Some(message) = self.carry.take() {
            bytes += message.buf.len();
            messages.push(message);
        }
        let count = self.sources.len();
        let start = self.next;
        if count > 0 {
            self.next = (start + 1) % count;
        }
        let mut turns = (0..count).map(|i| (start + i) % count);
        let mut source = turns.next();
        while !messages.is_full() {
            let Some(at) = source else {
                break;
            };
            if ready & 1 << at == 0 {
                source = turns.next();
                continue;
            }
            let Some(message) = self.read(at)? else {
                // empty: the next one
                ready &= !(1 << at);
                continue;
            };
            let len = message.buf.len();
            if !messages.is_empty() && bytes + len > WORK_ITEM_BYTES {
                // would overflow the item's output: start the next item
                // with this packet instead
                self.carry = Some(message);
                break;
            }
            bytes += len;
            messages.push(message);
        }
        if messages.is_empty() {
            return Ok(true);
        }
        let ticket = loop {
            match self.producer.reserve() {
                Some(ticket) => break ticket,
                None if self.stop.is_stopped() => return Ok(false),
                None => thread::sleep(BACKOFF),
            }
        };
        let work = Work {
            pipeline: self.pipeline,
            ticket,
            messages,
        };
        match self.work.send(work) {
            Ok(()) => Ok(true),
            Err(err) => {
                let work = err.into_inner();
                work.pipeline.complete(work.ticket, None);
                Ok(false)
            }
        }
    }

    /// Read one packet from the source `at`, or `None` if there is nothing to
    /// read right now (or we're stopped while waiting for a buffer).
    fn read(&mut self, at: usize) -> io::Result<Option<Message<'a>>> {
        let mut buf = loop {
            if let Some(buf) = self.spare.pop() {
                break buf;
            }
            // the pool's top buffer last, to be used first
            self.spare = self.pool.get_many(SPARE_BUFFERS);
            self.spare.reverse();
            if self.spare.is_empty() {
                if self.stop.is_stopped() {
                    return Ok(None);
                }
                thread::sleep(BACKOFF);
            }
        };
        // without headers, put a zeroed one in front (see above)
        let Source { device, reader } = &mut self.sources[at];
        let offset = if device.vnet_hdr {
            0
        } else {
            VIRTIO_NET_HDR_LEN
        };
        let Some(n) = device.device.read(reader, &mut buf.spare_mut()[offset..])? else {
            // nothing read: keep it for the next read (there's room, it
            // came from here)
            self.spare.push(buf);
            return Ok(None);
        };
        buf.spare_mut()[..offset].fill(0);
        buf.set_len(offset + n);
        Ok(Some(Message {
            buf,
            meta: MessageMeta::Tun,
        }))
    }

    /// Wait until a device is readable, there are others, or we're stopped:
    /// which of the sources may have packets, as bits.
    fn wait_readable(&self) -> io::Result<u32> {
        let devices: ArrayVec<&Device, MAX_DEVICES> =
            self.sources.iter().map(|s| &s.device.device).collect();
        tun::wait_readable(&devices, [self.stop.event(), &self.current.superseded])
    }
}

/// Writes every output record (virtio-net header plus packet) to a queue of
/// the TUN device it's for, one `write` each; for a device without headers,
/// as a plain packet (see above).
pub struct TunSink {
    devices: Arc<Devices>,
    queue: usize,
    pub stats: Arc<TunSinkStats>,
}

/// Counters of a TUN sink: packets written, and failed writes.
#[derive(Default, Debug)]
pub struct TunSinkStats {
    pub written: AtomicU64,
    pub errors: AtomicU64,
}

impl TunSink {
    pub fn new(devices: Arc<Devices>, queue: usize) -> TunSink {
        TunSink {
            devices,
            queue,
            stats: Arc::default(),
        }
    }
}

impl<'a> Sink<'a> for TunSink {
    fn write(
        &self,
        outputs: &mut dyn Iterator<Item = Output<'a>>,
        _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
    ) {
        for output in outputs {
            // not longer: a removed device waits for us
            let current = self.devices.current.load();
            for record in output.all_records().filter(|r| !r.fragment) {
                let written = match current.device(record.device, self.queue) {
                    Some(device) if device.vnet_hdr => device.device.write(&[record.data]),
                    Some(device) => write_plain(&device.device, record.data),
                    // its network is gone
                    None => false,
                };
                // e.g. the system rejected the packet, or the queue is
                // full: drop it
                let counter = if written {
                    &self.stats.written
                } else {
                    &self.stats.errors
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Write a record to a device without virtio-net headers: complete a
/// partial checksum (`NEEDS_CSUM`), then write the packet alone. A
/// superpacket can't be written to such a device, and is dropped (the
/// receive path never makes one for it).
fn write_plain(device: &Device, record: &[u8]) -> bool {
    let Ok(hdr) = VirtioNetHdr::decode(record) else {
        return false;
    };
    let packet = &record[VIRTIO_NET_HDR_LEN..];
    if hdr.gso_type != 0 {
        return false;
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0 {
        return device.write(&[packet]);
    }
    let Some((at, sum)) = partial_checksum(&hdr, packet) else {
        return false;
    };
    device.write(&[&packet[..at], &sum, &packet[at + 2..]])
}

/// For a packet with a partial checksum (`NEEDS_CSUM`): where the complete
/// one goes, and what it is; `None` if that's outside the packet.
pub(crate) fn partial_checksum(hdr: &VirtioNetHdr, packet: &[u8]) -> Option<(usize, [u8; 2])> {
    // The checksum field holds the pseudo-header sum: summing from
    // csum_start over the rest of the packet includes it. Like the kernel,
    // write 0xffff for a result of 0, which for UDP would mean "no
    // checksum".
    let start = usize::from(hdr.csum_start);
    let at = start + usize::from(hdr.csum_offset);
    if at + 2 > packet.len() {
        return None;
    }
    let sum = match checksum(&packet[start..], 0) {
        0 => 0xffff,
        sum => sum,
    };
    Some((at, sum.to_be_bytes()))
}

// The tests use a socket pair as a device without headers.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use crate::dataplane::{
        buffer::{OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
        gro::Coalescer,
        segment::{pseudo_header_sum, set_ipv4_header_checksum},
    };
    use crate::util::work_queue::bounded;
    use nix::errno::Errno;
    use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockType, recv, send, socketpair};
    use std::os::fd::{AsRawFd, OwnedFd};

    /// A device without headers, and the other end of it: a socket pair
    /// that keeps packets apart, like a TUN device.
    fn plain_device() -> (Arc<Devices>, OwnedFd) {
        let (device, theirs) = plain_queue();
        (Arc::new(Devices::new(vec![vec![device]]).unwrap()), theirs)
    }

    fn plain_queue() -> (Arc<TunDevice>, OwnedFd) {
        let (ours, theirs) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .unwrap();
        (Arc::new(TunDevice::from_fd(ours).unwrap()), theirs)
    }

    /// Store a transport checksum the way a sender would: complete.
    fn complete_checksum(p: &mut [u8], l4: usize, proto: u8, at: usize) {
        let pseudo = pseudo_header_sum(p, proto, p.len() - l4);
        let sum = match checksum(&p[l4..], u64::from(pseudo)) {
            0 => 0xffff,
            sum => sum,
        };
        p[l4 + at..l4 + at + 2].copy_from_slice(&sum.to_be_bytes());
    }

    fn udp6(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 40 + udp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&5678u16.to_be_bytes());
        p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        complete_checksum(&mut p, 40, 17, 6);
        p
    }

    fn tcp4(payload: &[u8]) -> Vec<u8> {
        let len = 40 + payload.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        set_ipv4_header_checksum(&mut p);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&80u16.to_be_bytes());
        p[24..28].copy_from_slice(&1000u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x18; // PSH, ACK
        p[34..36].copy_from_slice(&1000u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        complete_checksum(&mut p, 20, 6, 16);
        p
    }

    fn receive(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = vec![0; 70_000];
        let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT).unwrap();
        buf.truncate(n);
        buf
    }

    /// What the receive path writes for a device without headers (records
    /// with partial checksums) reaches it as the sender's packets.
    #[test]
    fn plain_device_gets_complete_packets() {
        let (device, theirs) = plain_device();
        let sink = TunSink::new(device, 0);
        // a UDP datagram whose checksum comes out as 0, which UDP writes as
        // 0xffff (0 means "no checksum")
        let mut zero = udp6(&[0; 2]);
        zero[46..48].fill(0);
        let pseudo = pseudo_header_sum(&zero, 17, zero.len() - 40);
        let folded = !checksum(&zero[40..], u64::from(pseudo));
        zero[48..50].copy_from_slice(&(0xffff - folded).to_be_bytes());
        complete_checksum(&mut zero, 40, 17, 6);
        assert_eq!(zero[46..48], [0xff, 0xff]);
        let packets = [udp6(&[7; 100]), tcp4(b"hello"), udp6(&[1, 2, 3]), zero];
        let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
        let mut gro = Coalescer::new(TunOffload::None);
        for p in &packets {
            gro.append(&mut out, 0, p).unwrap();
        }
        // the records really have partial checksums
        assert!(
            out.records()
                .zip(&packets)
                .all(|(r, p)| r[VIRTIO_NET_HDR_LEN..] != p[..])
        );
        sink.write(&mut std::iter::once(out), None);
        assert_eq!(sink.stats.written.load(Ordering::Relaxed), 4);
        for p in &packets {
            assert_eq!(&receive(&theirs), p);
        }
    }

    #[test]
    fn plain_device_drops_superpackets() {
        let (device, theirs) = plain_device();
        let sink = TunSink::new(device, 0);
        let p = udp6(&[0; 100]);
        let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
        let record = out.push(VIRTIO_NET_HDR_LEN + p.len()).unwrap();
        record.fill(0);
        record[1] = 5; // GSO_UDP_L4
        record[VIRTIO_NET_HDR_LEN..].copy_from_slice(&p);
        sink.write(&mut std::iter::once(out), None);
        assert_eq!(sink.stats.errors.load(Ordering::Relaxed), 1);
        let mut buf = [0; 16];
        assert_eq!(
            recv(theirs.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT),
            Err(Errno::EAGAIN)
        );
    }

    struct Discard;

    impl<'a> Sink<'a> for Discard {
        fn write(
            &self,
            outputs: &mut dyn Iterator<Item = Output<'a>>,
            _streams: Option<&mut crate::dataplane::stream::StreamSender<'a>>,
        ) {
            outputs.for_each(drop);
        }
    }

    /// Each packet goes to its device; one for a device that's gone is
    /// dropped.
    #[test]
    fn packets_go_to_their_devices() {
        let (devices, first) = plain_device();
        let (second, theirs) = plain_queue();
        devices.add(vec![(1, vec![second])]).unwrap();
        let sink = TunSink::new(devices.clone(), 0);
        let packets = [udp6(b"first"), udp6(b"second"), udp6(b"third")];
        let write = || {
            let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
            let mut gro = Coalescer::new(TunOffload::None);
            for (p, device) in packets.iter().zip([0, 1, 7]) {
                gro.append(&mut out, device, p).unwrap();
            }
            sink.write(&mut std::iter::once(out), None);
        };
        write();
        assert_eq!(receive(&first), packets[0]);
        assert_eq!(receive(&theirs), packets[1]);
        assert_eq!(sink.stats.errors.load(Ordering::Relaxed), 1);
        devices.retain(&[0]).unwrap();
        write();
        assert_eq!(receive(&first), packets[0]);
        assert_eq!(sink.stats.errors.load(Ordering::Relaxed), 3);
        // nothing holds it open anymore
        let mut buf = [0; 16];
        let end = recv(theirs.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT);
        assert!(matches!(end, Ok(0) | Err(Errno::ECONNRESET)), "{end:?}");
    }

    /// Superpackets are only made of packets for the same device.
    #[test]
    fn devices_are_coalesced_apart() {
        let mut p = tcp4(b"hello");
        p[6] = 0x40; // Don't Fragment
        p[33] = 0x10; // ACK
        set_ipv4_header_checksum(&mut p);
        let mut q = p.clone();
        q[4..6].copy_from_slice(&1u16.to_be_bytes());
        q[24..28].copy_from_slice(&1005u32.to_be_bytes());
        set_ipv4_header_checksum(&mut q);
        for (device, records) in [(1, 1), (2, 2)] {
            let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
            let mut gro = Coalescer::new(TunOffload::Tcp);
            gro.append(&mut out, 1, &p).unwrap();
            gro.append(&mut out, device, &q).unwrap();
            assert_eq!(out.records().count(), records);
        }
    }

    /// The input thread reads all devices, those that come later, too, and
    /// lets go of those that are removed, while it waits; and a busy one
    /// doesn't keep the others waiting.
    #[test]
    fn reads_all_devices_as_they_come_and_go() {
        let (devices, first) = plain_device();
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (mut txs, rx) = bounded(16, 1, 1);
        let stop: &Stop = Box::leak(Box::new(Stop::new().unwrap()));
        let input = TunInput::new(
            devices.clone(),
            0,
            BufferPool::leaked(256, RECV_BUF_SIZE),
            pipeline,
            producer,
            txs.pop().unwrap(),
            stop,
        );
        let send = |to: &OwnedFd, p: &[u8]| {
            send(to.as_raw_fd(), p, MsgFlags::empty()).unwrap();
        };
        // the next packet with this payload, among others
        let expect = |payload: &[u8]| {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(10) {
                let Some(work) = rx.try_recv() else {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                };
                let end = |m: &Message| m.buf.ends_with(payload);
                let found = work.messages.iter().any(end);
                work.pipeline.complete(work.ticket, None);
                if found {
                    return;
                }
            }
            panic!("no {payload:?}");
        };
        thread::scope(|scope| {
            let running = scope.spawn(|| input.run());
            send(&first, &udp6(b"one"));
            expect(b"one");
            let (second, theirs) = plain_queue();
            devices.add(vec![(1, vec![second])]).unwrap();
            // the first one stays
            assert!(devices.add(vec![(0, vec![plain_queue().0])]).is_err());
            send(&theirs, &udp6(b"two"));
            expect(b"two");
            for _ in 0..40 {
                send(&first, &udp6(&[0; 1000]));
            }
            send(&theirs, &udp6(b"three"));
            expect(b"three");
            devices.retain(&[0]).unwrap();
            send(&first, &udp6(b"four"));
            expect(b"four");
            // the number is free again
            let (third, theirs) = plain_queue();
            devices.add(vec![(1, vec![third])]).unwrap();
            send(&theirs, &udp6(b"five"));
            expect(b"five");
            stop.stop();
            running.join().unwrap().unwrap();
        });
    }

    /// Packets read from a device without headers get a zeroed one.
    #[test]
    fn plain_device_reads_get_a_zeroed_header() {
        let (device, theirs) = plain_device();
        let (pipeline, producer) = Pipeline::leaked(16, Box::new(Discard), None);
        let (mut txs, rx) = bounded(16, 1, 1);
        let tx = txs.pop().unwrap();
        let stop = Box::leak(Box::new(Stop::new().unwrap()));
        let mut input = TunInput::new(
            device,
            0,
            BufferPool::leaked(8, RECV_BUF_SIZE),
            pipeline,
            producer,
            tx,
            stop,
        );
        let packets = [udp6(&[5; 300]), tcp4(b"x")];
        for p in &packets {
            send(theirs.as_raw_fd(), p, MsgFlags::empty()).unwrap();
        }
        assert!(input.run_once().unwrap());
        let work = rx.try_recv().unwrap();
        assert_eq!(work.messages.len(), 2);
        for (m, p) in work.messages.iter().zip(&packets) {
            assert_eq!(&m.buf[..VIRTIO_NET_HDR_LEN], &[0; VIRTIO_NET_HDR_LEN]);
            assert_eq!(&m.buf[VIRTIO_NET_HDR_LEN..], &p[..]);
        }
        work.pipeline.complete(work.ticket, None);
    }
}
