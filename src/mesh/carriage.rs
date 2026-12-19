//! The carriage: each packet the host routes into the mesh's device goes
//! to the host owning its destination, or is answered at once; each
//! packet a peer sends passes the receipt checks before it is written
//! back into the device, coalesced.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};

use super::link::{Links, PathKind, View, usable};
use super::offload::{Coalescer, Fit, SegError, VNET_HDR_LEN, VnetHdr, segment};
use super::packet::{self, FRAGMENTATION_NEEDED, HOST_UNREACHABLE};
use super::status::{Reason, Tally};
use super::table::{Route, Table};
use super::tun::Tun;

/// Most frames read from the device before what they became is sent.
const READS_PER_BURST: usize = 64;

pub struct Carriage {
    pub table: Arc<Table>,
    pub links: Arc<Links>,
    /// Counts that belong to no peer.
    pub tally: Arc<Tally>,
    /// Each peer's counts, by index into the table's peers.
    pub peers: Vec<Arc<Tally>>,
}

impl Carriage {
    /// Answers `orig`, a packet for `dst` on `network`, with ICMP
    /// destination unreachable written into the device, from an address
    /// of another host's block that the firewall's checks accept.
    // [spec:ars:req:network.failure]
    // [spec:ars:req:network.mtu]
    fn answer(&self, tun: &Tun, orig: &[u8], network: usize, dst: Ipv4Addr, code: u8, mtu: usize) {
        let Some(src) = self.table.icmp_source(network, dst) else {
            return;
        };
        let mtu = u16::try_from(mtu).unwrap_or(u16::MAX);
        if let Some(icmp) = packet::unreachable(orig, src, code, mtu) {
            write_answer(tun, &icmp);
        }
    }

    /// Answers `orig`, a packet for `dst` on `network` whose owning host
    /// has no usable path, with its [`refusal`].
    // [spec:ars:req:network.failure]
    // [spec:ars:req:network.failure.reset]
    fn refuse(&self, tun: &Tun, orig: &[u8], network: usize, dst: Ipv4Addr) {
        if let Some(answer) = refusal(orig, self.table.icmp_source(network, dst)) {
            write_answer(tun, &answer);
        }
    }

    /// Reads the device and sends what it reads, until the device fails.
    pub fn send_loop(self: Arc<Self>, tun: Tun) -> Result<()> {
        tun.set_nonblocking()?;
        let peers = self.table.peers.len();
        let mut out = Outbound {
            carriage: &self,
            tun,
            view: (0, vec![]),
            paths: vec![None; peers],
            arena: BytesMut::with_capacity(1 << 20),
            segments: Vec::with_capacity(64),
            frame: vec![0u8; 65536 + VNET_HDR_LEN],
            batches: (0..peers).map(|_| Vec::with_capacity(1024)).collect(),
        };
        loop {
            if out.tun.wait_readable(Duration::from_secs(1))? {
                out.burst()?;
            }
        }
    }

    /// Writes into the device what `peer` sent, minus what fails the
    /// receipt checks, given which networks the two carry.
    // [spec:ars:req:network.carriage+1]
    // [spec:ars:req:network.throughput]
    pub fn deliver(
        &self,
        tun: &Tun,
        peer: usize,
        carried: &[bool],
        packets: &mut [Bytes],
        coalescer: &mut Coalescer,
    ) {
        let tally = &self.peers[peer];
        let mut admitted = 0;
        for slot in packets.iter_mut() {
            let p = std::mem::take(slot);
            match self.table.admit(peer, carried, &p) {
                Ok(()) => {
                    coalescer.push(&p);
                    admitted += 1;
                }
                Err(refused) => tally.add(Reason::Received(refused), 1),
            }
        }
        let mut failed = 0;
        coalescer.flush(|frame| {
            if tun.write(frame).is_err() {
                failed += 1;
            }
        });
        tally.received.fetch_add(admitted, Relaxed);
        tally.add(Reason::DeviceWrite, failed);
    }
}

/// The answer to `orig`, a packet whose owning host has no usable path: a
/// TCP segment of a connection gets a reset, which ends the connection
/// where ICMP would leave it retrying, and anything else ICMP host
/// unreachable from `icmp_source`. `None` where neither may answer.
// [spec:ars:req:network.failure]
// [spec:ars:req:network.failure.reset]
fn refusal(orig: &[u8], icmp_source: Option<Ipv4Addr>) -> Option<Vec<u8>> {
    packet::reset(orig).or_else(|| packet::unreachable(orig, icmp_source?, HOST_UNREACHABLE, 0))
}

/// Writes `answer`, a packet the host makes for a member, into the device,
/// behind a virtio header that asks nothing of it.
fn write_answer(tun: &Tun, answer: &[u8]) {
    let mut frame = vec![0u8; VNET_HDR_LEN];
    frame.extend_from_slice(answer);
    let _ = tun.write(&frame);
}

/// The sending thread's state.
struct Outbound<'a> {
    carriage: &'a Carriage,
    tun: Tun,
    view: View,
    /// Each peer's path and largest packet, looked up once per burst.
    paths: Vec<Option<(Option<PathKind>, Option<usize>)>>,
    arena: BytesMut,
    segments: Vec<Bytes>,
    frame: Vec<u8>,
    /// What each peer is sent at the end of the burst.
    batches: Vec<Vec<Bytes>>,
}

impl Outbound<'_> {
    fn burst(&mut self) -> Result<()> {
        self.carriage.links.refresh(&mut self.view);
        self.paths.fill(None);
        let mut frame = std::mem::take(&mut self.frame);
        let mut result = Ok(());
        for _ in 0..READS_PER_BURST {
            let n = match self.tun.read(&mut frame) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    result = Err(e.into());
                    break;
                }
            };
            if n > VNET_HDR_LEN {
                let hdr = VnetHdr::decode(&frame[..VNET_HDR_LEN]);
                self.route(&hdr, &mut frame[VNET_HDR_LEN..n]);
            }
        }
        self.frame = frame;
        for (peer, batch) in self.batches.iter_mut().enumerate() {
            if batch.is_empty() {
                continue;
            }
            match &self.view.1[peer] {
                Some(link) => {
                    link.send(batch);
                }
                None => self.carriage.peers[peer].add(Reason::NoConnection, batch.len() as u64),
            }
            batch.clear();
        }
        result
    }

    fn path(&mut self, peer: usize) -> (Option<PathKind>, Option<usize>) {
        let link = self.view.1[peer].as_ref();
        *self.paths[peer]
            .get_or_insert_with(|| link.map_or((None, None), |l| (l.path(), l.max_packet())))
    }

    // [spec:ars:req:network.carriage+1]
    // [spec:ars:req:network.transport]
    // [spec:ars:req:network.failure]
    // [spec:ars:req:network.mtu]
    fn route(&mut self, hdr: &VnetHdr, pkt: &mut [u8]) {
        let c = self.carriage;
        let Some((src, dst)) = packet::addresses(pkt) else {
            let version4 = pkt.first().is_some_and(|b| b >> 4 == 4);
            c.tally.add(
                if version4 {
                    Reason::Malformed
                } else {
                    Reason::NotIpv4
                },
                1,
            );
            return;
        };
        let (network, peer) = match c.table.route(dst) {
            Route::Peer { network, peer } => (network, peer),
            Route::Uncovered { network } => {
                c.answer(&self.tun, pkt, network, dst, HOST_UNREACHABLE, 0);
                return c.tally.add(Reason::Uncovered, 1);
            }
            Route::Own { .. } => return c.tally.add(Reason::OwnBlock, 1),
            Route::Outside => return c.tally.add(Reason::OutsideNetworks, 1),
        };
        if !c.table.local_source(network, src) {
            return c.tally.add(Reason::ForeignSource, 1);
        }
        let tally = &c.peers[peer];
        let (path, max) = self.path(peer);
        let carries = self.view.1[peer]
            .as_ref()
            .is_some_and(|l| l.carries(network));
        let transport = c.table.networks[network].transport;
        let max = match usable(path, max, carries, transport) {
            Ok(max) => max,
            Err(reason) => {
                c.refuse(&self.tun, pkt, network, dst);
                return tally.add(reason, 1);
            }
        };
        match segment(hdr, pkt, max, &mut self.arena, &mut self.segments) {
            Ok(fit) => {
                if fit == Fit::Shrunk {
                    c.answer(&self.tun, pkt, network, dst, FRAGMENTATION_NEEDED, max);
                    tally.shrunk.fetch_add(1, Relaxed);
                }
                self.batches[peer].append(&mut self.segments);
            }
            Err(e) => {
                self.segments.clear();
                match e {
                    SegError::TooBig => {
                        c.answer(&self.tun, pkt, network, dst, FRAGMENTATION_NEEDED, max);
                        tally.add(Reason::TooBig, 1);
                    }
                    SegError::NotIpv4 => c.tally.add(Reason::NotIpv4, 1),
                    SegError::Malformed => c.tally.add(Reason::Malformed, 1),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use anyhow::{Result, ensure};

    use super::refusal;
    use crate::mesh::packet::PROTO_TCP;
    use crate::mesh::packet::testing::{DST, tcp_packet, udp_packet};

    /// What answered a packet: its protocol, its source and, for ICMP, its
    /// type and code, or for TCP its flags.
    type Answer = Option<(u8, Ipv4Addr, u8, u8)>;

    // [spec:ars:req:network.failure.reset/test]
    #[test]
    fn refusals_reset_connections_and_icmp_the_rest() -> Result<()> {
        struct Refusals {
            data: Answer,
            data_without_source: Answer,
            syn: Answer,
            udp: Answer,
            udp_without_source: Answer,
        }
        const BLOCK: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 16);
        fn refuse() -> Refusals {
            let answered = |p: Vec<u8>, source| {
                refusal(&p, source).map(|a| {
                    let (proto, from) = (a[9], Ipv4Addr::new(a[12], a[13], a[14], a[15]));
                    let (kind, code) = if proto == PROTO_TCP {
                        (a[33], 0)
                    } else {
                        (a[20], a[21])
                    };
                    (proto, from, kind, code)
                })
            };
            let data = || tcp_packet(100, 1000, 0x18, false);
            Refusals {
                data: answered(data(), Some(BLOCK)),
                data_without_source: answered(data(), None),
                syn: answered(tcp_packet(0, 1000, 0x02, false), Some(BLOCK)),
                udp: answered(udp_packet(100, true), Some(BLOCK)),
                udp_without_source: answered(udp_packet(100, true), None),
            }
        }
        fn check(
            Refusals {
                data,
                data_without_source,
                syn,
                udp,
                udp_without_source,
            }: Refusals,
        ) -> Result<()> {
            // A reset comes from the member the segment was for, whatever
            // the block's address; ICMP host unreachable (3, 1) from the
            // block's.
            let reset = Some((PROTO_TCP, DST, 0x04, 0));
            ensure!(data == reset, "a data segment: {data:?}");
            ensure!(
                data_without_source == reset,
                "without a source: {data_without_source:?}"
            );
            let icmp = Some((1, BLOCK, 3, 1));
            ensure!(syn == icmp, "a SYN: {syn:?}");
            ensure!(udp == icmp, "UDP: {udp:?}");
            ensure!(
                udp_without_source.is_none(),
                "UDP without a source: {udp_without_source:?}"
            );
            Ok(())
        }
        check(refuse())
    }
}
