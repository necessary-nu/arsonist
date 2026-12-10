//! Segmentation of the TUN device's super-packets into datagrams, and
//! coalescing of received datagrams back into super-packets, as
//! wireguard-go and Tailscale do with an `IFF_VNET_HDR` TUN device. Only
//! IPv4 is carried.

use bytes::{Bytes, BytesMut};

use super::packet::{PROTO_TCP, PROTO_UDP, be16, dont_fragment, fragment, ip_checksum, put16};

pub const VNET_HDR_LEN: usize = 10;

pub const F_NEEDS_CSUM: u8 = 1;
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
pub const GSO_ECN: u8 = 0x80;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_CWR: u8 = 0x80;

/// `struct virtio_net_hdr`, little-endian as on every host the mesh runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn decode(b: &[u8]) -> Self {
        let u = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u(2),
            gso_size: u(4),
            csum_start: u(6),
            csum_offset: u(8),
        }
    }

    pub fn encode(&self, b: &mut [u8]) {
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
    }
}

/// Adds the Internet checksum of `data` to `initial`, unfolded.
///
/// Sums native-endian 32-bit words and swaps once at the end, which RFC 1071
/// allows because the one's complement sum does not depend on byte order.
/// `data` must start at an even offset of the checksummed range.
pub fn sum(data: &[u8], initial: u64) -> u64 {
    let mut acc: u64 = 0;
    let (words, rem) = data.as_chunks::<4>();
    for w in words {
        acc += u64::from(u32::from_ne_bytes(*w));
    }
    if !rem.is_empty() {
        let mut last = [0u8; 4];
        last[..rem.len()].copy_from_slice(rem);
        acc += u64::from(u32::from_ne_bytes(last));
    }
    let folded = fold(acc);
    let be = if cfg!(target_endian = "little") {
        folded.swap_bytes()
    } else {
        folded
    };
    initial + u64::from(be)
}

pub fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn pseudo_sum(ip: &[u8], proto: u8, len: usize) -> u64 {
    sum(&ip[12..20], 0) + u64::from(proto) + len as u64
}

#[derive(Debug, PartialEq, Eq)]
pub enum SegError {
    NotIpv4,
    Malformed,
    /// Larger than the path carries, with DF set, and not TCP, which could
    /// be split: the caller answers with fragmentation-needed.
    TooBig,
}

/// How a packet left [`segment`].
#[derive(Debug, PartialEq, Eq)]
pub enum Fit {
    /// In datagrams of the sizes its sender chose, or fragmented as it
    /// allowed.
    AsSent,
    /// TCP with DF set, re-segmented smaller than its sender sized it.
    /// Nothing is lost, but the sender should hear the path's size.
    Shrunk,
}

/// Splits one packet read from the TUN device (after its virtio header)
/// into IPv4 packets of at most `max_len` bytes, appended to `out`.
///
/// TCP is split at whatever size fits, since segment boundaries mean
/// nothing to TCP. UDP keeps the sender's datagram size. A packet that is
/// still too large is fragmented if it allows it, and refused if not.
// [spec:ars:req:network.throughput]
// [spec:ars:req:network.mtu]
pub fn segment(
    hdr: &VnetHdr,
    pkt: &mut [u8],
    max_len: usize,
    arena: &mut BytesMut,
    out: &mut Vec<Bytes>,
) -> Result<Fit, SegError> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return Err(SegError::NotIpv4);
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Err(SegError::Malformed);
    }
    let proto = pkt[9];
    let df = dont_fragment(pkt);
    let shrunk = |oversize: bool| {
        if df && oversize {
            Fit::Shrunk
        } else {
            Fit::AsSent
        }
    };
    match hdr.gso_type & !GSO_ECN {
        GSO_NONE => {
            finish_checksum(hdr, pkt, proto)?;
            if pkt.len() <= max_len {
                arena.extend_from_slice(pkt);
                out.push(arena.split().freeze());
                return Ok(Fit::AsSent);
            }
            if proto == PROTO_TCP {
                let doff = tcp_doff(pkt, ihl)?;
                let mss = max_len.checked_sub(ihl + doff).ok_or(SegError::Malformed)?;
                split_tcp(pkt, ihl, doff, mss.max(1), arena, out);
                return Ok(shrunk(true));
            }
            if df {
                return Err(SegError::TooBig);
            }
            if fragment(pkt, max_len, arena, out) {
                Ok(Fit::AsSent)
            } else {
                Err(SegError::Malformed)
            }
        }
        GSO_TCPV4 => {
            if proto != PROTO_TCP {
                return Err(SegError::Malformed);
            }
            let doff = tcp_doff(pkt, ihl)?;
            let fit = max_len.checked_sub(ihl + doff).ok_or(SegError::Malformed)?;
            let gso = usize::from(hdr.gso_size).max(1);
            split_tcp(pkt, ihl, doff, gso.min(fit).max(1), arena, out);
            Ok(shrunk(gso > fit))
        }
        GSO_UDP_L4 => {
            if proto != PROTO_UDP || pkt.len() < ihl + 8 {
                return Err(SegError::Malformed);
            }
            let seg = usize::from(hdr.gso_size).max(1);
            if ihl + 8 + seg <= max_len {
                split_udp(pkt, ihl, seg, arena, out);
                return Ok(Fit::AsSent);
            }
            if df {
                return Err(SegError::TooBig);
            }
            let mut whole = Vec::new();
            split_udp(pkt, ihl, seg, arena, &mut whole);
            for datagram in whole {
                if datagram.len() <= max_len {
                    out.push(datagram);
                } else if !fragment(&datagram, max_len, arena, out) {
                    return Err(SegError::Malformed);
                }
            }
            Ok(Fit::AsSent)
        }
        GSO_TCPV6 => Err(SegError::NotIpv4),
        _ => Err(SegError::Malformed),
    }
}

/// Fills in the checksum of a packet the kernel left partial: its field
/// holds the pseudo-header sum already.
fn finish_checksum(hdr: &VnetHdr, pkt: &mut [u8], proto: u8) -> Result<(), SegError> {
    if hdr.flags & F_NEEDS_CSUM == 0 {
        return Ok(());
    }
    let start = usize::from(hdr.csum_start);
    let at = start + usize::from(hdr.csum_offset);
    if at + 2 > pkt.len() {
        return Err(SegError::Malformed);
    }
    let c = !fold(sum(&pkt[start..], 0));
    let c = if proto == PROTO_UDP && c == 0 {
        0xffff
    } else {
        c
    };
    put16(pkt, at, c);
    Ok(())
}

fn tcp_doff(pkt: &[u8], ihl: usize) -> Result<usize, SegError> {
    if pkt.len() < ihl + 20 {
        return Err(SegError::Malformed);
    }
    let doff = usize::from(pkt[ihl + 12] >> 4) * 4;
    if doff < 20 || pkt.len() < ihl + doff {
        return Err(SegError::Malformed);
    }
    Ok(doff)
}

fn split_tcp(
    pkt: &[u8],
    ihl: usize,
    doff: usize,
    mss: usize,
    arena: &mut BytesMut,
    out: &mut Vec<Bytes>,
) {
    let hlen = ihl + doff;
    let payload = &pkt[hlen..];
    let seq0 = be32(pkt, ihl + 4);
    let id0 = be16(pkt, 4);
    let flags = pkt[ihl + 13];
    let pseudo = sum(&pkt[12..20], 0) + u64::from(PROTO_TCP);
    let n = payload.len().div_ceil(mss).max(1);
    arena.reserve(payload.len() + n * hlen);
    for i in 0..n {
        let chunk = &payload[(i * mss).min(payload.len())..((i + 1) * mss).min(payload.len())];
        let len = hlen + chunk.len();
        arena.extend_from_slice(&pkt[..hlen]);
        arena.extend_from_slice(chunk);
        let s = &mut arena[..];
        put16(s, 2, len as u16);
        put16(s, 4, id0.wrapping_add(i as u16));
        ip_checksum(s, ihl);
        let seq = seq0.wrapping_add((i * mss) as u32);
        s[ihl + 4..ihl + 8].copy_from_slice(&seq.to_be_bytes());
        let mut f = flags;
        if i + 1 < n {
            f &= !(TCP_FIN | TCP_PSH);
        }
        if i > 0 {
            f &= !TCP_CWR;
        }
        s[ihl + 13] = f;
        put16(s, ihl + 16, 0);
        let c = !fold(sum(&s[ihl..len], pseudo + (len - ihl) as u64));
        put16(s, ihl + 16, c);
        out.push(arena.split().freeze());
    }
}

fn split_udp(pkt: &[u8], ihl: usize, seg: usize, arena: &mut BytesMut, out: &mut Vec<Bytes>) {
    let hlen = ihl + 8;
    let payload = &pkt[hlen..];
    let id0 = be16(pkt, 4);
    let pseudo = sum(&pkt[12..20], 0) + u64::from(PROTO_UDP);
    let n = payload.len().div_ceil(seg).max(1);
    arena.reserve(payload.len() + n * hlen);
    for i in 0..n {
        let chunk = &payload[(i * seg).min(payload.len())..((i + 1) * seg).min(payload.len())];
        let len = hlen + chunk.len();
        arena.extend_from_slice(&pkt[..hlen]);
        arena.extend_from_slice(chunk);
        let s = &mut arena[..];
        put16(s, 2, len as u16);
        put16(s, 4, id0.wrapping_add(i as u16));
        ip_checksum(s, ihl);
        put16(s, ihl + 4, (len - ihl) as u16);
        put16(s, ihl + 6, 0);
        let c = !fold(sum(&s[ihl..len], pseudo + (len - ihl) as u64));
        put16(s, ihl + 6, if c == 0 { 0xffff } else { c });
        out.push(arena.split().freeze());
    }
}

/// One packet being built up from consecutive segments of a flow.
struct Item {
    buf: Vec<u8>,
    proto: u8,
    ihl: usize,
    hlen: usize,
    key: [u8; 12],
    gso_size: usize,
    segs: usize,
    next_seq: u32,
    open: bool,
}

/// Coalesces received IPv4 packets into super-packets, GRO-style, for
/// writing to the TUN device with a virtio header.
///
/// Packets are written in arrival order per flow: a packet that cannot join
/// its flow's open item closes it and starts a new one after it.
pub struct Coalescer {
    items: Vec<Item>,
    spare: Vec<Vec<u8>>,
    udp: bool,
    pub stats: CoalesceStats,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct CoalesceStats {
    pub writes: u64,
    pub merged: u64,
    pub bad_csum: u64,
}

const MAX_SUPER: usize = 65535;
const MAX_SEGS: usize = 64;

impl Coalescer {
    /// `udp`: whether the TUN device takes UDP super-packets (USO).
    pub fn new(udp: bool) -> Self {
        Self {
            items: Vec::new(),
            spare: Vec::new(),
            udp,
            stats: Default::default(),
        }
    }

    fn start(&mut self, p: &[u8]) -> Vec<u8> {
        let mut buf = self.spare.pop().unwrap_or_default();
        buf.clear();
        buf.resize(VNET_HDR_LEN, 0);
        buf.extend_from_slice(p);
        buf
    }

    // [spec:ars:req:network.throughput]
    pub fn push(&mut self, p: &[u8]) {
        let Some((proto, ihl, hlen)) = self.coalescable(p) else {
            let buf = self.start(p);
            self.items.push(Item {
                buf,
                proto: 0,
                ihl: 0,
                hlen: 0,
                key: [0; 12],
                gso_size: 0,
                segs: 1,
                next_seq: 0,
                open: false,
            });
            return;
        };
        let mut key = [0u8; 12];
        key[..8].copy_from_slice(&p[12..20]);
        key[8..12].copy_from_slice(&p[ihl..ihl + 4]);
        if let Some(idx) = self
            .items
            .iter()
            .rposition(|it| it.open && it.key == key && it.proto == proto)
        {
            if self.try_append(idx, p, ihl, hlen) {
                self.stats.merged += 1;
                return;
            }
            self.items[idx].open = false;
        }
        let payload = p.len() - hlen;
        let next_seq = if proto == PROTO_TCP {
            be32(p, ihl + 4).wrapping_add(payload as u32)
        } else {
            0
        };
        let flags_ok = proto != PROTO_TCP || p[ihl + 13] == TCP_ACK;
        let buf = self.start(p);
        self.items.push(Item {
            buf,
            proto,
            ihl,
            hlen,
            key,
            gso_size: payload,
            segs: 1,
            next_seq,
            open: payload > 0 && flags_ok,
        });
    }

    /// Returns (proto, ihl, header length) for a packet that may be merged.
    fn coalescable(&mut self, p: &[u8]) -> Option<(u8, usize, usize)> {
        if p.len() < 20 || p[0] != 0x45 {
            return None;
        }
        // Fragments and packets whose IP length disagrees are left alone.
        if be16(p, 6) & 0x3fff != 0 || usize::from(be16(p, 2)) != p.len() {
            return None;
        }
        let ihl = 20;
        let proto = p[9];
        let hlen = match proto {
            PROTO_TCP if p.len() >= ihl + 20 => ihl + usize::from(p[ihl + 12] >> 4) * 4,
            PROTO_UDP if self.udp && p.len() >= ihl + 8 => ihl + 8,
            _ => return None,
        };
        if hlen > p.len() || hlen < ihl + 8 {
            return None;
        }
        // A merged super-packet's checksum is the kernel's to finish, so a
        // corrupt segment must not hide inside one.
        let ok = if proto == PROTO_UDP && be16(p, ihl + 6) == 0 {
            true
        } else {
            fold(sum(&p[ihl..], pseudo_sum(p, proto, p.len() - ihl))) == 0xffff
        };
        if !ok {
            self.stats.bad_csum += 1;
            return None;
        }
        Some((proto, ihl, hlen))
    }

    fn try_append(&mut self, idx: usize, p: &[u8], ihl: usize, hlen: usize) -> bool {
        let it = &mut self.items[idx];
        let payload = p.len() - hlen;
        let first = &it.buf[VNET_HDR_LEN..];
        if payload == 0
            || payload > it.gso_size
            || hlen != it.hlen
            || it.segs >= MAX_SEGS
            || it.buf.len() - VNET_HDR_LEN + payload > MAX_SUPER
            // TOS, DF and TTL must match.
            || p[1] != first[1]
            || p[6] & 0x40 != first[6] & 0x40
            || p[8] != first[8]
        {
            return false;
        }
        let mut close = payload < it.gso_size;
        if it.proto == PROTO_TCP {
            let flags = p[ihl + 13];
            if be32(p, ihl + 4) != it.next_seq
                || (flags != TCP_ACK && flags != TCP_ACK | TCP_PSH)
                // ack, data offset, window and options must match.
                || p[ihl + 8..ihl + 13] != first[ihl + 8..ihl + 13]
                || p[ihl + 14..ihl + 16] != first[ihl + 14..ihl + 16]
                || p[ihl + 20..hlen] != first[ihl + 20..hlen]
            {
                return false;
            }
            if flags & TCP_PSH != 0 {
                let at = VNET_HDR_LEN + ihl + 13;
                it.buf[at] |= TCP_PSH;
                close = true;
            }
            it.next_seq = it.next_seq.wrapping_add(payload as u32);
        }
        it.buf.extend_from_slice(&p[hlen..]);
        it.segs += 1;
        if close {
            it.open = false;
        }
        true
    }

    /// Writes every pending item, in order, with `write`.
    // [spec:ars:req:network.throughput]
    pub fn flush(&mut self, mut write: impl FnMut(&[u8])) {
        for mut it in self.items.drain(..) {
            if it.segs > 1 {
                let pkt = &mut it.buf[VNET_HDR_LEN..];
                let len = pkt.len();
                put16(pkt, 2, len as u16);
                ip_checksum(pkt, it.ihl);
                let (gso_type, csum_offset) = if it.proto == PROTO_TCP {
                    (GSO_TCPV4, 16)
                } else {
                    (GSO_UDP_L4, 6)
                };
                if it.proto == PROTO_UDP {
                    put16(pkt, it.ihl + 4, (len - it.ihl) as u16);
                }
                // With NEEDS_CSUM the field holds the pseudo-header sum of
                // the whole super-packet; the kernel finishes it per segment.
                let ps = fold(pseudo_sum(pkt, it.proto, len - it.ihl));
                put16(pkt, it.ihl + csum_offset, ps);
                VnetHdr {
                    flags: F_NEEDS_CSUM,
                    gso_type,
                    hdr_len: it.hlen as u16,
                    gso_size: it.gso_size as u16,
                    csum_start: it.ihl as u16,
                    csum_offset: csum_offset as u16,
                }
                .encode(&mut it.buf[..VNET_HDR_LEN]);
            }
            write(&it.buf);
            self.stats.writes += 1;
            self.spare.push(it.buf);
        }
    }
}

#[cfg(test)]
mod tests;
