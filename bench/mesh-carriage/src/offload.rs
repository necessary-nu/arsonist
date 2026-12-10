//! Segmentation of TUN super-packets into datagrams and coalescing of
//! received datagrams back into super-packets, as wireguard-go and
//! Tailscale do with an `IFF_VNET_HDR` TUN device.
//!
//! Only IPv4 is carried: networks are IPv4, and anything else is dropped.

use bytes::{Bytes, BytesMut};

pub const VNET_HDR_LEN: usize = 10;

pub const F_NEEDS_CSUM: u8 = 1;
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
pub const GSO_ECN: u8 = 0x80;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_CWR: u8 = 0x80;

/// `struct virtio_net_hdr`, in the host's byte order (little-endian here).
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

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

fn ip_checksum(b: &mut [u8], ihl: usize) {
    put16(b, 10, 0);
    let c = !fold(sum(&b[..ihl], 0));
    put16(b, 10, c);
}

fn pseudo_sum(ip: &[u8], proto: u8, len: usize) -> u64 {
    sum(&ip[12..20], 0) + u64::from(proto) + len as u64
}

#[derive(Debug, PartialEq, Eq)]
pub enum SegError {
    NotIpv4,
    Malformed,
    /// A UDP or other datagram larger than the path carries. The caller
    /// answers with ICMP fragmentation-needed giving `mtu`.
    TooBig {
        mtu: usize,
    },
}

/// Splits one packet read from the TUN device (after its virtio header)
/// into IPv4 packets of at most `max_len` bytes, appended to `out`.
///
/// TCP is split at whatever size fits, gso_size or smaller, since segment
/// boundaries mean nothing to TCP. UDP keeps the sender's datagram size.
pub fn segment(
    hdr: &VnetHdr,
    pkt: &mut [u8],
    max_len: usize,
    arena: &mut BytesMut,
    out: &mut Vec<Bytes>,
) -> Result<(), SegError> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return Err(SegError::NotIpv4);
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Err(SegError::Malformed);
    }
    let proto = pkt[9];
    match hdr.gso_type & !GSO_ECN {
        GSO_NONE => {
            if hdr.flags & F_NEEDS_CSUM != 0 {
                let start = usize::from(hdr.csum_start);
                let at = start + usize::from(hdr.csum_offset);
                if at + 2 > pkt.len() {
                    return Err(SegError::Malformed);
                }
                // The field holds the pseudo-header sum already.
                let c = !fold(sum(&pkt[start..], 0));
                put16(
                    pkt,
                    at,
                    if proto == PROTO_UDP && c == 0 {
                        0xffff
                    } else {
                        c
                    },
                );
            }
            if pkt.len() <= max_len {
                arena.extend_from_slice(pkt);
                out.push(arena.split().freeze());
                return Ok(());
            }
            if proto == PROTO_TCP {
                let doff = tcp_doff(pkt, ihl)?;
                let mss = max_len.checked_sub(ihl + doff).ok_or(SegError::Malformed)?;
                return split_tcp(pkt, ihl, doff, mss, arena, out);
            }
            Err(SegError::TooBig { mtu: max_len })
        }
        GSO_TCPV4 => {
            if proto != PROTO_TCP {
                return Err(SegError::Malformed);
            }
            let doff = tcp_doff(pkt, ihl)?;
            let fit = max_len.checked_sub(ihl + doff).ok_or(SegError::Malformed)?;
            let mss = usize::from(hdr.gso_size).min(fit).max(1);
            split_tcp(pkt, ihl, doff, mss, arena, out)
        }
        GSO_UDP_L4 => {
            if proto != PROTO_UDP || pkt.len() < ihl + 8 {
                return Err(SegError::Malformed);
            }
            let seg = usize::from(hdr.gso_size).max(1);
            if ihl + 8 + seg > max_len {
                return Err(SegError::TooBig { mtu: max_len });
            }
            split_udp(pkt, ihl, seg, arena, out);
            Ok(())
        }
        GSO_TCPV6 => Err(SegError::NotIpv4),
        _ => Err(SegError::Malformed),
    }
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
) -> Result<(), SegError> {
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
    Ok(())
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

/// The answer to a packet too big for the path and not splittable: ICMP
/// fragmentation-needed quoting its header, so the sender's path MTU
/// cache drops to `mtu`.
pub fn icmp_frag_needed(orig: &[u8], src: [u8; 4], mtu: u16) -> Vec<u8> {
    let ihl = usize::from(orig[0] & 0x0f) * 4;
    let quote = &orig[..(ihl + 8).min(orig.len())];
    let len = 20 + 8 + quote.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    put16(&mut p, 2, len as u16);
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&orig[12..16]);
    ip_checksum(&mut p, 20);
    p[20] = 3;
    p[21] = 4;
    put16(&mut p, 26, mtu);
    p[28..].copy_from_slice(quote);
    let c = !fold(sum(&p[20..], 0));
    put16(&mut p, 22, c);
    p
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

/// Coalesces received IPv4 packets into super-packets, GRO-style, and
/// writes them to the TUN device with a virtio header.
///
/// Packets are written in arrival order per flow: a packet that cannot join
/// its flow's open item closes it and starts a new one after it.
pub struct Coalescer {
    items: Vec<Item>,
    spare: Vec<Vec<u8>>,
    pub udp: bool,
    pub verify: bool,
    pub stats: CoalesceStats,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct CoalesceStats {
    pub packets_in: u64,
    pub writes: u64,
    pub merged: u64,
    pub bad_csum: u64,
}

const MAX_SUPER: usize = 65535;
const MAX_SEGS: usize = 64;

impl Coalescer {
    pub fn new(udp: bool, verify: bool) -> Self {
        Self {
            items: Vec::new(),
            spare: Vec::new(),
            udp,
            verify,
            stats: Default::default(),
        }
    }

    pub fn push(&mut self, p: &[u8]) {
        self.stats.packets_in += 1;
        if let Some((proto, ihl, hlen)) = self.coalescable(p) {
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
            let mut buf = self.spare.pop().unwrap_or_default();
            buf.clear();
            buf.resize(VNET_HDR_LEN, 0);
            buf.extend_from_slice(p);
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
        } else {
            let mut buf = self.spare.pop().unwrap_or_default();
            buf.clear();
            buf.resize(VNET_HDR_LEN, 0);
            buf.extend_from_slice(p);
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
        }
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
        if self.verify {
            let ok = if proto == PROTO_UDP && be16(p, ihl + 6) == 0 {
                true
            } else {
                fold(sum(&p[ihl..], pseudo_sum(p, proto, p.len() - ihl))) == 0xffff
            };
            if !ok {
                self.stats.bad_csum += 1;
                return None;
            }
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
mod tests {
    use super::*;

    fn tcp_packet(payload_len: usize, seq: u32, flags: u8, gso: bool) -> Vec<u8> {
        let ihl = 20;
        let doff = 32; // with a 12-byte timestamp option
        let len = ihl + doff + payload_len;
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        put16(&mut p, 2, len as u16);
        put16(&mut p, 4, 0x1234);
        p[6] = 0x40;
        p[8] = 64;
        p[9] = PROTO_TCP;
        p[12..16].copy_from_slice(&[10, 77, 1, 2]);
        p[16..20].copy_from_slice(&[10, 77, 2, 2]);
        ip_checksum(&mut p, ihl);
        put16(&mut p, ihl, 40000);
        put16(&mut p, ihl + 2, 5201);
        p[ihl + 4..ihl + 8].copy_from_slice(&seq.to_be_bytes());
        p[ihl + 8..ihl + 12].copy_from_slice(&77u32.to_be_bytes());
        p[ihl + 12] = (doff as u8 / 4) << 4;
        p[ihl + 13] = flags;
        put16(&mut p, ihl + 14, 512);
        p[ihl + 20..ihl + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 7]);
        for (i, b) in p[ihl + doff..].iter_mut().enumerate() {
            *b = (i as u32).wrapping_mul(2654435761).to_be_bytes()[0];
        }
        if gso {
            let ps = fold(pseudo_sum(&p, PROTO_TCP, len - ihl));
            put16(&mut p, ihl + 16, ps);
        } else {
            let c = !fold(sum(&p[ihl..], pseudo_sum(&p, PROTO_TCP, len - ihl)));
            put16(&mut p, ihl + 16, c);
        }
        p
    }

    fn valid(p: &[u8]) -> bool {
        let ihl = usize::from(p[0] & 15) * 4;
        fold(sum(&p[..ihl], 0)) == 0xffff
            && fold(sum(&p[ihl..], pseudo_sum(p, p[9], p.len() - ihl))) == 0xffff
            && usize::from(be16(p, 2)) == p.len()
    }

    #[test]
    fn checksum_matches_rfc1071_example() {
        let d = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum(&d, 0)), 0xddf2);
        assert_eq!(
            fold(sum(&d[..7], 0)),
            fold(sum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0x00], 0))
        );
    }

    #[test]
    fn tso_super_packet_segments_and_coalesces_back() {
        let mss = 1388;
        let mut sup = tcp_packet(mss * 40 + 100, 1000, TCP_ACK | TCP_PSH, true);
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 52,
            gso_size: mss as u16,
            csum_start: 20,
            csum_offset: 16,
        };
        let orig = sup.clone();
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        segment(&hdr, &mut sup, 1440, &mut arena, &mut out).unwrap();
        assert_eq!(out.len(), 41);
        for (i, s) in out.iter().enumerate() {
            assert!(valid(s), "segment {i} checksum");
            assert!(s.len() <= 1440);
            let f = s[33];
            assert_eq!(f & TCP_PSH != 0, i == 40);
        }
        let mut c = Coalescer::new(true, true);
        for s in &out {
            c.push(s);
        }
        let mut written = Vec::new();
        c.flush(|w| written.push(w.to_vec()));
        assert_eq!(written.len(), 1);
        let w = &written[0];
        let h = VnetHdr::decode(w);
        assert_eq!(h.gso_type, GSO_TCPV4);
        assert_eq!(usize::from(h.gso_size), mss);
        let pkt = &w[VNET_HDR_LEN..];
        assert_eq!(pkt.len(), orig.len());
        assert_eq!(pkt[52..], orig[52..]);
        assert_eq!(pkt[33], TCP_ACK | TCP_PSH);
        // Finishing the partial checksum the way the kernel would gives a
        // valid packet.
        let mut fin = pkt.to_vec();
        let c2 = !fold(sum(&fin[20..], 0));
        put16(&mut fin, 36, c2);
        assert!(valid(&fin));
    }

    #[test]
    fn smaller_max_len_resegments_tcp() {
        let mut p = tcp_packet(3000, 5, TCP_ACK, false);
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        segment(&VnetHdr::default(), &mut p, 1200, &mut arena, &mut out).unwrap();
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|s| valid(s) && s.len() <= 1200));
        assert_eq!(be32(&out[1], 24), 5 + 1148);
    }

    #[test]
    fn gaps_and_other_flows_do_not_merge() {
        let a = tcp_packet(1000, 0, TCP_ACK, false);
        let b = tcp_packet(1000, 2000, TCP_ACK, false);
        let mut c = Coalescer::new(true, true);
        c.push(&a);
        c.push(&b);
        let mut n = 0;
        c.flush(|_| n += 1);
        assert_eq!(n, 2);
    }

    #[test]
    fn bad_checksum_is_not_merged() {
        let a = tcp_packet(1000, 0, TCP_ACK, false);
        let mut b = tcp_packet(1000, 1000, TCP_ACK, false);
        let last = b.len() - 1;
        b[last] ^= 1;
        let mut c = Coalescer::new(true, true);
        c.push(&a);
        c.push(&b);
        let mut w = Vec::new();
        c.flush(|x| w.push(x.to_vec()));
        assert_eq!(w.len(), 2);
        assert_eq!(c.stats.bad_csum, 1);
    }

    #[test]
    fn udp_gso_segments_with_valid_checksums() {
        let seg = 1200;
        let n = 5;
        let len = 28 + seg * n;
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        put16(&mut p, 2, len as u16);
        p[8] = 64;
        p[9] = PROTO_UDP;
        p[12..16].copy_from_slice(&[10, 77, 1, 2]);
        p[16..20].copy_from_slice(&[10, 77, 2, 2]);
        ip_checksum(&mut p, 20);
        put16(&mut p, 20, 1);
        put16(&mut p, 22, 2);
        put16(&mut p, 24, (len - 20) as u16);
        let hdr = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            hdr_len: 28,
            gso_size: seg as u16,
            csum_start: 20,
            csum_offset: 6,
        };
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        segment(&hdr, &mut p, 1440, &mut arena, &mut out).unwrap();
        assert_eq!(out.len(), n);
        assert!(out.iter().all(|s| valid(s)));
        let mut c = Coalescer::new(true, true);
        for s in &out {
            c.push(s);
        }
        let mut w = Vec::new();
        c.flush(|x| w.push(x.to_vec()));
        assert_eq!(w.len(), 1);
        assert_eq!(VnetHdr::decode(&w[0]).gso_type, GSO_UDP_L4);
    }

    #[test]
    fn oversize_udp_asks_for_icmp() {
        let mut p = vec![0u8; 1500];
        p[0] = 0x45;
        p[9] = PROTO_UDP;
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        assert_eq!(
            segment(&VnetHdr::default(), &mut p, 1400, &mut arena, &mut out),
            Err(SegError::TooBig { mtu: 1400 })
        );
        let icmp = icmp_frag_needed(&p, [10, 77, 1, 1], 1400);
        assert_eq!(fold(sum(&icmp[..20], 0)), 0xffff);
        assert_eq!(fold(sum(&icmp[20..], 0)), 0xffff);
    }

    fn coalesce(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut c = Coalescer::new(true, true);
        for p in packets {
            c.push(p);
        }
        let mut w = Vec::new();
        c.flush(|x| w.push(x.to_vec()));
        w
    }

    #[test]
    fn psh_or_a_short_segment_ends_merging() {
        let w = coalesce(&[
            tcp_packet(1000, 0, TCP_ACK, false),
            tcp_packet(1000, 1000, TCP_ACK | TCP_PSH, false),
            tcp_packet(1000, 2000, TCP_ACK, false),
            tcp_packet(400, 3000, TCP_ACK, false),
            tcp_packet(1000, 3400, TCP_ACK, false),
        ]);
        assert_eq!(w.len(), 3);
        let first = &w[0][VNET_HDR_LEN..];
        assert_eq!(first.len(), 52 + 2000);
        assert_eq!(first[33], TCP_ACK | TCP_PSH);
        assert_eq!(w[1].len() - VNET_HDR_LEN, 52 + 1400);
        assert_eq!(VnetHdr::decode(&w[1]).gso_size, 1000);
        // A lone packet goes out as it came, with an empty virtio header.
        assert_eq!(VnetHdr::decode(&w[2]), VnetHdr::default());
        assert_eq!(
            w[2][VNET_HDR_LEN..],
            tcp_packet(1000, 3400, TCP_ACK, false)[..]
        );
    }

    #[test]
    fn control_flags_and_pure_acks_are_not_merged() {
        let w = coalesce(&[
            tcp_packet(1000, 0, TCP_ACK, false),
            tcp_packet(1000, 1000, TCP_ACK | TCP_FIN, false),
            tcp_packet(0, 2001, TCP_ACK, false),
            tcp_packet(0, 2001, TCP_ACK, false),
        ]);
        assert_eq!(w.len(), 4);
    }

    fn fix_tcp_checksum(p: &mut [u8]) {
        put16(p, 36, 0);
        let c = !fold(sum(&p[20..], pseudo_sum(p, PROTO_TCP, p.len() - 20)));
        put16(p, 36, c);
    }

    #[test]
    fn options_fragments_and_other_flows_stay_apart() {
        let a = tcp_packet(1000, 0, TCP_ACK, false);
        let mut ts = tcp_packet(1000, 1000, TCP_ACK, false);
        // A different timestamp option, as from a later burst.
        ts[20 + 27] ^= 1;
        fix_tcp_checksum(&mut ts);
        assert!(valid(&ts));
        assert_eq!(coalesce(&[a.clone(), ts]).len(), 2);

        let mut frag = tcp_packet(1000, 1000, TCP_ACK, false);
        put16(&mut frag, 6, 0x2000);
        ip_checksum(&mut frag, 20);
        assert_eq!(coalesce(&[a.clone(), frag]).len(), 2);

        let mut other = tcp_packet(1000, 1000, TCP_ACK, false);
        put16(&mut other, 20, 40001);
        fix_tcp_checksum(&mut other);
        let next = tcp_packet(1000, 1000, TCP_ACK, false);
        // Interleaved flows each still merge with their own.
        let w = coalesce(&[a, other, next]);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].len() - VNET_HDR_LEN, 52 + 2000);
    }

    #[test]
    fn only_ipv4_is_carried() {
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        assert_eq!(
            segment(&VnetHdr::default(), &mut v6, 1400, &mut arena, &mut out),
            Err(SegError::NotIpv4)
        );
        let mut tso6 = tcp_packet(3000, 0, TCP_ACK, true);
        let h = VnetHdr {
            gso_type: GSO_TCPV6,
            gso_size: 1000,
            ..Default::default()
        };
        assert_eq!(
            segment(&h, &mut tso6, 1400, &mut arena, &mut out),
            Err(SegError::NotIpv4)
        );
        let mut short = vec![0x45u8; 10];
        assert_eq!(
            segment(&VnetHdr::default(), &mut short, 1400, &mut arena, &mut out),
            Err(SegError::NotIpv4)
        );
        let mut bad_ihl = tcp_packet(10, 0, TCP_ACK, false);
        bad_ihl[0] = 0x44;
        assert_eq!(
            segment(
                &VnetHdr::default(),
                &mut bad_ihl,
                1400,
                &mut arena,
                &mut out
            ),
            Err(SegError::Malformed)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn single_packets_get_their_checksum_finished() {
        let mut p = tcp_packet(500, 9, TCP_ACK, true);
        assert!(!valid(&p));
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 16,
            ..Default::default()
        };
        let mut arena = BytesMut::new();
        let mut out = Vec::new();
        segment(&h, &mut p, 1400, &mut arena, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert!(valid(&out[0]));
    }

    #[test]
    fn icmp_quotes_the_header_and_answers_the_sender() {
        let p = tcp_packet(1400, 0, TCP_ACK, false);
        let icmp = icmp_frag_needed(&p, [10, 77, 1, 1], 1234);
        assert_eq!(icmp.len(), 20 + 8 + 20 + 8);
        assert_eq!(&icmp[12..16], &[10, 77, 1, 1]);
        assert_eq!(&icmp[16..20], &p[12..16]);
        assert_eq!((icmp[20], icmp[21]), (3, 4));
        assert_eq!(be16(&icmp, 26), 1234);
        assert_eq!(&icmp[28..], &p[..28]);
    }
}
