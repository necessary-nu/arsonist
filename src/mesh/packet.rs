//! IPv4 packets as the mesh handles them: the addresses it routes and
//! checks them by, the ICMP errors it answers members with, and the
//! fragmentation of packets that allow it.

use std::net::Ipv4Addr;

use bytes::{Bytes, BytesMut};

use super::offload::{fold, sum};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const ICMP_UNREACHABLE: u8 = 3;
pub const HOST_UNREACHABLE: u8 = 1;
pub const FRAGMENTATION_NEEDED: u8 = 4;

const FLAG_DF: u16 = 0x4000;
const FLAG_MF: u16 = 0x2000;
const OFFSET_MASK: u16 = 0x1fff;

pub(super) fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

pub(super) fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

fn address(b: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3])
}

pub(super) fn ip_checksum(b: &mut [u8], ihl: usize) {
    put16(b, 10, 0);
    let c = !fold(sum(&b[..ihl], 0));
    put16(b, 10, c);
}

/// The source and destination of an IPv4 packet, which may be a
/// super-packet read with a virtio header; `None` for anything else.
pub fn addresses(p: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    (p.len() >= 20 && p[0] >> 4 == 4 && p[0] & 0x0f >= 5).then(|| (address(p, 12), address(p, 16)))
}

/// The source and destination of a whole IPv4 packet, as one arrives in a
/// datagram: a valid header whose total length is the datagram's.
pub fn whole(p: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let ihl = usize::from(p.first()? & 0x0f) * 4;
    let fits = p.len() >= 20 && ihl >= 20 && ihl <= p.len() && usize::from(be16(p, 2)) == p.len();
    if fits { addresses(p) } else { None }
}

pub fn dont_fragment(p: &[u8]) -> bool {
    p.len() >= 20 && be16(p, 6) & FLAG_DF != 0
}

/// Whether an ICMP error may answer `orig` (RFC 1122 3.2.2): not when it
/// is itself an ICMP error, a fragment other than the first, or from an
/// address that is not one host's.
fn answerable(orig: &[u8], ihl: usize) -> bool {
    let src = address(orig, 12);
    if src.is_unspecified() || src.is_broadcast() || src.is_multicast() {
        return false;
    }
    if be16(orig, 6) & OFFSET_MASK != 0 {
        return false;
    }
    let icmp_type = orig.get(ihl).copied();
    !(orig[9] == PROTO_ICMP && matches!(icmp_type, None | Some(3 | 4 | 5 | 11 | 12)))
}

/// ICMP destination unreachable from `src` to the sender of `orig`, with
/// `code` and, for [`FRAGMENTATION_NEEDED`], the next hop's `mtu`. It
/// quotes the original header and the first 8 bytes after it, which is
/// all a sender needs to find its socket. `None` where no answer is
/// allowed.
pub fn unreachable(orig: &[u8], src: Ipv4Addr, code: u8, mtu: u16) -> Option<Vec<u8>> {
    let ihl = usize::from(orig.first()? & 0x0f) * 4;
    if addresses(orig).is_none() || orig.len() < ihl || !answerable(orig, ihl) {
        return None;
    }
    let quote = &orig[..(ihl + 8).min(orig.len())];
    let len = 20 + 8 + quote.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    put16(&mut p, 2, len as u16);
    p[8] = 64;
    p[9] = PROTO_ICMP;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&orig[12..16]);
    ip_checksum(&mut p, 20);
    p[20] = ICMP_UNREACHABLE;
    p[21] = code;
    if code == FRAGMENTATION_NEEDED {
        put16(&mut p, 26, mtu);
    }
    p[28..].copy_from_slice(quote);
    let c = !fold(sum(&p[20..], 0));
    put16(&mut p, 22, c);
    Some(p)
}

/// The header later fragments carry: the fixed part and only the options
/// marked to be copied into every fragment (RFC 791), padded to a whole
/// number of 32-bit words.
fn later_header(first: &[u8]) -> Vec<u8> {
    let mut h = first[..20].to_vec();
    let options = &first[20..];
    let mut at = 0;
    while at < options.len() {
        let kind = options[at];
        match kind {
            0 => break,
            1 => at += 1,
            _ => {
                let len = options.get(at + 1).map_or(0, |l| usize::from(*l));
                if len < 2 || at + len > options.len() {
                    break;
                }
                if kind & 0x80 != 0 {
                    h.extend_from_slice(&options[at..at + len]);
                }
                at += len;
            }
        }
    }
    h.resize(h.len().div_ceil(4) * 4, 0);
    h[0] = 0x40 | (h.len() / 4) as u8;
    h
}

/// Splits a whole IPv4 packet that allows fragmentation into fragments of
/// at most `max` bytes each, appended to `out`. A packet that is itself a
/// fragment is split further, keeping its offset and its more-fragments
/// flag on the last piece. False, with nothing appended, for a packet it
/// cannot split.
pub fn fragment(pkt: &[u8], max: usize, arena: &mut BytesMut, out: &mut Vec<Bytes>) -> bool {
    if whole(pkt).is_none() || dont_fragment(pkt) {
        return false;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let later = later_header(&pkt[..ihl]);
    if max < ihl.max(later.len()) + 8 {
        return false;
    }
    let field = be16(pkt, 6);
    let base = usize::from(field & OFFSET_MASK) * 8;
    let more = field & FLAG_MF != 0;
    let payload = &pkt[ihl..];
    let mut at = 0;
    while at < payload.len() {
        let header = if at == 0 { &pkt[..ihl] } else { &later[..] };
        let room = (max - header.len()) / 8 * 8;
        let end = (at + room).min(payload.len());
        let last = end == payload.len();
        arena.extend_from_slice(header);
        arena.extend_from_slice(&payload[at..end]);
        let f = &mut arena[..];
        let hl = header.len();
        put16(f, 2, (hl + end - at) as u16);
        let mf = if !last || more { FLAG_MF } else { 0 };
        put16(
            f,
            6,
            (field & !(OFFSET_MASK | FLAG_MF)) | mf | ((base + at) / 8) as u16,
        );
        ip_checksum(f, hl);
        out.push(arena.split().freeze());
        at = end;
    }
    true
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
