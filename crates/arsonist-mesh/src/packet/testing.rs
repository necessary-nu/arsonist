//! Packets for the mesh's tests.

use std::net::Ipv4Addr;

use super::{PROTO_TCP, PROTO_UDP, be16, ip_checksum, put16};
use crate::mesh::offload::{fold, sum};

pub const SRC: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
pub const DST: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 17);

fn pseudo(p: &[u8], proto: u8) -> u64 {
    sum(&p[12..20], 0) + u64::from(proto) + (p.len() - 20) as u64
}

/// An IPv4 header for a packet of `len` bytes, with DF set.
fn ipv4(len: usize, proto: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    put16(&mut p, 2, len as u16);
    put16(&mut p, 4, 0x1234);
    p[6] = 0x40;
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    ip_checksum(&mut p, 20);
    p
}

/// A TCP segment from [`SRC`] to [`DST`] with a 12-byte timestamp option.
/// `partial`: its checksum field holds only the pseudo-header sum, as in a
/// super-packet the kernel hands over.
pub fn tcp_packet(payload_len: usize, seq: u32, flags: u8, partial: bool) -> Vec<u8> {
    tcp_between(SRC, DST, payload_len, seq, flags, partial)
}

pub fn tcp_between(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    payload_len: usize,
    seq: u32,
    flags: u8,
    partial: bool,
) -> Vec<u8> {
    let (ihl, doff) = (20, 32);
    let len = ihl + doff + payload_len;
    let mut p = ipv4(len, PROTO_TCP, src, dst);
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
    let c = if partial {
        fold(pseudo(&p, PROTO_TCP))
    } else {
        !fold(sum(&p[ihl..], pseudo(&p, PROTO_TCP)))
    };
    put16(&mut p, ihl + 16, c);
    p
}

/// A UDP datagram from [`SRC`] to [`DST`] with `payload_len` bytes of
/// payload and a valid checksum.
pub fn udp_packet(payload_len: usize, df: bool) -> Vec<u8> {
    udp_between(SRC, DST, payload_len, df)
}

pub fn udp_between(src: Ipv4Addr, dst: Ipv4Addr, payload_len: usize, df: bool) -> Vec<u8> {
    let len = 28 + payload_len;
    let mut p = ipv4(len, PROTO_UDP, src, dst);
    if !df {
        p[6] = 0;
        ip_checksum(&mut p, 20);
    }
    put16(&mut p, 20, 40000);
    put16(&mut p, 22, 4500);
    put16(&mut p, 24, (len - 20) as u16);
    for (i, b) in p[28..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let c = !fold(sum(&p[20..], pseudo(&p, PROTO_UDP)));
    put16(&mut p, 26, c);
    p
}

/// Whether the IP header and transport checksums and the IP length hold.
pub fn valid(p: &[u8]) -> bool {
    let ihl = usize::from(p[0] & 15) * 4;
    fold(sum(&p[..ihl], 0)) == 0xffff
        && fold(sum(&p[ihl..], pseudo(p, p[9]))) == 0xffff
        && usize::from(be16(p, 2)) == p.len()
}
