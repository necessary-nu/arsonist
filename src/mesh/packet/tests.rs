use super::testing::{DST, SRC, tcp_packet, udp_packet, valid};
use super::*;

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 16);

fn icmp_valid(p: &[u8]) -> bool {
    fold(sum(&p[..20], 0)) == 0xffff && fold(sum(&p[20..], 0)) == 0xffff
}

// [spec:ars:req:network.failure/test]
#[test]
fn host_unreachable_answers_from_the_given_source() {
    let p = tcp_packet(1000, 0, 0x02, false);
    let icmp = unreachable(&p, GATEWAY, HOST_UNREACHABLE, 0).unwrap();
    assert!(icmp_valid(&icmp));
    assert_eq!(addresses(&icmp), Some((GATEWAY, SRC)));
    assert_eq!((icmp[9], icmp[20], icmp[21]), (PROTO_ICMP, 3, 1));
    assert_eq!(be16(&icmp, 26), 0);
    // The quote is the original header and 8 bytes: ports and sequence.
    assert_eq!(&icmp[28..], &p[..28]);
    assert_eq!(usize::from(be16(&icmp, 2)), icmp.len());
}

// [spec:ars:req:network.mtu/test]
#[test]
fn fragmentation_needed_carries_the_current_size() {
    let p = udp_packet(1472, true);
    let icmp = unreachable(&p, GATEWAY, FRAGMENTATION_NEEDED, 1162).unwrap();
    assert!(icmp_valid(&icmp));
    assert_eq!((icmp[20], icmp[21]), (3, 4));
    assert_eq!(be16(&icmp, 26), 1162);
    assert_eq!(addresses(&icmp), Some((GATEWAY, SRC)));
}

// [spec:ars:req:network.failure/test]
#[test]
fn errors_never_answer_errors_or_later_fragments() {
    let p = udp_packet(100, true);
    let icmp = unreachable(&p, GATEWAY, HOST_UNREACHABLE, 0).unwrap();
    let mut readdressed = icmp.clone();
    readdressed[12..16].copy_from_slice(&SRC.octets());
    assert!(unreachable(&readdressed, GATEWAY, HOST_UNREACHABLE, 0).is_none());
    let mut echo = icmp.clone();
    echo[20] = 8;
    assert!(unreachable(&echo, GATEWAY, HOST_UNREACHABLE, 0).is_some());

    let mut later = udp_packet(100, false);
    put16(&mut later, 6, 0x0010);
    assert!(unreachable(&later, GATEWAY, HOST_UNREACHABLE, 0).is_none());
    let mut broadcast = udp_packet(100, true);
    broadcast[12..16].copy_from_slice(&[255; 4]);
    assert!(unreachable(&broadcast, GATEWAY, HOST_UNREACHABLE, 0).is_none());
    assert!(unreachable(&[0x60; 40], GATEWAY, HOST_UNREACHABLE, 0).is_none());
}

/// Puts `fragments` back together as a receiver would.
fn reassemble(fragments: &[Bytes]) -> Vec<u8> {
    let mut payload = Vec::new();
    for f in fragments {
        let ihl = usize::from(f[0] & 0x0f) * 4;
        let offset = usize::from(be16(f, 6) & OFFSET_MASK) * 8;
        assert_eq!(offset, payload.len(), "fragments in order, no gaps");
        payload.extend_from_slice(&f[ihl..]);
    }
    payload
}

// [spec:ars:req:network.mtu/test]
#[test]
fn packets_without_df_are_fragmented_to_fit() {
    let p = udp_packet(3000, false);
    let mut arena = BytesMut::new();
    let mut out = Vec::new();
    assert!(fragment(&p, 1162, &mut arena, &mut out));
    assert_eq!(out.len(), 3);
    for (i, f) in out.iter().enumerate() {
        assert!(f.len() <= 1162);
        assert_eq!(fold(sum(&f[..20], 0)), 0xffff, "fragment {i} header");
        assert_eq!(be16(f, 6) & FLAG_MF != 0, i < 2);
        assert_eq!(addresses(f), Some((SRC, DST)));
        assert_eq!(usize::from(be16(f, 2)), f.len());
    }
    assert_eq!(reassemble(&out), p[20..]);

    // DF, or a malformed length, is never fragmented.
    let mut out = Vec::new();
    assert!(!fragment(
        &udp_packet(3000, true),
        1162,
        &mut arena,
        &mut out
    ));
    let mut short = udp_packet(3000, false);
    short.truncate(2000);
    assert!(!fragment(&short, 1162, &mut arena, &mut out));
    assert!(out.is_empty());
}

#[test]
fn a_fragment_splits_further_keeping_its_place() {
    let mut p = udp_packet(2000, false);
    put16(&mut p, 6, FLAG_MF | 100);
    ip_checksum(&mut p, 20);
    let mut arena = BytesMut::new();
    let mut out = Vec::new();
    assert!(fragment(&p, 1200, &mut arena, &mut out));
    assert_eq!(out.len(), 2);
    assert_eq!(be16(&out[0], 6), FLAG_MF | 100);
    assert_eq!(be16(&out[1], 6), FLAG_MF | (100 + 1176 / 8));
}

#[test]
fn only_copied_options_follow_the_first_fragment() {
    // Record route (7, not copied) and a copied option (0x94: router alert).
    let options = [7, 7, 4, 0, 0, 0, 0, 0x94, 4, 0, 0, 0];
    let mut p = udp_packet(2400, false);
    p.splice(20..20, options);
    p[0] = 0x48;
    let len = p.len() as u16;
    put16(&mut p, 2, len);
    ip_checksum(&mut p, 32);
    let mut arena = BytesMut::new();
    let mut out = Vec::new();
    assert!(fragment(&p, 1200, &mut arena, &mut out));
    assert_eq!(out[0][0], 0x48);
    assert_eq!(&out[0][20..32], &options);
    for f in &out[1..] {
        assert_eq!(f[0], 0x46);
        assert_eq!(&f[20..24], &[0x94, 4, 0, 0]);
        assert_eq!(fold(sum(&f[..24], 0)), 0xffff);
    }
    let payload: Vec<u8> = out
        .iter()
        .flat_map(|f| f[usize::from(f[0] & 0x0f) * 4..].to_vec())
        .collect();
    assert_eq!(payload, p[32..]);
}

#[test]
fn whole_packets_have_their_own_length() {
    let p = tcp_packet(100, 0, 0x10, false);
    assert!(valid(&p));
    assert_eq!(whole(&p), Some((SRC, DST)));
    let mut padded = p.clone();
    padded.push(0);
    assert_eq!(whole(&padded), None);
    assert_eq!(whole(&p[..p.len() - 1]), None);
    let mut bad_ihl = p.clone();
    bad_ihl[0] = 0x44;
    assert_eq!(whole(&bad_ihl), None);
    assert_eq!(addresses(&bad_ihl), None);
    assert_eq!(whole(&[]), None);
    assert!(dont_fragment(&p) && !dont_fragment(&udp_packet(10, false)));
}
