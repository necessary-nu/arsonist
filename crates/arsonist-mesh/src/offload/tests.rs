use super::*;
use crate::mesh::packet::testing::{tcp_packet, udp_packet, valid};

fn coalesce(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut c = Coalescer::new(true);
    for p in packets {
        c.push(p);
    }
    let mut w = Vec::new();
    c.flush(|x| w.push(x.to_vec()));
    w
}

fn tso(mss: usize) -> VnetHdr {
    VnetHdr {
        flags: F_NEEDS_CSUM,
        gso_type: GSO_TCPV4,
        hdr_len: 52,
        gso_size: mss as u16,
        csum_start: 20,
        csum_offset: 16,
    }
}

fn segments(hdr: &VnetHdr, p: &mut [u8], max: usize) -> (Result<Fit, SegError>, Vec<Bytes>) {
    let mut arena = BytesMut::new();
    let mut out = Vec::new();
    (segment(hdr, p, max, &mut arena, &mut out), out)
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

// [spec:ars:req:network.throughput/test]
#[test]
fn tso_super_packet_segments_and_coalesces_back() {
    let mss = 1362;
    let mut sup = tcp_packet(mss * 40 + 100, 1000, TCP_ACK | TCP_PSH, true);
    let orig = sup.clone();
    let (fit, out) = segments(&tso(mss), &mut sup, 1414);
    assert_eq!(fit, Ok(Fit::AsSent));
    assert_eq!(out.len(), 41);
    for (i, s) in out.iter().enumerate() {
        assert!(valid(s), "segment {i} checksum");
        assert!(s.len() <= 1414);
        assert_eq!(s[33] & TCP_PSH != 0, i == 40);
    }
    let written = coalesce(&out.iter().map(|b| b.to_vec()).collect::<Vec<_>>());
    assert_eq!(written.len(), 1);
    let w = &written[0];
    let h = VnetHdr::decode(w);
    assert_eq!((h.gso_type, usize::from(h.gso_size)), (GSO_TCPV4, mss));
    let pkt = &w[VNET_HDR_LEN..];
    assert_eq!(pkt.len(), orig.len());
    assert_eq!(pkt[52..], orig[52..]);
    assert_eq!(pkt[33], TCP_ACK | TCP_PSH);
    // Finishing the partial checksum as the kernel would gives a valid
    // packet.
    let mut fin = pkt.to_vec();
    let c2 = !fold(sum(&fin[20..], 0));
    put16(&mut fin, 36, c2);
    assert!(valid(&fin));
}

// [spec:ars:req:network.mtu/test]
#[test]
fn narrower_paths_resegment_tcp_and_say_so() {
    let mut p = tcp_packet(3000, 5, TCP_ACK, false);
    let (fit, out) = segments(&VnetHdr::default(), &mut p, 1200);
    assert_eq!(fit, Ok(Fit::Shrunk), "DF set: the sender hears of it");
    assert_eq!(out.len(), 3);
    assert!(out.iter().all(|s| valid(s) && s.len() <= 1200));
    assert_eq!(be32(&out[1], 24), 5 + 1148);

    let mut no_df = tcp_packet(3000, 5, TCP_ACK, false);
    no_df[6] = 0;
    crate::mesh::packet::ip_checksum(&mut no_df, 20);
    assert_eq!(
        segments(&VnetHdr::default(), &mut no_df, 1200).0,
        Ok(Fit::AsSent)
    );

    let mut sup = tcp_packet(1362 * 4, 0, TCP_ACK, true);
    let (fit, out) = segments(&tso(1362), &mut sup, 1162);
    assert_eq!(fit, Ok(Fit::Shrunk));
    assert!(out.iter().all(|s| valid(s) && s.len() <= 1162));
    let carried: usize = out.iter().map(|s| s.len() - 52).sum();
    assert_eq!(carried, 1362 * 4);
}

// [spec:ars:req:network.mtu/test]
#[test]
fn oversize_udp_refused_with_df_fragmented_without() {
    let mut p = udp_packet(1472, true);
    assert_eq!(
        segments(&VnetHdr::default(), &mut p, 1414).0,
        Err(SegError::TooBig)
    );
    let mut p = udp_packet(1472, false);
    let (fit, out) = segments(&VnetHdr::default(), &mut p, 1414);
    assert_eq!(fit, Ok(Fit::AsSent));
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|f| f.len() <= 1414));

    let uso = |df| {
        let mut p = udp_packet(1400 * 3, df);
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: 6,
        };
        segments(&h, &mut p, 1200)
    };
    assert_eq!(uso(true).0, Err(SegError::TooBig));
    let (fit, out) = uso(false);
    assert_eq!(fit, Ok(Fit::AsSent));
    assert_eq!(out.len(), 6, "three datagrams, two fragments each");
}

// [spec:ars:req:network.throughput/test]
#[test]
fn udp_gso_segments_with_valid_checksums() {
    let seg = 1200;
    let mut p = udp_packet(seg * 5, true);
    let h = VnetHdr {
        flags: F_NEEDS_CSUM,
        gso_type: GSO_UDP_L4,
        hdr_len: 28,
        gso_size: seg as u16,
        csum_start: 20,
        csum_offset: 6,
    };
    let (fit, out) = segments(&h, &mut p, 1414);
    assert_eq!(fit, Ok(Fit::AsSent));
    assert_eq!(out.len(), 5);
    assert!(out.iter().all(|s| valid(s)));
    let w = coalesce(&out.iter().map(|b| b.to_vec()).collect::<Vec<_>>());
    assert_eq!(w.len(), 1);
    assert_eq!(VnetHdr::decode(&w[0]).gso_type, GSO_UDP_L4);
}

#[test]
fn gaps_and_other_flows_do_not_merge() {
    let a = tcp_packet(1000, 0, TCP_ACK, false);
    let b = tcp_packet(1000, 2000, TCP_ACK, false);
    assert_eq!(coalesce(&[a, b]).len(), 2);
}

#[test]
fn bad_checksum_is_not_merged() {
    let a = tcp_packet(1000, 0, TCP_ACK, false);
    let mut b = tcp_packet(1000, 1000, TCP_ACK, false);
    let last = b.len() - 1;
    b[last] ^= 1;
    let mut c = Coalescer::new(true);
    c.push(&a);
    c.push(&b);
    let mut w = Vec::new();
    c.flush(|x| w.push(x.to_vec()));
    assert_eq!(w.len(), 2);
    assert_eq!(c.stats.bad_csum, 1);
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

// [spec:ars:req:network.carriage+1/test]
#[test]
fn only_ipv4_is_carried() {
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    assert_eq!(
        segments(&VnetHdr::default(), &mut v6, 1400).0,
        Err(SegError::NotIpv4)
    );
    let mut tso6 = tcp_packet(3000, 0, TCP_ACK, true);
    let h = VnetHdr {
        gso_type: GSO_TCPV6,
        gso_size: 1000,
        ..Default::default()
    };
    assert_eq!(segments(&h, &mut tso6, 1400).0, Err(SegError::NotIpv4));
    let mut short = vec![0x45u8; 10];
    assert_eq!(
        segments(&VnetHdr::default(), &mut short, 1400).0,
        Err(SegError::NotIpv4)
    );
    let mut bad_ihl = tcp_packet(10, 0, TCP_ACK, false);
    bad_ihl[0] = 0x44;
    let (result, out) = segments(&VnetHdr::default(), &mut bad_ihl, 1400);
    assert_eq!(result, Err(SegError::Malformed));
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
    let (_, out) = segments(&h, &mut p, 1400);
    assert_eq!(out.len(), 1);
    assert!(valid(&out[0]));
}
