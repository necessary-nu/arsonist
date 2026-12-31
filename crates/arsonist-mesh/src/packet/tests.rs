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

/// A reset's addresses, ports, sequence and acknowledgment numbers and
/// flags, if it is a valid 40-byte one.
type Reset = ((Ipv4Addr, Ipv4Addr), (u16, u16), (u32, u32), u8);

fn read_reset(p: &[u8]) -> Option<Reset> {
    let fields = |i| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
    (p.len() == 40 && valid(p) && p[9] == PROTO_TCP && p[32] == 5 << 4).then(|| {
        let addrs = addresses(p).expect("an IPv4 header");
        (
            addrs,
            (be16(p, 20), be16(p, 22)),
            (fields(24), fields(28)),
            p[33],
        )
    })
}

// [spec:ars:req:network.failure.reset/test]
#[test]
fn resets_answer_a_connections_segments_not_syns() -> anyhow::Result<()> {
    struct Answers {
        data: Option<Reset>,
        fin_alone: Option<Reset>,
        syn_ack: Option<Reset>,
        none: Vec<(&'static str, bool)>,
    }
    fn answer() -> Answers {
        let reset_of = |p: Vec<u8>| reset(&p).and_then(|r| read_reset(&r));
        let mut later = tcp_packet(100, 1000, 0x18, false);
        put16(&mut later, 6, 0x0010);
        let none = [
            ("a SYN", tcp_packet(0, 1000, 0x02, false)),
            ("a reset", tcp_packet(0, 1000, 0x04, false)),
            ("a reset with ACK", tcp_packet(0, 1000, 0x14, false)),
            ("UDP", udp_packet(100, true)),
            ("a later fragment", later),
            (
                "a cut-off header",
                tcp_packet(0, 1000, 0x10, false)[..30].to_vec(),
            ),
        ]
        .into_iter()
        .map(|(what, p)| (what, reset(&p).is_none()))
        .collect();
        Answers {
            data: reset_of(tcp_packet(100, 1000, 0x18, true)),
            fin_alone: reset_of(tcp_packet(10, 1000, 0x01, false)),
            syn_ack: reset_of(tcp_packet(0, 1000, 0x12, false)),
            none,
        }
    }
    fn check(
        Answers {
            data,
            fin_alone,
            syn_ack,
            none,
        }: Answers,
    ) -> anyhow::Result<()> {
        // The segment's own ends swapped, its acknowledgment as the
        // sequence number, RST alone.
        let answered = ((DST, SRC), (5201, 40000), (77, 0), 0x04);
        anyhow::ensure!(data == Some(answered), "a data segment: {data:?}");
        anyhow::ensure!(syn_ack == Some(answered), "a SYN-ACK: {syn_ack:?}");
        // Without ACK: sequence 0, acknowledging the 10 bytes and the FIN.
        let unacked = ((DST, SRC), (5201, 40000), (0, 1011), 0x14);
        anyhow::ensure!(fin_alone == Some(unacked), "a FIN alone: {fin_alone:?}");
        for (what, unanswered) in none {
            anyhow::ensure!(unanswered, "{what} got a reset");
        }
        Ok(())
    }
    check(answer())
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
