use super::*;

fn packet() -> (Vec<u8>, SlotAddress, EthernetAddress, EthernetAddress) {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let guest = address.guest_mac.parse::<EthernetAddress>().unwrap();
    let host = EthernetAddress([6, 1, 172, 30, 0, 1]);
    let mut packet = vec![0; 54];
    packet[..6].copy_from_slice(&host.0);
    packet[6..12].copy_from_slice(&guest.0);
    packet[12..14].copy_from_slice(&[8, 0]);
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[22] = 64;
    packet[23] = 6;
    packet[26..30].copy_from_slice(&address.guest_ip.octets());
    packet[30..34].copy_from_slice(&address.host_ip.octets());
    packet[34..36].copy_from_slice(&CONTROL_PORT.to_be_bytes());
    packet[36..38].copy_from_slice(&CONTROL_PORT.to_be_bytes());
    packet[46] = 0x50;
    (packet, address, guest, host)
}

#[test]
fn only_the_assigned_control_destination_is_accepted() {
    let (packet, address, guest, host) = packet();
    assert!(allowed(&packet, &address, guest, host));
    for (offset, replacement) in [
        (6, 2),
        (26, 127),
        (30, 8),
        (34, 0),
        (36, 0),
        (12, 0x86),
        (20, 0x20),
        (21, 1),
    ] {
        let mut bad = packet.clone();
        bad[offset] = replacement;
        assert!(!allowed(&bad, &address, guest, host), "offset {offset}");
    }
    let mut oversized = packet.clone();
    oversized.resize(MTU + 1, 0);
    assert!(!allowed(&oversized, &address, guest, host));
    for length in 0..packet.len() {
        assert!(
            !allowed(&packet[..length], &address, guest, host),
            "length {length}"
        );
    }
}

#[test]
fn unspecified_sources_are_limited_to_dhcp() {
    let (mut packet, address, guest, host) = packet();
    packet[26..30].fill(0);
    assert!(!allowed(&packet, &address, guest, host));
    packet[23] = 17;
    packet[34..36].copy_from_slice(&68u16.to_be_bytes());
    packet[36..38].copy_from_slice(&67u16.to_be_bytes());
    packet[38..40].copy_from_slice(&20u16.to_be_bytes());
    assert!(allowed(&packet, &address, guest, host));
    packet[36..38].copy_from_slice(&53u16.to_be_bytes());
    assert!(!allowed(&packet, &address, guest, host));
}

fn checksums(bytes: &mut [u8]) {
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes[14..]);
    let source = ip.src_addr().into();
    let destination = ip.dst_addr().into();
    TcpPacket::new_unchecked(ip.payload_mut()).fill_checksum(&source, &destination);
    ip.fill_checksum();
}

#[test]
fn egress_rejects_spoofing_and_malformed_tcp() {
    let (mut bytes, address, guest, host) = packet();
    bytes[30..34].copy_from_slice(&[203, 0, 113, 1]);
    bytes[36..38].copy_from_slice(&443u16.to_be_bytes());
    bytes[47] = 2;
    checksums(&mut bytes);
    let route = tcp_route(&bytes, &address, guest, host).unwrap();
    assert_eq!(route.destination, "203.0.113.1:443".parse().unwrap());
    assert_eq!(route.source_port, CONTROL_PORT);
    assert!(route.syn);
    for (offset, value) in [
        (0, 255),
        (6, 2),
        (12, 0x86),
        (14, 0x65),
        (20, 0x20),
        (21, 1),
        (22, 0),
        (26, 127),
    ] {
        let mut bad = bytes.clone();
        bad[offset] = value;
        checksums(&mut bad);
        assert!(
            tcp_route(&bad, &address, guest, host).is_none(),
            "offset {offset}"
        );
    }
    for offset in [24, 50] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        assert!(tcp_route(&bad, &address, guest, host).is_none());
    }
    for length in 0..bytes.len() {
        assert!(tcp_route(&bytes[..length], &address, guest, host).is_none());
    }
    bytes[47] = 0x10;
    checksums(&mut bytes);
    assert!(!tcp_route(&bytes, &address, guest, host).unwrap().syn);
}

fn udp_checksums(bytes: &mut [u8]) {
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes[14..]);
    let source = ip.src_addr().into();
    let destination = ip.dst_addr().into();
    UdpPacket::new_unchecked(ip.payload_mut()).fill_checksum(&source, &destination);
    ip.fill_checksum();
}

#[test]
fn udp_egress_rejects_spoofing_and_malformed_packets() {
    let (mut bytes, address, guest, host) = packet();
    bytes[23] = 17;
    bytes[30..34].copy_from_slice(&[203, 0, 113, 1]);
    bytes[34..].fill(0);
    bytes[34..36].copy_from_slice(&40000u16.to_be_bytes());
    bytes[36..38].copy_from_slice(&53u16.to_be_bytes());
    bytes[38..40].copy_from_slice(&20u16.to_be_bytes());
    bytes[42..].copy_from_slice(b"query-bytes!");
    udp_checksums(&mut bytes);
    let route = udp_route(&bytes, &address, guest, host).unwrap();
    assert_eq!(route.destination, "203.0.113.1:53".parse().unwrap());
    assert_eq!(route.source_port, 40000);
    assert_eq!(route.payload, b"query-bytes!");
    for (offset, value) in [
        (0, 255),
        (6, 2),
        (12, 0x86),
        (14, 0x65),
        (20, 0x20),
        (21, 1),
        (22, 0),
        (26, 127),
    ] {
        let mut bad = bytes.clone();
        bad[offset] = value;
        udp_checksums(&mut bad);
        assert!(
            udp_route(&bad, &address, guest, host).is_none(),
            "offset {offset}"
        );
    }
    for length in 0..bytes.len() {
        assert!(udp_route(&bytes[..length], &address, guest, host).is_none());
    }
    for port in [34..36, 36..38] {
        let mut bad = bytes.clone();
        bad[port].fill(0);
        udp_checksums(&mut bad);
        assert!(udp_route(&bad, &address, guest, host).is_none());
    }
    let mut bad = bytes.clone();
    bad[24] ^= 1;
    assert!(udp_route(&bad, &address, guest, host).is_none());
    let mut bad = bytes.clone();
    bad[40] ^= 1;
    assert!(udp_route(&bad, &address, guest, host).is_none());
    let mut bad = bytes.clone();
    bad[39] = 21;
    assert!(udp_route(&bad, &address, guest, host).is_none());
    bytes[40..42].fill(0);
    assert!(udp_route(&bytes, &address, guest, host).is_some());
}
