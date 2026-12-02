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
