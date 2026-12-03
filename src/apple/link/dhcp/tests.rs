use super::*;

fn request(message: u8, guest: EthernetAddress) -> Vec<u8> {
    let mut bytes = vec![0; 240];
    bytes[..3].copy_from_slice(&[1, 1, 6]);
    bytes[4..8].copy_from_slice(&12345u32.to_be_bytes());
    bytes[28..34].copy_from_slice(&guest.0);
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bytes.extend_from_slice(&[53, 1, message, 255]);
    bytes
}

#[test]
fn leases_only_the_assigned_address() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(7)
        .unwrap();
    let guest = address.guest_mac.parse().unwrap();
    for (message, expected, ack) in [
        (1, DhcpMessageType::Offer, false),
        (3, DhcpMessageType::Ack, true),
    ] {
        let (bytes, acknowledged) = reply(&request(message, guest), &address, guest, &[]).unwrap();
        assert_eq!(acknowledged, ack);
        let packet = DhcpPacket::new_checked(bytes.as_slice()).unwrap();
        let response = DhcpRepr::parse(&packet).unwrap();
        assert_eq!(response.message_type, expected);
        assert_eq!(response.your_ip, address.guest_ip);
        assert_eq!(response.subnet_mask, Some(address.netmask));
        assert_eq!(response.server_identifier, Some(address.host_ip));
        assert_eq!(response.transaction_id, 12345);
    }
    let mut stale = request(3, guest);
    stale.pop();
    stale.extend_from_slice(&[50, 4, 10, 0, 0, 2, 255]);
    let (bytes, ack) = reply(&stale, &address, guest, &[]).unwrap();
    assert!(!ack);
    assert_eq!(
        DhcpRepr::parse(&DhcpPacket::new_checked(bytes.as_slice()).unwrap())
            .unwrap()
            .message_type,
        DhcpMessageType::Nak
    );
}

#[test]
fn malformed_or_foreign_requests_receive_nothing() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let guest = address.guest_mac.parse().unwrap();
    let bytes = request(3, guest);
    for length in 0..243 {
        assert!(
            reply(&bytes[..length], &address, guest, &[]).is_none(),
            "length {length}"
        );
    }
    let mut foreign = bytes.clone();
    foreign[28] ^= 2;
    assert!(reply(&foreign, &address, guest, &[]).is_none());
    let mut truncated = bytes.clone();
    truncated.pop();
    truncated.extend_from_slice(&[54, 4, 1]);
    assert!(reply(&truncated, &address, guest, &[]).is_none());
    let mut relay = bytes;
    relay[24] = 1;
    assert!(reply(&relay, &address, guest, &[]).is_none());
}

#[test]
fn dns_is_advertised_only_with_a_valid_lease() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let guest = address.guest_mac.parse().unwrap();
    let dns = [Ipv4Address::new(1, 1, 1, 1), Ipv4Address::new(9, 9, 9, 9)];
    for message in [1, 3] {
        let (bytes, _) = reply(&request(message, guest), &address, guest, &dns).unwrap();
        let packet = DhcpPacket::new_checked(bytes.as_slice()).unwrap();
        assert_eq!(
            DhcpRepr::parse(&packet)
                .unwrap()
                .dns_servers
                .unwrap()
                .as_slice(),
            dns
        );
    }
    assert!(reply(&request(1, guest), &address, guest, &[dns[0]; 4]).is_none());
    let mut invalid = request(3, guest);
    invalid.pop();
    invalid.extend_from_slice(&[50, 4, 10, 0, 0, 2, 255]);
    let (bytes, _) = reply(&invalid, &address, guest, &dns).unwrap();
    let packet = DhcpPacket::new_checked(bytes.as_slice()).unwrap();
    assert!(DhcpRepr::parse(&packet).unwrap().dns_servers.is_none());
}
