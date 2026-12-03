use smoltcp::wire::{DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, Ipv4Address};

use crate::net::SlotAddress;

pub(super) fn reply(
    bytes: &[u8],
    address: &SlotAddress,
    guest: EthernetAddress,
    dns: &[Ipv4Address],
) -> Option<(Vec<u8>, bool)> {
    if dns.len() > 3 || bytes.get(..3) != Some(&[1, 1, 6]) || !complete_options(bytes.get(240..)?) {
        return None;
    }
    let packet = DhcpPacket::new_checked(bytes).ok()?;
    let request = DhcpRepr::parse(&packet).ok()?;
    if request.client_hardware_address != guest
        || !request.relay_agent_ip.is_unspecified()
        || request
            .server_identifier
            .is_some_and(|server| server != address.host_ip)
        || (!request.client_ip.is_unspecified() && request.client_ip != address.guest_ip)
    {
        return None;
    }
    let message_type = match request.message_type {
        DhcpMessageType::Discover => DhcpMessageType::Offer,
        DhcpMessageType::Request
            if request.requested_ip.is_none_or(|ip| ip == address.guest_ip) =>
        {
            DhcpMessageType::Ack
        }
        DhcpMessageType::Request => DhcpMessageType::Nak,
        _ => return None,
    };
    let granted = message_type != DhcpMessageType::Nak;
    let response = DhcpRepr {
        message_type,
        transaction_id: request.transaction_id,
        secs: 0,
        client_hardware_address: guest,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: if granted {
            address.guest_ip
        } else {
            Ipv4Address::UNSPECIFIED
        },
        server_ip: address.host_ip,
        router: granted.then_some(address.host_ip),
        subnet_mask: granted.then_some(address.netmask),
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: true,
        requested_ip: None,
        client_identifier: request.client_identifier,
        server_identifier: Some(address.host_ip),
        parameter_request_list: None,
        dns_servers: (granted && !dns.is_empty()).then(|| dns.iter().copied().collect()),
        max_size: None,
        lease_duration: granted.then_some(3600),
        renew_duration: granted.then_some(1800),
        rebind_duration: granted.then_some(3150),
        additional_options: &[],
    };
    let mut bytes = vec![0; response.buffer_len()];
    response
        .emit(&mut DhcpPacket::new_unchecked(&mut bytes))
        .ok()?;
    Some((bytes, message_type == DhcpMessageType::Ack))
}

fn complete_options(mut bytes: &[u8]) -> bool {
    let mut seen = [false; 256];
    while let Some((&code, remaining)) = bytes.split_first() {
        bytes = remaining;
        match code {
            0 => continue,
            255 => return true,
            50 | 53 | 54 | 61 if seen[code as usize] => return false,
            _ => seen[code as usize] = true,
        }
        let Some((&length, remaining)) = bytes.split_first() else {
            return false;
        };
        let Some(remaining) = remaining.get(length as usize..) else {
            return false;
        };
        bytes = remaining;
    }
    false
}

#[cfg(test)]
mod tests;
