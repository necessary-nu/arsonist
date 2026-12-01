//! Isolated DHCP/ARP/ICMP fixture. It never forwards traffic to a host interface.
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const HOST_MAC: [u8; 6] = [2, 0x43, 0x52, 0x41, 0x42, 2];
const GUEST_MAC: [u8; 6] = [2, 0x43, 0x52, 0x41, 0x42, 1];
const HOST_IP: [u8; 4] = [10, 254, 27, 1];
const GUEST_IP: [u8; 4] = [10, 254, 27, 2];
const PAYLOAD: &[u8] = b"crabapple confinement link probe";

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|p| u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) struct Peer {
    pub counts: BTreeMap<String, usize>,
    pub outgoing: Vec<Vec<u8>>,
    next_ping: Option<Instant>,
    pings: u16,
}

impl Peer {
    pub fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
            outgoing: Vec::new(),
            next_ping: None,
            pings: 0,
        }
    }
    fn count(&mut self, name: &str) {
        *self.counts.entry(name.into()).or_default() += 1;
    }
    fn ethernet(&mut self, mac: &[u8], kind: u16, payload: &[u8]) {
        self.outgoing
            .push([mac, &HOST_MAC, &kind.to_be_bytes(), payload].concat());
    }
    fn ipv4(&mut self, mac: &[u8], destination: &[u8], protocol: u8, payload: &[u8]) {
        let mut header = vec![0x45, 0];
        header.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        header.extend_from_slice(&[0, 1, 0, 0, 64, protocol, 0, 0]);
        header.extend_from_slice(&HOST_IP);
        header.extend_from_slice(destination);
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header.extend_from_slice(payload);
        self.ethernet(mac, 0x0800, &header);
    }
    pub fn receive(&mut self, packet: &[u8]) {
        if packet == b"crabapple-fd-probe" {
            self.count("fd_marker");
            return;
        }
        if packet.len() < 14 || packet[6..12] != GUEST_MAC {
            return;
        }
        let kind = u16::from_be_bytes([packet[12], packet[13]]);
        self.count(&format!("{kind:04x}"));
        if kind == 0x0806 && packet.len() >= 42 {
            let arp = &packet[14..42];
            if arp[..6] != [0, 1, 8, 0, 6, 4] || arp[8..14] != GUEST_MAC {
                return;
            }
            if arp[6..8] == [0, 1] && arp[24..28] == HOST_IP {
                let reply = [
                    &[0, 1, 8, 0, 6, 4, 0, 2][..],
                    &HOST_MAC,
                    &HOST_IP,
                    &arp[8..18],
                ]
                .concat();
                self.ethernet(&GUEST_MAC, 0x0806, &reply);
                self.count("host_arp_reply");
            } else if arp[6..8] == [0, 2]
                && arp[14..18] == GUEST_IP
                && arp[18..24] == HOST_MAC
                && arp[24..28] == HOST_IP
            {
                self.count("guest_arp_reply");
            }
            return;
        }
        if kind != 0x0800 || packet.len() < 34 {
            return;
        }
        let ip = &packet[14..];
        let offset = (ip[0] as usize & 15) * 4;
        let length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if ip[0] >> 4 != 4
            || offset < 20
            || offset > length
            || length > ip.len()
            || checksum(&ip[..offset]) != 0
            || (u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff) != 0
        {
            return;
        }
        let payload = &ip[offset..length];
        if ip[9] == 1 && ip[12..16] == GUEST_IP && ip[16..20] == HOST_IP {
            if payload.len() >= 8
                && payload[..2] == [0, 0]
                && payload[4..6] == [0xca, 0xb1]
                && payload[8..] == *PAYLOAD
                && checksum(payload) == 0
            {
                let sequence = u16::from_be_bytes([payload[6], payload[7]]);
                if sequence > 0 && sequence <= self.pings {
                    self.count("guest_echo_reply");
                }
            }
        } else if ip[9] == 17 && payload.len() >= 8 && payload[..4] == [0, 68, 0, 67] {
            let length = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            if (8..=payload.len()).contains(&length) {
                self.dhcp(&payload[8..length]);
            }
        }
    }
    fn dhcp(&mut self, request: &[u8]) {
        if request.len() < 240
            || request[..3] != [1, 1, 6]
            || request[236..240] != [99, 130, 83, 99]
            || request[28..34] != GUEST_MAC
        {
            return;
        }
        let mut options = BTreeMap::new();
        let mut position = 240;
        while position < request.len() {
            let code = request[position];
            position += 1;
            if code == 255 {
                break;
            }
            if code == 0 {
                continue;
            }
            let Some(&length) = request.get(position) else {
                return;
            };
            position += 1;
            let Some(value) = request.get(position..position + length as usize) else {
                return;
            };
            options.insert(code, value);
            position += length as usize;
        }
        let response = match options.get(&53).copied() {
            Some([1]) => 2,
            Some([3]) => 5,
            _ => return,
        };
        if options.get(&54).is_some_and(|ip| *ip != HOST_IP) {
            return;
        }
        if options.get(&50).is_some_and(|ip| *ip != GUEST_IP) {
            return;
        }
        let mut reply = vec![0; 240];
        reply[..4].copy_from_slice(&[2, 1, 6, 0]);
        reply[4..8].copy_from_slice(&request[4..8]);
        reply[10..12].copy_from_slice(&request[10..12]);
        reply[16..20].copy_from_slice(&GUEST_IP);
        reply[20..24].copy_from_slice(&HOST_IP);
        reply[28..44].copy_from_slice(&request[28..44]);
        reply[236..240].copy_from_slice(&[99, 130, 83, 99]);
        reply.extend_from_slice(&[53, 1, response, 54, 4]);
        reply.extend_from_slice(&HOST_IP);
        reply.extend_from_slice(&[51, 4, 0, 0, 2, 88, 1, 4, 255, 255, 255, 0, 3, 4]);
        reply.extend_from_slice(&HOST_IP);
        reply.push(255);
        let mut udp = vec![0, 67, 0, 68];
        udp.extend_from_slice(&((8 + reply.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&reply);
        self.ipv4(&[255; 6], &[255; 4], 17, &udp);
        self.count(if response == 2 {
            "dhcp_offer"
        } else {
            "dhcp_ack"
        });
        if response == 5 && self.next_ping.is_none() {
            self.next_ping = Some(Instant::now() + Duration::from_secs(2));
        }
    }
    pub fn tick(&mut self) {
        if self.pings >= 10 || self.next_ping.is_none_or(|next| Instant::now() < next) {
            return;
        }
        self.next_ping = Some(Instant::now() + Duration::from_secs(2));
        self.pings += 1;
        let request = [
            &[0, 1, 8, 0, 6, 4, 0, 1][..],
            &HOST_MAC,
            &HOST_IP,
            &[0; 6],
            &GUEST_IP,
        ]
        .concat();
        self.ethernet(&[255; 6], 0x0806, &request);
        self.count("host_arp_request");
        let mut icmp = vec![8, 0, 0, 0, 0xca, 0xb1];
        icmp.extend_from_slice(&self.pings.to_be_bytes());
        icmp.extend_from_slice(PAYLOAD);
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        self.ipv4(&GUEST_MAC, &GUEST_IP, 1, &icmp);
        self.count("host_echo_request");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_dhcp_options_do_not_issue_a_lease() {
        let mut request = vec![0; 240];
        request[..3].copy_from_slice(&[1, 1, 6]);
        request[28..34].copy_from_slice(&GUEST_MAC);
        request[236..240].copy_from_slice(&[99, 130, 83, 99]);
        request.extend_from_slice(&[53, 1, 3, 54, 4, 10]);
        let mut peer = Peer::new();
        peer.dhcp(&request);
        assert!(peer.outgoing.is_empty());
        assert!(peer.next_ping.is_none());
    }
    #[test]
    fn malformed_ip_lengths_never_count_guest_replies() {
        let mut peer = Peer::new();
        for length in 0..128 {
            let mut packet = vec![0xff; length];
            if length >= 14 {
                packet[6..12].copy_from_slice(&GUEST_MAC);
                packet[12..14].copy_from_slice(&[8, 0]);
            }
            peer.receive(&packet);
        }
        assert!(!peer.counts.contains_key("guest_echo_reply"));
        assert!(peer.outgoing.is_empty());
    }
}
