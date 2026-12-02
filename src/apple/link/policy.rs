use smoltcp::wire::{
    ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet,
    TcpPacket, UdpPacket,
};

use crate::net::SlotAddress;

use super::{CONTROL_PORT, device::MTU};

pub(super) fn allowed(
    bytes: &[u8],
    address: &SlotAddress,
    guest: EthernetAddress,
    host: EthernetAddress,
) -> bool {
    if bytes.len() > MTU {
        return false;
    }
    let Ok(frame) = EthernetFrame::new_checked(bytes) else {
        return false;
    };
    if frame.src_addr() != guest || (frame.dst_addr() != host && !frame.dst_addr().is_broadcast()) {
        return false;
    }
    match frame.ethertype() {
        EthernetProtocol::Arp => {
            let Ok(packet) = ArpPacket::new_checked(frame.payload()) else {
                return false;
            };
            let Ok(ArpRepr::EthernetIpv4 {
                source_hardware_addr,
                source_protocol_addr,
                target_protocol_addr,
                ..
            }) = ArpRepr::parse(&packet)
            else {
                return false;
            };
            source_hardware_addr == guest
                && (source_protocol_addr == address.guest_ip
                    || source_protocol_addr.is_unspecified())
                && (target_protocol_addr == address.host_ip
                    || target_protocol_addr == address.guest_ip)
        }
        EthernetProtocol::Ipv4 => {
            let Ok(packet) = Ipv4Packet::new_checked(frame.payload()) else {
                return false;
            };
            if packet.version() != 4 || packet.more_frags() || packet.frag_offset() != 0 {
                return false;
            }
            match packet.next_header() {
                IpProtocol::Udp => {
                    let Ok(udp) = UdpPacket::new_checked(packet.payload()) else {
                        return false;
                    };
                    udp.src_port() == 68
                        && udp.dst_port() == 67
                        && (packet.src_addr() == address.guest_ip
                            || packet.src_addr().is_unspecified())
                        && (packet.dst_addr() == address.host_ip
                            || packet.dst_addr().is_broadcast())
                }
                IpProtocol::Tcp => {
                    let Ok(tcp) = TcpPacket::new_checked(packet.payload()) else {
                        return false;
                    };
                    packet.src_addr() == address.guest_ip
                        && packet.dst_addr() == address.host_ip
                        && frame.dst_addr() == host
                        && tcp.src_port() == CONTROL_PORT
                        && tcp.dst_port() == CONTROL_PORT
                }
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
