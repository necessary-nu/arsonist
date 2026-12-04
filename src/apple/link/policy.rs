use std::net::SocketAddrV4;

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol,
        Ipv4Packet, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
    },
};

use crate::net::SlotAddress;

use super::device::MTU;

pub(super) struct TcpRoute {
    pub destination: SocketAddrV4,
    pub source_port: u16,
    pub syn: bool,
}

pub(super) fn tcp_route(
    bytes: &[u8],
    address: &SlotAddress,
    guest: EthernetAddress,
    host: EthernetAddress,
) -> Option<TcpRoute> {
    let ip = from_guest(bytes, address, guest, host)?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let packet = TcpPacket::new_checked(ip.payload()).ok()?;
    let tcp = TcpRepr::parse(
        &packet,
        &ip.src_addr().into(),
        &ip.dst_addr().into(),
        &ChecksumCapabilities::default(),
    )
    .ok()?;
    Some(TcpRoute {
        destination: SocketAddrV4::new(ip.dst_addr(), tcp.dst_port),
        source_port: tcp.src_port,
        syn: tcp.control == TcpControl::Syn && tcp.ack_number.is_none(),
    })
}

pub(super) struct UdpRoute<'a> {
    pub destination: SocketAddrV4,
    pub source_port: u16,
    pub payload: &'a [u8],
}

pub(super) fn udp_route<'a>(
    bytes: &'a [u8],
    address: &SlotAddress,
    guest: EthernetAddress,
    host: EthernetAddress,
) -> Option<UdpRoute<'a>> {
    let ip = from_guest(bytes, address, guest, host)?;
    if ip.next_header() != IpProtocol::Udp || ip.dst_addr() == address.host_ip {
        return None;
    }
    let packet = UdpPacket::new_checked(ip.payload()).ok()?;
    let udp = UdpRepr::parse(
        &packet,
        &ip.src_addr().into(),
        &ip.dst_addr().into(),
        &ChecksumCapabilities::default(),
    )
    .ok()?;
    if udp.src_port == 0 || usize::from(packet.len()) != ip.payload().len() {
        return None;
    }
    Some(UdpRoute {
        destination: SocketAddrV4::new(ip.dst_addr(), udp.dst_port),
        source_port: udp.src_port,
        payload: packet.payload(),
    })
}

/// An IPv4 packet the guest sent the gateway, from the guest's own
/// addresses, unfragmented and intact.
fn from_guest<'a>(
    bytes: &'a [u8],
    address: &SlotAddress,
    guest: EthernetAddress,
    host: EthernetAddress,
) -> Option<Ipv4Packet<&'a [u8]>> {
    if bytes.len() > MTU {
        return None;
    }
    let frame = EthernetFrame::new_checked(bytes).ok()?;
    if frame.src_addr() != guest
        || frame.dst_addr() != host
        || frame.ethertype() != EthernetProtocol::Ipv4
    {
        return None;
    }
    let ip = Ipv4Packet::new_checked(frame.payload()).ok()?;
    if ip.version() != 4
        || ip.header_len() != 20
        || !ip.verify_checksum()
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ip.hop_limit() == 0
        || ip.src_addr() != address.guest_ip
    {
        return None;
    }
    Some(ip)
}

// [spec:ars:req:crabapple.isolation.network]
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
                && target_protocol_addr == address.host_ip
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
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
