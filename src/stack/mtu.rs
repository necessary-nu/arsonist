//! The MTU of the host's network routes: one value, derived from the
//! uplink's, that every member on the host sees for every network, and
//! that the mesh's datagrams carry whole on a path as wide as the uplink.
//! Where it exceeds a tap's, a member's tap and `eth0` carry it too.

use std::fs;

use anyhow::{Context, Result};

use super::network::check_uplink;
use crate::config::Config;
use crate::net;
use crate::protocol::NetworkGuest;

/// What the uplink adds around each UDP payload the mesh sends: an IPv6
/// header (40), the larger of the two a path may use, and UDP's (8).
pub const UDP_OVERHEAD: u32 = 40 + 8;

/// What a QUIC datagram adds around the packet it carries, counted as the
/// mesh's QUIC stack counts it when it reports the largest datagram a path
/// takes: a short header of one flags byte, the 8-byte connection ID iroh
/// issues and up to 4 bytes of packet number (13); the AEAD tag (16); and
/// the DATAGRAM frame's type and length, bounded at 9 bytes.
pub const DATAGRAM_OVERHEAD: u32 = 13 + 16 + 9;

/// QUIC's smallest UDP payload, which every path it uses carries.
const QUIC_MIN_UDP_PAYLOAD: u32 = 1200;

/// Ethernet's MTU, which a tap and a guest's `eth0` have unless set
/// otherwise: arsonist has Firecracker advertise no MTU to the guest.
pub const TAP_MTU: u32 = 1500;

/// A network route's MTU on a host whose uplink's MTU is `uplink_mtu`:
/// `uplink_mtu - UDP_OVERHEAD - DATAGRAM_OVERHEAD`, 1414 on a 1500-byte
/// uplink, so that a member's packet of that size crosses to another host
/// in one datagram on a path as wide as the uplink. A path that carries
/// less answers with fragmentation-needed. An uplink too narrow for QUIC
/// gives what QUIC's smallest datagram carries, 1162.
// [spec:ars:req:network.guest+1]
pub fn network_mtu(uplink_mtu: u32) -> u32 {
    uplink_mtu.max(QUIC_MIN_UDP_PAYLOAD + UDP_OVERHEAD) - UDP_OVERHEAD - DATAGRAM_OVERHEAD
}

/// The MTU `/sys/class/net/<device>/mtu` reports, for a device the
/// stack firewall would take as its uplink.
pub fn device_mtu(device: &str) -> Result<u32> {
    check_uplink(device)?;
    let path = format!("/sys/class/net/{device}/mtu");
    let text = fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    text.trim()
        .parse()
        .with_context(|| format!("{path}: {:?} is not an MTU", text.trim()))
}

/// [`network_mtu`] of the host's uplink, read afresh on every call.
// [spec:ars:req:network.guest+1]
pub fn host_network_mtu(config: &Config) -> Result<u32> {
    let uplink = net::uplink(config.network.uplink.as_deref())?;
    let mtu = device_mtu(&uplink).with_context(|| format!("the uplink {uplink}'s MTU"))?;
    Ok(network_mtu(mtu))
}

/// The MTU a member's tap and `eth0` carry for `networks`, the ones it
/// joins: the largest of theirs where that exceeds [`TAP_MTU`], else none,
/// and both keep a tap's. Otherwise a packet sent to the member at a
/// network's MTU would not fit its tap, and the stack firewall's MSS
/// clamp, which also takes the route back to the sender, would hold TCP
/// over the mesh to the tap's MTU.
// [spec:ars:req:network.guest+1]
pub fn link_mtu(networks: &[NetworkGuest]) -> Option<u32> {
    let largest = networks.iter().map(|network| network.mtu).max()?;
    (largest > TAP_MTU).then_some(largest)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn route_mtu_is_the_uplinks_less_the_carriage() {
        assert_eq!(network_mtu(1500), 1414);
        assert_eq!(network_mtu(9000), 8914);
        assert_eq!(network_mtu(1280), 1194);
        assert_eq!(network_mtu(1248), 1162);
        assert_eq!(
            network_mtu(576),
            1162,
            "never below QUIC's smallest datagram"
        );
        assert_eq!(network_mtu(0), 1162);
        assert_eq!(UDP_OVERHEAD + DATAGRAM_OVERHEAD, 86);
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn taps_carry_the_largest_network_mtu_above_theirs() {
        let network = |mtu: u32| NetworkGuest {
            network: "fdb".into(),
            address: Ipv4Addr::new(10, 77, 0, 2),
            subnet: Ipv4Addr::new(10, 77, 0, 0),
            prefix: 24,
            gateway: Ipv4Addr::new(172, 31, 0, 9),
            mtu,
            hosts: vec![],
        };
        assert_eq!(link_mtu(&[]), None, "a unit that joins no network");
        assert_eq!(link_mtu(&[network(network_mtu(1500))]), None);
        assert_eq!(link_mtu(&[network(TAP_MTU)]), None);
        assert_eq!(link_mtu(&[network(TAP_MTU + 1)]), Some(TAP_MTU + 1));
        assert_eq!(
            link_mtu(&[network(1414), network(network_mtu(9000)), network(4000)]),
            Some(8914)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn device_mtus_are_read_from_sysfs() {
        assert!(device_mtu("lo").unwrap() >= 1500);
        for bad in ["../lo", "lo/../eth0", ""] {
            assert!(device_mtu(bad).is_err(), "{bad:?}");
        }
    }
}
