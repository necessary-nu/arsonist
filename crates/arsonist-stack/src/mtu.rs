//! The MTU of the host's network routes: one value, derived from the
//! uplink's, that every member on the host sees for every network, and
//! that the mesh's datagrams carry whole on a path as wide as the uplink.
//! Where it exceeds a tap's, a member's tap and `eth0` carry it too.
use std::fs;

use anyhow::{Context, Result};
use arsonist_config::Config;
use arsonist_vm::net;
use arsonist_vm::protocol::NetworkGuest;

use super::network::check_uplink;
pub use arsonist_mesh::mtu::{DATAGRAM_OVERHEAD, UDP_OVERHEAD, network_mtu};

/// Ethernet's MTU, which a tap and a guest's `eth0` have unless set
/// otherwise: arsonist has Firecracker advertise no MTU to the guest.
pub const TAP_MTU: u32 = 1500;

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
