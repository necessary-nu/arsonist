//! IPv4 networks as configurations and requests write them, and the links
//! slots are given in one.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer};

// [spec:ars:req:sandbox.network]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    pub const fn new(ip: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Self {
            network: ip.to_bits() & mask,
            mask,
            prefix,
        }
    }

    pub fn from_netmask(ip: Ipv4Addr, netmask: Ipv4Addr) -> Option<Self> {
        let bits = netmask.to_bits();
        let prefix = bits.leading_ones();
        if prefix == 0 || prefix + bits.trailing_zeros() != 32 {
            return None;
        }
        Some(Self::new(ip, prefix as u8))
    }

    pub fn host(ip: Ipv4Addr) -> Self {
        Self::new(ip, 32)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn covers(&self, other: &Ipv4Cidr) -> bool {
        self.prefix <= other.prefix && self.contains(Ipv4Addr::from(other.network))
    }

    pub fn overlaps(&self, other: &Ipv4Cidr) -> bool {
        self.covers(other) || other.covers(self)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        let (ip_str, prefix) = match text.split_once('/') {
            Some((ip, bits)) => {
                let prefix: u8 = bits
                    .parse()
                    .with_context(|| format!("invalid CIDR prefix in {text:?}"))?;
                ensure!(prefix <= 32, "CIDR prefix must be 0..=32 in {text:?}");
                (ip, prefix)
            }
            None => (text, 32),
        };
        let ip: Ipv4Addr = ip_str
            .parse()
            .with_context(|| format!("invalid IPv4 address in {text:?}"))?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            mask,
            prefix,
        })
    }
}

impl<'de> Deserialize<'de> for Ipv4Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| serde::de::Error::custom(format!("{e:#}")))
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

/// Every slot's tap is this plus the slot index; the firewall matches on it.
pub const TAP_PREFIX: &str = "arsonist";
/// The taps of stacks' units, apart from the slots' and sandbox runs'.
pub const STACK_TAP_PREFIX: &str = "arsvc";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    base: u32,
    prefix: u8,
}

// [spec:ars:def:host.network.slot-link]
impl FromStr for Subnet {
    type Err = anyhow::Error;

    fn from_str(cidr: &str) -> Result<Subnet> {
        let (ip, bits) = cidr
            .split_once('/')
            .with_context(|| format!("{cidr:?} is not a CIDR like 172.30.0.0/16"))?;
        let ip: Ipv4Addr = ip.parse().with_context(|| format!("{cidr:?}"))?;
        let prefix: u8 = bits.parse().with_context(|| format!("{cidr:?}"))?;
        if !(8..=30).contains(&prefix) {
            bail!("{cidr}: the prefix must be /8 to /30");
        }
        let base = u32::from(ip);
        if base & !(u32::MAX << (32 - prefix)) != 0 {
            bail!("{cidr} is not aligned to its prefix");
        }
        Ok(Subnet { base, prefix })
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

impl<'de> Deserialize<'de> for Subnet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| serde::de::Error::custom(format!("{e:#}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotAddress {
    pub tap: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub guest_mac: String,
}

impl Subnet {
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & (u32::MAX << (32 - self.prefix)) == self.base
    }

    pub fn base(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base)
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn blocks(&self) -> u32 {
        1 << (30 - self.prefix)
    }

    /// Whether it shares any address with `base/prefix`, for a prefix
    /// length from 0 through 32.
    pub fn overlaps_prefix(&self, base: Ipv4Addr, prefix: u8) -> bool {
        let shorter = self.prefix.min(prefix);
        let mask = u32::MAX.checked_shl(32 - u32::from(shorter)).unwrap_or(0);
        self.base & mask == u32::from(base) & mask
    }

    pub fn overlaps(&self, other: &Subnet) -> bool {
        self.overlaps_prefix(other.base(), other.prefix)
    }

    /// The `index`th /30: host side .1, guest .2, and the tap `tap_prefix`
    /// followed by the index. Point-to-point links keep the guests off each
    /// other's segment.
    pub fn link(&self, index: u32, tap_prefix: &str) -> Option<SlotAddress> {
        if index >= self.blocks() {
            return None;
        }
        let block = self.base + index * 4;
        let guest = Ipv4Addr::from(block + 2);
        let [a, b, c, d] = guest.octets();
        Some(SlotAddress {
            tap: format!("{tap_prefix}{index}"),
            host_ip: Ipv4Addr::from(block + 1),
            guest_ip: guest,
            netmask: Ipv4Addr::new(255, 255, 255, 252),
            guest_mac: format!("06:00:{a:02x}:{b:02x}:{c:02x}:{d:02x}"),
        })
    }

    // [spec:ars:def:host.network.slot-link]
    pub fn slot(&self, index: u32) -> Result<SlotAddress> {
        self.link(index, TAP_PREFIX).with_context(|| {
            format!(
                "{self} has room for {} slots, not {}",
                self.blocks(),
                u64::from(index) + 1
            )
        })
    }
}

/// Never reachable from a guest in any mode: "this network", loopback,
/// link-local, IETF protocol assignments, the documentation networks, the
/// 6to4 relay anycast block, benchmarking, multicast, and the reserved
/// block that holds the limited broadcast address.
pub const SPECIAL_DESTINATIONS: [Ipv4Cidr; 11] = [
    Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Cidr::new(Ipv4Addr::new(192, 0, 0, 0), 24),
    Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 0), 24),
    Ipv4Cidr::new(Ipv4Addr::new(192, 88, 99, 0), 24),
    Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15),
    Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24),
    Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4),
    Ipv4Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Private and shared address space, which only an allowlist run that
/// names a destination in it may reach.
pub const PRIVATE_DESTINATIONS: [Ipv4Cidr; 4] = [
    Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
];

// [spec:ars:req:host.network.destination-isolation]
// [spec:ars:req:macos-linux.link.destination-isolation]
pub fn is_special_destination(ip: Ipv4Addr) -> bool {
    SPECIAL_DESTINATIONS.iter().any(|cidr| cidr.contains(ip))
}

// [spec:ars:req:host.network.destination-isolation]
// [spec:ars:req:macos-linux.link.destination-isolation]
pub fn is_private_destination(ip: Ipv4Addr) -> bool {
    PRIVATE_DESTINATIONS.iter().any(|cidr| cidr.contains(ip))
}

/// The destination no guest may reach in any mode that `cidr` overlaps,
/// if any.
// [spec:ars:req:stack.network.reach]
pub fn special_overlap(cidr: &Ipv4Cidr) -> Option<Ipv4Cidr> {
    SPECIAL_DESTINATIONS
        .iter()
        .copied()
        .find(|special| special.overlaps(cidr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Ipv4Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn host_bits_are_dropped() {
        assert_eq!(cidr("10.1.2.3/16").to_string(), "10.1.0.0/16");
        assert_eq!(cidr(" 10.1.2.3 ").to_string(), "10.1.2.3/32");
        assert_eq!(cidr("10.1.2.3/0").to_string(), "0.0.0.0/0");
        for bad in ["10.1.2.3/33", "10.1.2/8", "10.1.2.3/", "example.org"] {
            assert!(bad.parse::<Ipv4Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn only_contiguous_netmasks_are_networks() {
        let of = |mask: [u8; 4]| Ipv4Cidr::from_netmask([10, 1, 2, 3].into(), mask.into());
        assert_eq!(of([255, 255, 254, 0]), Some(cidr("10.1.2.0/23")));
        assert_eq!(of([255, 255, 255, 255]), Some(cidr("10.1.2.3")));
        assert_eq!(of([255, 0, 255, 0]), None);
        assert_eq!(of([0, 0, 0, 0]), None);
    }

    #[test]
    fn networks_overlap_when_one_covers_the_other() {
        let (wide, narrow, other) = (cidr("10.0.0.0/8"), cidr("10.9.0.0/16"), cidr("11.0.0.0/8"));
        assert!(wide.covers(&narrow) && !narrow.covers(&wide));
        assert!(wide.overlaps(&narrow) && narrow.overlaps(&wide));
        assert!(!wide.overlaps(&other));
        assert!(cidr("0.0.0.0/0").covers(&other));
        assert!(narrow.contains([10, 9, 255, 1].into()) && !narrow.contains([10, 8, 0, 1].into()));
    }

    #[test]
    fn links_are_point_to_point_blocks_of_four() {
        let subnet: Subnet = "172.30.0.0/28".parse().unwrap();
        assert_eq!(subnet.blocks(), 4);
        let link = subnet.link(3, "tap").unwrap();
        assert_eq!(
            (link.tap.as_str(), link.guest_mac.as_str()),
            ("tap3", "06:00:ac:1e:00:0e")
        );
        assert_eq!(link.host_ip, Ipv4Addr::new(172, 30, 0, 13));
        assert_eq!(link.guest_ip, Ipv4Addr::new(172, 30, 0, 14));
        assert_eq!(subnet.link(4, "tap"), None);
        let e = subnet.slot(4).unwrap_err().to_string();
        assert_eq!(e, "172.30.0.0/28 has room for 4 slots, not 5");
    }

    #[test]
    fn subnets_are_aligned_and_hold_links() {
        for bad in ["10.0.0.1/24", "10.0.0.0/31", "0.0.0.0/0", "10.0.0.0"] {
            assert!(bad.parse::<Subnet>().is_err(), "{bad}");
        }
        let subnet: Subnet = "10.77.0.0/24".parse().unwrap();
        assert!(
            subnet.contains([10, 77, 0, 255].into()) && !subnet.contains([10, 77, 1, 0].into())
        );
        assert!(subnet.overlaps(&"10.0.0.0/8".parse().unwrap()));
        assert!(!subnet.overlaps_prefix([10, 77, 1, 0].into(), 24));
        assert!(subnet.overlaps_prefix([0, 0, 0, 0].into(), 0));
    }
}
