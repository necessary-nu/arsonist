//! IPv4 networks as configurations and requests write them.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, ensure};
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
}
