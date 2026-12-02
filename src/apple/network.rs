use std::{collections::BTreeSet, net::Ipv4Addr, net::SocketAddrV4, os::fd::OwnedFd};

use anyhow::{Context, Result, ensure};
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_nametoindex},
    sys::socket::SockType,
};

use crate::{cmd::Cmd, config::Network, net::Subnet};

mod socket;

pub struct Uplink {
    name: String,
    index: u32,
    subnet: Subnet,
}

#[derive(Default)]
struct Addresses {
    host: BTreeSet<Ipv4Addr>,
    broadcast: BTreeSet<Ipv4Addr>,
    uplink_ready: bool,
}

impl Uplink {
    pub fn new(network: &Network) -> Result<Self> {
        let name = match &network.uplink {
            Some(name) => name.clone(),
            None => {
                let route = Cmd::new("/sbin/route")
                    .args(["-n", "get", "default"])
                    .run()?;
                default_interface(&route.stdout)?.into()
            }
        };
        ensure!(
            !name.is_empty() && name.len() < libc::IFNAMSIZ,
            "invalid network.uplink interface name"
        );
        let index = if_nametoindex(name.as_str()).context("finding the macOS uplink")?;
        let uplink = Self {
            name,
            index,
            subnet: network.subnet,
        };
        uplink.addresses()?;
        Ok(uplink)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The socket is nonblocking and bound to the selected interface before connect.
    /// TCP callers must finish the pending connection before forwarding guest data.
    pub fn connect(&self, destination: SocketAddrV4, kind: SockType) -> Result<OwnedFd> {
        let addresses = self.addresses()?;
        ensure!(
            destination.port() != 0 && addresses.permits(self.subnet, *destination.ip()),
            "guest destination {destination} is outside the egress policy"
        );
        socket::connect(self.index, destination, kind)
            .with_context(|| format!("connecting guest egress through {}", self.name))
    }

    fn addresses(&self) -> Result<Addresses> {
        ensure!(
            if_nametoindex(self.name.as_str())? == self.index,
            "the selected uplink was replaced"
        );
        let mut addresses = Addresses::default();
        for interface in getifaddrs().context("reading host interface addresses")? {
            let Some(ip) = interface
                .address
                .and_then(|a| a.as_sockaddr_in().map(|a| a.ip()))
            else {
                continue;
            };
            addresses.host.insert(ip);
            if let Some(broadcast) = interface
                .broadcast
                .and_then(|a| a.as_sockaddr_in().map(|a| a.ip()))
            {
                addresses.broadcast.insert(broadcast);
            }
            if interface.interface_name == self.name {
                addresses.uplink_ready |= interface
                    .flags
                    .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
                    && !interface.flags.contains(InterfaceFlags::IFF_LOOPBACK)
                    && unicast(ip);
            }
        }
        ensure!(
            addresses.uplink_ready,
            "selected uplink {} has no active non-loopback IPv4 address",
            self.name
        );
        Ok(addresses)
    }
}

impl Addresses {
    fn permits(&self, subnet: Subnet, destination: Ipv4Addr) -> bool {
        unicast(destination)
            && !subnet.contains(destination)
            && !self.host.contains(&destination)
            && !self.broadcast.contains(&destination)
    }
}

fn unicast(address: Ipv4Addr) -> bool {
    let [first, ..] = address.octets();
    first != 0 && first != 127 && first < 224 && !address.is_link_local()
}

fn default_interface(route: &str) -> Result<&str> {
    let mut interfaces = route.lines().filter_map(|line| {
        let (key, value) = line.trim().split_once(':')?;
        (key == "interface").then_some(value.trim())
    });
    let name = interfaces
        .next()
        .filter(|name| !name.is_empty() && !name.bytes().any(|b| b.is_ascii_whitespace()))
        .context("no default IPv4 route interface; set network.uplink")?;
    ensure!(
        interfaces.next().is_none(),
        "ambiguous default IPv4 interface"
    );
    Ok(name)
}

#[cfg(test)]
mod tests;
