use std::{collections::BTreeSet, net::Ipv4Addr, net::SocketAddrV4, os::fd::OwnedFd};

use anyhow::{Context, Result, ensure};
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_nametoindex},
    sys::socket::SockType,
};

use crate::{cmd::Cmd, config::Network, net::Subnet, sandbox::network::Ipv4Cidr};

mod socket;

pub struct Uplink {
    name: String,
    index: u32,
    subnet: Subnet,
    current: Addresses,
    allowlist: Option<Vec<Ipv4Cidr>>,
    allowed_dns: BTreeSet<Ipv4Addr>,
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
        let mut uplink = Self {
            name,
            index,
            subnet: network.subnet,
            current: Addresses::default(),
            allowlist: None,
            allowed_dns: BTreeSet::new(),
        };
        uplink.refresh()?;
        Ok(uplink)
    }

    pub(crate) fn refresh(&mut self) -> Result<()> {
        self.current = self.addresses()?;
        Ok(())
    }

    // [spec:ars:req:sandbox.network]
    pub fn set_allowlist(&mut self, cidrs: Vec<Ipv4Cidr>, dns: &[Ipv4Addr]) {
        self.allowlist = Some(cidrs);
        self.allowed_dns = dns.iter().copied().collect();
    }

    fn allowlist_permits(&self, destination: SocketAddrV4) -> bool {
        let Some(cidrs) = &self.allowlist else {
            return true;
        };
        if destination.port() == 53 && self.allowed_dns.contains(destination.ip()) {
            return true;
        }
        cidrs.iter().any(|c| c.contains(*destination.ip()))
    }

    pub(crate) fn allows(&self, destination: SocketAddrV4) -> bool {
        destination.port() != 0
            && self.current.permits(self.subnet, *destination.ip())
            && self.allowlist_permits(destination)
    }

    pub fn resolvers(&self, configured: &[Ipv4Addr]) -> Result<Vec<Ipv4Addr>> {
        let candidates = if configured.is_empty() {
            let dhcp = Cmd::new("/usr/sbin/ipconfig")
                .args(["getoption", &self.name, "domain_name_server"])
                .run();
            let servers = dhcp
                .ok()
                .map(|output| {
                    output
                        .stdout
                        .split_whitespace()
                        .filter_map(|word| word.parse::<Ipv4Addr>().ok())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if servers.is_empty() {
                crate::net::host_resolvers()?
            } else {
                servers
            }
        } else {
            configured.to_vec()
        };
        self.select_resolvers(&candidates)
    }

    fn select_resolvers(&self, candidates: &[Ipv4Addr]) -> Result<Vec<Ipv4Addr>> {
        let mut servers = Vec::new();
        for &server in candidates {
            ensure!(
                self.allows(SocketAddrV4::new(server, 53)),
                "DNS resolver {server} is outside the guest egress policy; set network.dns"
            );
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        ensure!(
            !servers.is_empty() && servers.len() <= 3,
            "macOS guests require one to three eligible DNS resolvers; set network.dns"
        );
        Ok(servers)
    }

    /// The socket is nonblocking and bound to the selected interface before connect.
    /// TCP callers must finish the pending connection before forwarding guest data.
    // [spec:ars:req:crabapple.isolation.network]
    pub fn connect(&self, destination: SocketAddrV4, kind: SockType) -> Result<OwnedFd> {
        let addresses = self.addresses()?;
        ensure!(
            destination.port() != 0
                && addresses.permits(self.subnet, *destination.ip())
                && self.allowlist_permits(destination),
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
