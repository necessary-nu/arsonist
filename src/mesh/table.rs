//! What this host's mesh carries, from its configuration: the other hosts
//! it may talk to, the networks that list it with each host's block, and
//! the checks a packet passes before it is sent to a host or written to
//! the device.

use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};

use super::packet;
use crate::config::{Config, EndpointId, Transport};
use crate::net::Subnet;

/// Another host of `[mesh.hosts]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub id: EndpointId,
    /// Where it may be reached directly, from `[mesh.addresses]`.
    pub addresses: Vec<SocketAddr>,
}

/// A network that lists this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub name: String,
    pub subnet: Subnet,
    pub transport: Transport,
    /// This host's block.
    pub own: Subnet,
    /// The other hosts' blocks, by index into [`Table::peers`].
    pub blocks: Vec<(usize, Subnet)>,
    /// What the two ends of a connection compare to agree on it.
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub host: String,
    pub peers: Vec<Peer>,
    pub networks: Vec<Network>,
}

/// Where a packet read from the device goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// To `peer`, whose block in `network` holds the destination.
    Peer { network: usize, peer: usize },
    /// An address of `network` that no host's block holds.
    Uncovered { network: usize },
    /// This host's own block, which is never routed to the device.
    Own { network: usize },
    /// No network this host carries.
    Outside,
}

/// Why a received datagram is not written to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    NotIpv4,
    DestinationOutsideBlock,
    NetworkNotCarried,
    SourceOutsideBlock,
}

impl Refused {
    pub fn name(self) -> &'static str {
        match self {
            Refused::NotIpv4 => "not_ipv4",
            Refused::DestinationOutsideBlock => "destination_outside_block",
            Refused::NetworkNotCarried => "network_not_carried",
            Refused::SourceOutsideBlock => "source_outside_block",
        }
    }
}

impl Table {
    /// The mesh of `config`, which must have `[mesh]`.
    // [spec:ars:def:mesh.addresses]
    pub fn new(config: &Config) -> Result<Table> {
        let mesh = config
            .mesh
            .as_ref()
            .context("the host has no [mesh] to name it")?;
        let peers: Vec<Peer> = mesh
            .hosts
            .iter()
            .map(|(name, id)| Peer {
                name: name.clone(),
                id: *id,
                addresses: mesh.addresses.get(name).cloned().unwrap_or_default(),
            })
            .collect();
        let index = |host: &str| peers.iter().position(|p| p.name == host);
        let networks = config
            .networks
            .iter()
            .filter_map(|(name, definition)| {
                let own = definition.block(&mesh.name)?;
                let blocks = definition
                    .hosts
                    .iter()
                    .filter_map(|(host, block)| Some((index(host)?, *block)))
                    .collect();
                Some(Network {
                    name: name.clone(),
                    subnet: definition.subnet,
                    transport: definition.transport,
                    own,
                    blocks,
                    digest: definition.digest(),
                })
            })
            .collect();
        Ok(Table {
            host: mesh.name.clone(),
            peers,
            networks,
        })
    }

    /// The other hosts this one shares a network with: the only ones it
    /// opens connections to.
    pub fn connects_to(&self, peer: usize) -> bool {
        self.networks
            .iter()
            .any(|n| n.blocks.iter().any(|(p, _)| *p == peer))
    }

    /// The networks that list both this host and `peer`, by name and
    /// digest: what this host offers it when they connect.
    // [spec:ars:req:network.agreement+1]
    pub fn offer(&self, peer: usize) -> Vec<(String, [u8; 32])> {
        self.networks
            .iter()
            .filter(|n| n.blocks.iter().any(|(p, _)| *p == peer))
            .map(|n| (n.name.clone(), n.digest))
            .collect()
    }

    /// Which of this host's networks, by index, `names` lists.
    pub fn carried(&self, names: &[String]) -> Vec<bool> {
        self.networks
            .iter()
            .map(|n| names.contains(&n.name))
            .collect()
    }

    // [spec:ars:req:network.carriage+1]
    pub fn route(&self, dst: Ipv4Addr) -> Route {
        for (i, network) in self.networks.iter().enumerate() {
            if !network.subnet.contains(dst) {
                continue;
            }
            if network.own.contains(dst) {
                return Route::Own { network: i };
            }
            return match network.blocks.iter().find(|(_, b)| b.contains(dst)) {
                Some((peer, _)) => Route::Peer {
                    network: i,
                    peer: *peer,
                },
                None => Route::Uncovered { network: i },
            };
        }
        Route::Outside
    }

    /// The source of an ICMP error answering a packet for `dst` on
    /// `network`: the first address of the block of the host that owns
    /// `dst`, or, for an address no block holds, of the first other host's
    /// block. Never a member's, and always routed to the device, so that
    /// the stack firewall's reverse-path and same-network checks pass it.
    // [spec:ars:req:network.failure]
    pub fn icmp_source(&self, network: usize, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        let blocks = &self.networks[network].blocks;
        blocks
            .iter()
            .find(|(_, b)| b.contains(dst))
            .or(blocks.first())
            .map(|(_, b)| b.base())
    }

    /// Whether `src` may send on `network` from this host.
    pub fn local_source(&self, network: usize, src: Ipv4Addr) -> bool {
        self.networks[network].own.contains(src)
    }

    /// The checks a datagram from `peer` passes before it reaches the
    /// device: an IPv4 packet to this host's block in a network, which
    /// `carried` (by network index) says the two hosts both carry, from
    /// the peer's block in that network.
    // [spec:ars:req:network.carriage+1]
    pub fn admit(&self, peer: usize, carried: &[bool], p: &[u8]) -> Result<(), Refused> {
        let (src, dst) = packet::whole(p).ok_or(Refused::NotIpv4)?;
        let network = self
            .networks
            .iter()
            .position(|n| n.own.contains(dst))
            .ok_or(Refused::DestinationOutsideBlock)?;
        if !carried.get(network).copied().unwrap_or(false) {
            return Err(Refused::NetworkNotCarried);
        }
        let sender = self.networks[network]
            .blocks
            .iter()
            .find(|(p, _)| *p == peer)
            .map(|(_, block)| block);
        match sender {
            Some(block) if block.contains(src) => Ok(()),
            Some(_) => Err(Refused::SourceOutsideBlock),
            None => Err(Refused::NetworkNotCarried),
        }
    }
}

#[cfg(test)]
mod tests;
