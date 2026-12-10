//! What a member's guest is told about the networks it joins, and which of
//! its link targets do not resolve yet, which holds its boot back.
//!
//! A target on this host resolves to the address its member holds here; one
//! on another host, to the address the directory last gave for it. Either
//! must lie in its host's block of the network, as the firewall requires
//! before it lets a link through.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};

use super::address::{Assignments, unit_address};
use super::file::Stack;
use super::member_address::check_member_address;
use super::members::MemberName;
use super::networks::RemoteMembers;
use crate::config::Config;
use crate::protocol::{HostsEntry, NetworkGuest};

/// Why a link target does not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// No member of that name on this host, or none in the directory.
    Unknown,
    /// Its address lies outside its host's block of the network.
    Outside(Ipv4Addr),
}

/// A link target that a unit waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingLink {
    pub network: String,
    pub target: MemberName,
    pub why: Unresolved,
}

impl fmt::Display for WaitingLink {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} on network {}", self.target, self.network)?;
        match self.why {
            Unresolved::Unknown => Ok(()),
            Unresolved::Outside(address) => write!(
                f,
                " (given {address}, outside {}'s block)",
                self.target.host
            ),
        }
    }
}

/// Where `target` is on `network`: a member on this host at the address
/// it holds here, or another host's at the address in `remote`.
// [spec:ars:req:network.guest]
pub fn resolve(
    config: &Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    network: &str,
    target: &MemberName,
) -> Result<Ipv4Addr, Unresolved> {
    let block = config
        .networks
        .get(network)
        .and_then(|definition| definition.block(&target.host))
        .ok_or(Unresolved::Unknown)?;
    let here = config.mesh.as_ref().map(|mesh| mesh.name.as_str());
    let address = if here == Some(target.host.as_str()) {
        assignments
            .members()
            .get(network, &target.member)
            .map(|held| held.address)
    } else {
        remote
            .get(network)
            .and_then(|members| members.get(target))
            .copied()
    }
    .ok_or(Unresolved::Unknown)?;
    check_member_address(block, address).map_err(|_| Unresolved::Outside(address))?;
    Ok(address)
}

/// The link targets of `unit`'s memberships that do not resolve, network
/// by network. A unit that joins no network waits for none.
// [spec:ars:req:network.guest]
pub fn waiting_links(
    config: &Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    stack: &Stack,
    unit: &str,
) -> Vec<WaitingLink> {
    let mut waiting = vec![];
    for joined in stack.memberships().filter(|j| j.unit == unit) {
        for target in joined.membership.links.keys() {
            if let Err(why) = resolve(config, assignments, remote, joined.network, target) {
                waiting.push(WaitingLink {
                    network: joined.network.to_string(),
                    target: target.clone(),
                    why,
                });
            }
        }
    }
    waiting
}

/// The journal's account of a wait, such as `fdb-3.arson-3 on network fdb
/// to resolve`.
pub fn describe(waiting: &[WaitingLink]) -> String {
    let targets: Vec<String> = waiting.iter().map(|w| w.to_string()).collect();
    format!(
        "{} to resolve",
        match targets.as_slice() {
            [one] => one.clone(),
            _ => targets.join(", "),
        }
    )
}

/// Each network `unit` joins as its guest takes it: the address its member
/// holds here, the network's subnet routed through the host's end of the
/// unit's tap with `mtu`, and the names it resolves there, its own member
/// name first and then its link targets. A name maps to the first address
/// given for it, so that a member name on two networks keeps the first.
/// Fails if a link target does not resolve, which the supervisor waits out
/// before it boots the unit.
// [spec:ars:req:network.guest]
pub fn unit_networks(
    config: &Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    stack: &Stack,
    unit: &str,
    mtu: u32,
) -> Result<Vec<NetworkGuest>> {
    let mut joined = stack.memberships().filter(|j| j.unit == unit).peekable();
    let Some(first) = joined.peek() else {
        return Ok(vec![]);
    };
    let host = &config
        .mesh
        .as_ref()
        .with_context(|| format!("{}: the host has no [mesh]", first.field()))?
        .name;
    let block = assignments
        .block(&stack.name, unit)
        .with_context(|| format!("{}:{unit} has no address; stack up assigns one", stack.name))?;
    let gateway = unit_address(config.stacks()?, block)?.link.host_ip;
    let mut taken = HashSet::new();
    let mut networks = vec![];
    for joined in joined {
        let (field, network) = (joined.field(), joined.network);
        let definition = config
            .networks
            .get(network)
            .with_context(|| format!("{field}: the host has no [networks.{network}]"))?;
        let own_block = definition
            .block(host)
            .with_context(|| format!("{field}: network {network} does not list this host"))?;
        let held = assignments
            .members()
            .get(network, joined.member())
            .filter(|held| held.stack == stack.name && held.unit == unit)
            .with_context(|| format!("{field}: no address on {network}; stack up assigns one"))?;
        check_member_address(own_block, held.address).with_context(|| field.clone())?;
        let own = MemberName {
            member: joined.member().to_string(),
            host: host.clone(),
        };
        let mut hosts = vec![];
        let mut add = |address: Ipv4Addr, name: &MemberName| {
            if taken.insert(name.to_string()) {
                hosts.push(HostsEntry {
                    address,
                    names: vec![name.to_string()],
                });
            }
        };
        add(held.address, &own);
        for target in joined.membership.links.keys().filter(|t| **t != own) {
            match resolve(config, assignments, remote, network, target) {
                Ok(address) => add(address, target),
                Err(why) => {
                    let waiting = WaitingLink {
                        network: network.to_string(),
                        target: target.clone(),
                        why,
                    };
                    bail!("{field}.links: {waiting} does not resolve");
                }
            }
        }
        networks.push(NetworkGuest {
            network: network.to_string(),
            address: held.address,
            subnet: definition.subnet.base(),
            prefix: definition.subnet.prefix(),
            gateway,
            mtu,
            hosts,
        });
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::testing::{DIGEST, network_host};

    fn stack(name: &str, units: &str) -> Stack {
        let text = units.replace("IMAGE", &format!("image = \"x@{DIGEST}\""));
        Stack::parse(
            &format!("name = \"{name}\"\n{text}"),
            Path::new("/srv/stack.toml"),
        )
        .unwrap()
    }

    /// The design's stacks on arson-1: fdb, member fdb.arson-1 linked to
    /// fdb-3.arson-3, and cicada, whose server links to both on fdb and to
    /// lone.arson-3 on spare.
    fn design() -> (Config, Vec<Stack>, Assignments) {
        let config = network_host("");
        let fdb = stack(
            "fdb",
            "[services.fdb]\nIMAGE\nnetworks.fdb = { address = \"10.77.0.1\", serve = [\"4500/tcp\"], links = { \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n",
        );
        let cicada = stack(
            "cicada",
            "[services.server]\nIMAGE\n\
             networks.fdb = { links = { \"fdb.arson-1\" = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n\
             networks.spare = { links = { \"lone.arson-3\" = [\"80/tcp\"] } }\n\
             [services.ui]\nIMAGE\n",
        );
        let mut assignments = Assignments::default();
        let subnet = config.stacks().unwrap().subnet;
        for stack in [&fdb, &cicada] {
            assignments.register(stack, subnet).unwrap();
            assignments
                .register_members(stack, &config.network_blocks())
                .unwrap();
        }
        (config, vec![fdb, cicada], assignments)
    }

    fn remote(entries: &[(&str, &str, [u8; 4])]) -> RemoteMembers {
        let mut remote = RemoteMembers::new();
        for (network, name, address) in entries {
            remote
                .entry(network.to_string())
                .or_default()
                .insert(name.parse().unwrap(), Ipv4Addr::from(*address));
        }
        remote
    }

    fn name(text: &str) -> MemberName {
        text.parse().unwrap()
    }

    // [spec:ars:req:network.guest/test]
    #[test]
    fn targets_resolve_from_assignments_or_the_directory() {
        let (config, _, assignments) = design();
        let directory = remote(&[
            ("fdb", "fdb-3.arson-3", [10, 77, 0, 33]),
            ("fdb", "rogue.arson-2", [10, 77, 0, 40]),
            ("fdb", "fdb.arson-1", [10, 77, 0, 9]),
        ]);
        let at = |network: &str, target: &str| {
            resolve(&config, &assignments, &directory, network, &name(target))
        };
        assert_eq!(at("fdb", "fdb.arson-1"), Ok(Ipv4Addr::new(10, 77, 0, 1)));
        assert_eq!(at("fdb", "server.arson-1"), Ok(Ipv4Addr::new(10, 77, 0, 2)));
        assert_eq!(at("fdb", "fdb-3.arson-3"), Ok(Ipv4Addr::new(10, 77, 0, 33)));
        assert_eq!(
            at("fdb", "rogue.arson-2"),
            Err(Unresolved::Outside(Ipv4Addr::new(10, 77, 0, 40))),
            "an address outside the announcing host's block is no address"
        );
        assert_eq!(at("fdb", "gone.arson-1"), Err(Unresolved::Unknown));
        assert_eq!(at("fdb", "fdb-9.arson-3"), Err(Unresolved::Unknown));
        assert_eq!(at("spare", "fdb.arson-1"), Err(Unresolved::Unknown));
        assert_eq!(
            at("fdb", "fdb.arson-9"),
            Err(Unresolved::Unknown),
            "a host the network does not list"
        );
        assert_eq!(at("nowhere", "fdb.arson-1"), Err(Unresolved::Unknown));
    }

    // [spec:ars:req:network.guest/test]
    #[test]
    fn a_unit_waits_for_every_unresolved_target() {
        let (config, stacks, assignments) = design();
        let cicada = &stacks[1];
        let empty = RemoteMembers::new();
        let waiting = waiting_links(&config, &assignments, &empty, cicada, "server");
        let names: Vec<String> = waiting.iter().map(|w| w.to_string()).collect();
        assert_eq!(
            names,
            [
                "fdb-3.arson-3 on network fdb",
                "lone.arson-3 on network spare"
            ]
        );
        assert_eq!(
            describe(&waiting),
            "fdb-3.arson-3 on network fdb, lone.arson-3 on network spare to resolve"
        );

        let misplaced = remote(&[
            ("fdb", "fdb-3.arson-3", [10, 77, 0, 33]),
            ("spare", "lone.arson-3", [10, 79, 0, 2]),
        ]);
        let waiting = waiting_links(&config, &assignments, &misplaced, cicada, "server");
        assert_eq!(
            describe(&waiting),
            "lone.arson-3 on network spare (given 10.79.0.2, outside arson-3's block) to resolve"
        );

        let announced = remote(&[
            ("fdb", "fdb-3.arson-3", [10, 77, 0, 33]),
            ("spare", "lone.arson-3", [10, 79, 0, 9]),
        ]);
        assert_eq!(
            waiting_links(&config, &assignments, &announced, cicada, "server"),
            []
        );
        assert_eq!(
            waiting_links(&config, &assignments, &empty, cicada, "ui"),
            [],
            "a unit that joins no network waits for nothing"
        );
    }

    // [spec:ars:req:network.guest/test]
    #[test]
    fn members_get_address_route_and_names_per_network() {
        let (config, stacks, assignments) = design();
        let cicada = &stacks[1];
        let directory = remote(&[
            ("fdb", "fdb-3.arson-3", [10, 77, 0, 33]),
            ("spare", "lone.arson-3", [10, 79, 0, 9]),
        ]);
        let networks =
            unit_networks(&config, &assignments, &directory, cicada, "server", 1414).unwrap();
        let gateway = unit_address(
            config.stacks().unwrap(),
            assignments.block("cicada", "server").unwrap(),
        )
        .unwrap()
        .link
        .host_ip;
        let entry = |address: [u8; 4], name: &str| HostsEntry {
            address: address.into(),
            names: vec![name.into()],
        };
        assert_eq!(
            networks,
            [
                NetworkGuest {
                    network: "fdb".into(),
                    address: Ipv4Addr::new(10, 77, 0, 2),
                    subnet: Ipv4Addr::new(10, 77, 0, 0),
                    prefix: 24,
                    gateway,
                    mtu: 1414,
                    hosts: vec![
                        entry([10, 77, 0, 2], "server.arson-1"),
                        entry([10, 77, 0, 33], "fdb-3.arson-3"),
                        entry([10, 77, 0, 1], "fdb.arson-1"),
                    ],
                },
                NetworkGuest {
                    network: "spare".into(),
                    address: Ipv4Addr::new(10, 79, 0, 1),
                    subnet: Ipv4Addr::new(10, 79, 0, 0),
                    prefix: 24,
                    gateway,
                    mtu: 1414,
                    // Its own name on fdb came first.
                    hosts: vec![entry([10, 79, 0, 9], "lone.arson-3")],
                },
            ]
        );
        assert_eq!(
            unit_networks(&config, &assignments, &directory, cicada, "ui", 1414).unwrap(),
            []
        );
    }

    // [spec:ars:req:network.guest/test]
    #[test]
    fn an_unresolved_target_fails_the_guest_networks() {
        let (config, stacks, assignments) = design();
        let fdb = &stacks[0];
        let e = unit_networks(
            &config,
            &assignments,
            &RemoteMembers::new(),
            fdb,
            "fdb",
            1414,
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "services.fdb.networks.fdb.links: fdb-3.arson-3 on network fdb does not resolve"
        );

        let mut moved = assignments.clone();
        moved.release("fdb");
        let directory = remote(&[("fdb", "fdb-3.arson-3", [10, 77, 0, 33])]);
        let e = unit_networks(&config, &moved, &directory, fdb, "fdb", 1414).unwrap_err();
        assert_eq!(
            e.to_string(),
            "fdb:fdb has no address; stack up assigns one"
        );
    }
}
