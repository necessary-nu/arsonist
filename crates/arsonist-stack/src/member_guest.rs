//! What a member's guest is told about the networks it joins, and which of
//! its link targets do not resolve yet, which holds its boot back.
//!
//! A target on this host resolves to the address its member holds here; one
//! on another host, to the address the directory last gave for it. Either
//! must lie in its host's block of the network, as the firewall requires
//! before it lets a link through. A name from the network's `names` table
//! resolves as the member it maps to, and only the host's configuration
//! maps it. A balanced name resolves to the address this host gives it, once
//! any member it lists resolves.
use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use arsonist_base::warn;
use arsonist_config::Config;
use arsonist_vm::protocol::{HostsEntry, NetworkGuest};

use super::address::{Assignments, Slot, unit_address};
use super::file::Stack;
use super::member_address::check_member_address;
use super::members::{LinkTarget, MemberName, Target};
use super::networks::RemoteMembers;

/// Why a link target does not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// No member of that name on this host, or none in the directory.
    Unknown,
    /// Its address lies outside its host's block of the network.
    Outside(Ipv4Addr),
    /// A name the network's `names` table does not hold.
    Unnamed,
    /// A balanced name that lists no member that resolves.
    NoneKnown,
    /// A balanced name that this host has given no address.
    NoAddress,
}

/// A link target that a unit waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingLink {
    pub network: String,
    /// As the stack file writes it.
    pub target: LinkTarget,
    /// The member it stands for: itself, or the one the network's `names`
    /// table maps it to; none for a balanced name, or one the table does
    /// not hold.
    pub member: Option<MemberName>,
    pub why: Unresolved,
}

impl fmt::Display for WaitingLink {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match (&self.target, &self.member) {
            (LinkTarget::Name(name), Some(member)) => write!(f, "{name} ({member})")?,
            (target, _) => write!(f, "{target}")?,
        }
        write!(f, " on network {}", self.network)?;
        match (&self.why, &self.member) {
            (Unresolved::Outside(address), Some(member)) => {
                write!(f, " (given {address}, outside {}'s block)", member.host)
            }
            (Unresolved::Unnamed, _) => f.write_str(" (not in its names table)"),
            (Unresolved::NoneKnown, _) => f.write_str(" (no member it lists is known yet)"),
            (Unresolved::NoAddress, _) => {
                f.write_str(" (no address on this host yet; stack network up assigns one)")
            }
            _ => Ok(()),
        }
    }
}

/// Where `target` is on `network`: a member on this host at the address
/// it holds here, or another host's at the address in `remote`.
// [spec:ars:req:network.guest+1]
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

/// What a link's `target` stands for on `network` and the address its unit
/// opens: a member's, as [`resolve`] finds it, or the one this host gives a
/// balanced name; or why it waits.
// [spec:ars:req:network.guest+1]
// [spec:ars:req:network.aliases]
// [spec:ars:req:network.balanced.address]
fn resolve_link<'a>(
    config: &'a Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    network: &str,
    target: &'a LinkTarget,
) -> Result<(Target<'a>, Ipv4Addr), Box<WaitingLink>> {
    let wait = |member: Option<&MemberName>, why| {
        Box::new(WaitingLink {
            network: network.to_string(),
            target: target.clone(),
            member: member.cloned(),
            why,
        })
    };
    let find = |member: &MemberName| resolve(config, assignments, remote, network, member);
    let stands_for = target
        .on_host(config, network)
        .ok_or_else(|| wait(None, Unresolved::Unnamed))?;
    let address = match stands_for {
        Target::Member(member) => find(member).map_err(|why| wait(Some(member), why))?,
        Target::Balanced { name, members } => {
            if !members.iter().any(|member| find(member).is_ok()) {
                return Err(wait(None, Unresolved::NoneKnown));
            }
            assignments
                .names()
                .get(network, name)
                .ok_or_else(|| wait(None, Unresolved::NoAddress))?
        }
    };
    Ok((stands_for, address))
}

/// The link targets of `unit`'s memberships that do not resolve, network
/// by network. A unit that joins no network waits for none.
// [spec:ars:req:network.guest+1]
// [spec:ars:req:network.aliases]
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
            if let Err(wait) = resolve_link(config, assignments, remote, joined.network, target) {
                waiting.push(*wait);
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
/// name first and then its link targets, each with the network's names
/// that map to it alone, or as the balanced name it is. A name maps to the first address given for it, so that
/// a member name on two networks keeps the first. A network's name that is
/// also one of the stack's units is left out with a warning, since a
/// registered stack is not checked again when the configuration changes:
/// the stack's own name for that unit comes first in `/etc/hosts`. Fails
/// if a link target does not resolve, which the supervisor waits out
/// before it boots the unit.
// [spec:ars:req:network.guest+1]
// [spec:ars:req:network.aliases]
// [spec:ars:req:network.balanced.address]
pub fn unit_networks(
    config: &Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    stack: &Stack,
    unit: &str,
    mtu: u32,
) -> Result<Vec<NetworkGuest>> {
    unit_networks_for_slot(config, assignments, remote, stack, unit, None, mtu)
}

// [spec:ars:req:network.guest+1]
// [spec:ars:req:network.aliases]
// [spec:ars:req:network.balanced.address]
// [spec:ars:req:stack.deploy.slots]
pub fn unit_networks_for_slot(
    config: &Config,
    assignments: &Assignments,
    remote: &RemoteMembers,
    stack: &Stack,
    unit: &str,
    slot: Option<Slot>,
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
        .slot_block(&stack.name, unit, slot)
        .with_context(|| format!("{}:{unit} has no address; stack up assigns one", stack.name))?;
    let gateway = unit_address(config.stacks()?, block)?.link.host_ip;
    let units: HashSet<&str> = stack.units().map(|(name, _, _)| name).collect();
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
        let own_addr = held.address_for(slot);
        check_member_address(own_block, own_addr).with_context(|| field.clone())?;
        let own = MemberName {
            member: joined.member().to_string(),
            host: host.clone(),
        };
        let mut hosts = vec![];
        let mut add = |address: Ipv4Addr, target: Target| {
            let mut names = vec![];
            let aliases: Vec<&str> = match target {
                Target::Member(member) => {
                    if !taken.insert(member.to_string()) {
                        return;
                    }
                    names.push(member.to_string());
                    definition.names_of(member).collect()
                }
                Target::Balanced { name, .. } => vec![name],
            };
            for name in aliases {
                if units.contains(name) {
                    warn!(
                        "{field}: network {network}'s name {name} is also a unit of stack {}, so it is left out of /etc/hosts",
                        stack.name
                    );
                } else if taken.insert(name.to_string()) {
                    names.push(name.to_string());
                }
            }
            if !names.is_empty() {
                hosts.push(HostsEntry { address, names });
            }
        };
        add(own_addr, Target::Member(&own));
        for target in joined.membership.links.keys() {
            match resolve_link(config, assignments, remote, network, target) {
                Ok((Target::Member(member), _)) if *member == own => {}
                Ok((target, address)) => add(address, target),
                Err(waiting) => bail!("{field}.links: {waiting} does not resolve"),
            }
        }
        networks.push(NetworkGuest {
            network: network.to_string(),
            address: own_addr,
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

    use anyhow::ensure;

    use super::*;
    use crate::testing::{DIGEST, network_host};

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

    // [spec:ars:req:network.guest+1/test]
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

    // [spec:ars:req:network.guest+1/test]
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

    // [spec:ars:req:network.guest+1/test]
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

    fn entry(address: [u8; 4], names: &[&str]) -> HostsEntry {
        HostsEntry {
            address: address.into(),
            names: names.iter().map(|n| n.to_string()).collect(),
        }
    }

    // [spec:ars:req:network.aliases/test]
    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn names_wait_resolve_and_reach_etc_hosts() {
        let (mut config, stacks, mut assignments) = design();
        let names = &mut config.networks["fdb"].names;
        names.insert("db".into(), "fdb.arson-1".parse().unwrap());
        // Also the name of the fdb stack's unit: a table that changed after
        // the stack registered, which stack up would refuse.
        names.insert("fdb".into(), "fdb.arson-1".parse().unwrap());
        names.insert("db3".into(), "fdb-3.arson-3".parse().unwrap());
        let app = stack(
            "app",
            "[services.client]\nIMAGE\nnetworks.fdb = { links = { db3 = [\"4500/tcp\"], db = [\"4500/tcp\"], \"fdb.arson-1\" = [\"4500/tcp\"] } }\n",
        );
        assignments
            .register(&app, config.stacks().unwrap().subnet)
            .unwrap();
        assignments
            .register_members(&app, &config.network_blocks())
            .unwrap();
        let waits = |config: &Config, directory: &RemoteMembers| {
            describe(&waiting_links(
                config,
                &assignments,
                directory,
                &app,
                "client",
            ))
        };

        // db is on this host; db3 waits for the directory as the member the
        // table maps it to, and an entry under any other name is not it.
        let elsewhere = remote(&[
            ("fdb", "db3.arson-3", [10, 77, 0, 40]),
            ("fdb", "fdb-3.arson-2", [10, 77, 0, 20]),
        ]);
        for directory in [RemoteMembers::new(), elsewhere] {
            assert_eq!(
                waits(&config, &directory),
                "db3 (fdb-3.arson-3) on network fdb to resolve"
            );
        }
        let misplaced = remote(&[("fdb", "fdb-3.arson-3", [10, 77, 0, 20])]);
        assert_eq!(
            waits(&config, &misplaced),
            "db3 (fdb-3.arson-3) on network fdb (given 10.77.0.20, outside arson-3's block) to resolve"
        );
        let directory = remote(&[("fdb", "fdb-3.arson-3", [10, 77, 0, 33])]);
        assert_eq!(
            waiting_links(&config, &assignments, &directory, &app, "client"),
            []
        );

        // Each target's line carries its member name and every name that
        // maps to it, and a target linked twice gets one line, in the order
        // of the links, which TOML sorts.
        let hosts = |stack: &Stack, unit: &str| {
            let networks =
                unit_networks(&config, &assignments, &directory, stack, unit, 1414).unwrap();
            networks[0].hosts.clone()
        };
        assert_eq!(
            hosts(&app, "client"),
            [
                entry([10, 77, 0, 3], &["client.arson-1"]),
                entry([10, 77, 0, 1], &["fdb.arson-1", "db", "fdb"]),
                entry([10, 77, 0, 33], &["fdb-3.arson-3", "db3"]),
            ]
        );
        // The member's own line carries its names, but not one that is also
        // the name of a unit of its stack, which its hostname line holds.
        assert_eq!(
            hosts(&stacks[0], "fdb"),
            [
                entry([10, 77, 0, 1], &["fdb.arson-1", "db"]),
                entry([10, 77, 0, 33], &["fdb-3.arson-3", "db3"]),
            ]
        );

        // The host's configuration dropped db3 since the stack registered.
        config.networks["fdb"].names.shift_remove("db3");
        assert_eq!(
            waits(&config, &directory),
            "db3 on network fdb (not in its names table) to resolve"
        );
        let e = unit_networks(&config, &assignments, &directory, &app, "client", 1414);
        assert_eq!(
            e.unwrap_err().to_string(),
            "services.client.networks.fdb.links: db3 on network fdb (not in its names table) does not resolve"
        );
    }

    // [spec:ars:req:network.guest+1/test]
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

    // [spec:ars:req:network.balanced.address/test]
    #[test]
    fn a_balanced_name_resolves_once_a_member_does() -> Result<()> {
        struct Told {
            nothing_known: Result<Vec<HostsEntry>, String>,
            unassigned: Result<Vec<HostsEntry>, String>,
            address_alone: Result<Vec<HostsEntry>, String>,
            resolved: Result<Vec<HostsEntry>, String>,
            beside_a_unit: Result<Vec<HostsEntry>, String>,
        }
        fn tell() -> Told {
            let config = network_host(
                "[networks.fdb.names]\nstore = [\"store.arson-2\", \"fdb-3.arson-3\"]\n",
            );
            let client = |member: &str| {
                format!(
                    "[services.client]\nIMAGE\nnetworks.fdb = {{ name = \"{member}\", links = {{ store = [\"80/tcp\"] }} }}\n"
                )
            };
            let app = stack("app", &client("app"));
            // Registered before the table held the name.
            let own = stack("own", &(client("own") + "[services.store]\nIMAGE\n"));
            let mut assignments = Assignments::default();
            for stack in [&app, &own] {
                let subnet = config.stacks().expect("[stacks]").subnet;
                assignments.register(stack, subnet).expect("a block");
                assignments
                    .register_members(stack, &config.network_blocks())
                    .expect("an address");
            }
            let told = |assignments: &Assignments, stack: &Stack, directory: &RemoteMembers| {
                match waiting_links(&config, assignments, directory, stack, "client").as_slice() {
                    [] => unit_networks(&config, assignments, directory, stack, "client", 1414)
                        .map(|mut networks| networks.remove(0).hosts)
                        .map_err(|e| format!("{e:#}")),
                    waiting => Err(describe(waiting)),
                }
            };
            let nobody = RemoteMembers::new();
            let known = remote(&[("fdb", "fdb-3.arson-3", [10, 77, 0, 33])]);
            let nothing_known = told(&assignments, &app, &nobody);
            let unassigned = told(&assignments, &app, &known);
            assignments.assign_names(&config, &[app.clone(), own.clone()]);
            Told {
                nothing_known,
                unassigned,
                address_alone: told(&assignments, &app, &nobody),
                resolved: told(&assignments, &app, &known),
                beside_a_unit: told(&assignments, &own, &known),
            }
        }
        fn check(
            Told {
                nothing_known,
                unassigned,
                address_alone,
                resolved,
                beside_a_unit,
            }: Told,
        ) -> Result<()> {
            let none = "store on network fdb (no member it lists is known yet) to resolve";
            ensure!(nothing_known == Err(none.into()), "{nothing_known:?}");
            ensure!(address_alone == Err(none.into()), "{address_alone:?}");
            let no_address = "store on network fdb (no address on this host yet; stack network up assigns one) to resolve";
            ensure!(unassigned == Err(no_address.into()), "{unassigned:?}");
            let app = entry([10, 77, 0, 1], &["app.arson-1"]);
            let store = entry([10, 77, 0, 14], &["store"]);
            ensure!(resolved == Ok(vec![app, store]), "{resolved:?}");
            // The stack's own unit keeps the name.
            let own = entry([10, 77, 0, 2], &["own.arson-1"]);
            ensure!(beside_a_unit == Ok(vec![own]), "{beside_a_unit:?}");
            Ok(())
        }
        check(tell())
    }
}
