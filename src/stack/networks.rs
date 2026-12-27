//! The host's stack networks in the stack table: which members this host
//! admits, where their link targets are, and the rules and routes that
//! confine them. A member's traffic on a network uses its network address
//! on its own tap; the mesh's devices carry networks between hosts:
//! `arsmesh0`, and `arswg0` for pairs of hosts kernel WireGuard carries,
//! which every rule treats alike. Traffic on a network passes only
//! between members' taps and the mesh, along a link at the source host and
//! to a served port at the target host, both checked when the two members
//! share this host.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::Result;

use super::StacksLock;
use super::address::{Assignments, Slot, TAP_PREFIX};
use super::file::Stack;
use super::host::{MESH_DEVICE, MESH_DEVICES};
use super::member_address::check_member_address;
use super::members::{MemberName, Target};
use super::name_address::NameAddresses;
use super::network::{UnitRules, address_of, guarded_devices, one_or_set, port_matches, quoted};
use super::port::PortProto;
use crate::cmd::Cmd;
use crate::config::Config;
use crate::net::Subnet;
use crate::warn;

/// One of the host's `[networks.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRules {
    pub name: String,
    pub subnet: Subnet,
    /// This host's block, if the network lists the host.
    pub block: Option<Subnet>,
    /// The addresses this host gives the network's balanced names.
    // [spec:ars:req:network.balanced.address]
    pub names: Vec<Ipv4Addr>,
}

/// A unit's membership of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRules {
    pub network: String,
    /// `<member>.<host>`, for messages.
    pub name: MemberName,
    /// Its stable primary member address (differs from `address` when overlap slot `b` is active).
    pub primary_address: Ipv4Addr,
    /// Its network address, which it sends from on its own tap.
    pub address: Ipv4Addr,
    pub serve: Vec<PortProto>,
    /// Its links whose targets resolve; the others get no rule.
    pub links: Vec<NetworkLink>,
}

/// The ports a member may open on one resolved link target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkLink {
    pub target: MemberName,
    /// The balanced name's address that the member must have opened to be
    /// sent to `target`. `None`: the link is to `target` itself.
    // [spec:ars:req:network.balanced.link]
    pub opened: Option<Ipv4Addr>,
    pub address: Ipv4Addr,
    /// The target's tap when it is a member on this host. `None`: it is on
    /// another host, reached through the mesh.
    pub tap: Option<String>,
    pub ports: Vec<PortProto>,
}

/// Other hosts' members, by network and member name, with the address
/// each was announced at: what the directory resolves. The firewall
/// checks every entry against the host's configuration again before using
/// it.
pub type RemoteMembers = BTreeMap<String, BTreeMap<MemberName, Ipv4Addr>>;

/// Where the directory leaves [`RemoteMembers`] for the firewall, in the
/// stacks' state directory.
pub const DIRECTORY_FILE: &str = "directory.json";

/// A member on this host that the firewall admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalMember {
    primary_address: Ipv4Addr,
    address: Ipv4Addr,
    tap: String,
}

/// This host's admitted members, by network and member part.
pub(super) type LocalMembers = BTreeMap<(String, String), LocalMember>;

/// The host's networks, whether or not they list it.
pub fn network_rules(config: &Config, names: &NameAddresses) -> Vec<NetworkRules> {
    let host = config.mesh.as_ref().map(|mesh| mesh.name.as_str());
    config
        .networks
        .iter()
        .map(|(name, definition)| NetworkRules {
            name: name.clone(),
            subnet: definition.subnet,
            block: host.and_then(|host| definition.block(host)),
            names: names.on(name).collect(),
        })
        .collect()
}

/// This host's members that the firewall admits: each registered
/// membership whose address its unit holds, inside this host's current
/// block of a network the host still defines. Any other membership is
/// left out with a warning, so that its traffic is dropped until `stack
/// up` assigns it an address again.
// [spec:ars:req:network.access]
pub(super) fn local_members(
    config: &Config,
    registered: &[Stack],
    assignments: &Assignments,
) -> Result<LocalMembers> {
    let stacks = config.stacks()?;
    let blocks = config.network_blocks();
    let mut found = LocalMembers::new();
    for stack in registered {
        for joined in stack.memberships() {
            let who = format!(
                "{}:{} on network {}",
                stack.name, joined.unit, joined.network
            );
            let Some(block) = blocks.get(joined.network) else {
                warn!("{who}: this host has no block in that network; its traffic is dropped");
                continue;
            };
            let held = assignments
                .members()
                .get(joined.network, joined.member())
                .filter(|held| held.stack == stack.name && held.unit == joined.unit);
            let Some(held) = held else {
                warn!("{who}: no address; run stack up again");
                continue;
            };
            let active_slot = assignments.active_slot(&stack.name, joined.unit);
            let active_addr = held.address_for(active_slot);
            if let Err(e) = check_member_address(*block, active_addr) {
                warn!("{who}: {e:#}; run stack up again");
                continue;
            }
            let (tap, _) = address_of(stacks, assignments, &stack.name, joined.unit)?;
            let key = (joined.network.to_string(), joined.member().to_string());
            found.insert(
                key,
                LocalMember {
                    primary_address: held.address,
                    address: active_addr,
                    tap,
                },
            );
        }
    }
    Ok(found)
}

/// Where a link target is, if known: a member on this host at its own
/// tap, never through the mesh, or another host's member through the
/// mesh, at an address the directory gave inside that host's block. A
/// target that resolves to neither gets no rule.
// [spec:ars:req:network.access]
// [spec:ars:req:network.same-host]
fn resolve(
    config: &Config,
    local: &LocalMembers,
    remote: &RemoteMembers,
    network: &str,
    target: &MemberName,
) -> Option<(Ipv4Addr, Option<String>)> {
    let host = &config.mesh.as_ref()?.name;
    if target.host == *host {
        let member = local.get(&(network.to_string(), target.member.clone()))?;
        return Some((member.address, Some(member.tap.clone())));
    }
    let address = *remote.get(network)?.get(target)?;
    let block = config.networks.get(network)?.block(&target.host);
    match block.map(|block| check_member_address(block, address)) {
        Some(Ok(())) => Some((address, None)),
        _ => {
            warn!(
                "network {network}: the directory places {target} at {address}, outside {}'s block; ignored",
                target.host
            );
            None
        }
    }
}

/// The memberships of `unit` that the firewall admits, with the links
/// whose targets resolve. A link written as one of the network's names
/// leads to the member the host's configuration maps it to; one to a
/// balanced name, to each member it lists that resolves, but only for
/// connections to the address `names` holds for it. No link leads to the
/// member itself.
// [spec:ars:req:network.access]
// [spec:ars:req:network.aliases]
// [spec:ars:req:network.balanced.link]
pub(super) fn member_rules(
    config: &Config,
    local: &LocalMembers,
    remote: &RemoteMembers,
    names: &NameAddresses,
    stack: &Stack,
    unit: &str,
) -> Vec<MemberRules> {
    let Some(mesh) = &config.mesh else {
        return vec![];
    };
    let mut members = vec![];
    for joined in stack.memberships().filter(|j| j.unit == unit) {
        let key = (joined.network.to_string(), joined.member().to_string());
        let Some(own) = local.get(&key) else {
            continue;
        };
        let name = MemberName {
            member: joined.member().to_string(),
            host: mesh.name.clone(),
        };
        let mut links = vec![];
        for (target, ports) in &joined.membership.links {
            let Some(target) = target.on_host(config, joined.network) else {
                continue;
            };
            let opened = match target {
                Target::Member(_) => None,
                Target::Balanced { name, .. } => match names.get(joined.network, name) {
                    Some(address) => Some(address),
                    None => continue,
                },
            };
            for target in target.members().iter().filter(|target| **target != name) {
                let Some((address, tap)) = resolve(config, local, remote, joined.network, target)
                else {
                    continue;
                };
                links.push(NetworkLink {
                    target: target.clone(),
                    opened,
                    address,
                    tap,
                    ports: ports.clone(),
                });
            }
        }
        members.push(MemberRules {
            network: joined.network.to_string(),
            name,
            primary_address: own.primary_address,
            address: own.address,
            serve: joined.membership.serve.clone(),
            links,
        });
    }
    members
}

/// Outbound-only memberships for an overlap unit's standby slot so it can
/// reach linked network services during staging without receiving new inbound
/// `serve` traffic.
// [spec:ars:req:stack.deploy.cutover]
pub(super) fn standby_member_rules(
    config: &Config,
    assignments: &Assignments,
    local: &LocalMembers,
    remote: &RemoteMembers,
    stack: &Stack,
    unit: &str,
    standby: Slot,
) -> Vec<MemberRules> {
    let Some(mesh) = &config.mesh else {
        return vec![];
    };
    let blocks = config.network_blocks();
    let mut members = vec![];
    for joined in stack.memberships().filter(|j| j.unit == unit) {
        let Some(block) = blocks.get(joined.network) else {
            continue;
        };
        let Some(held) = assignments
            .members()
            .get(joined.network, joined.member())
            .filter(|h| h.stack == stack.name && h.unit == unit)
        else {
            continue;
        };
        let addr = held.address_for(Some(standby));
        if check_member_address(*block, addr).is_err() {
            continue;
        }
        let name = MemberName {
            member: joined.member().to_string(),
            host: mesh.name.clone(),
        };
        let mut links = vec![];
        for (target, ports) in &joined.membership.links {
            let Some(target) = target.on_host(config, joined.network) else {
                continue;
            };
            let opened = match target {
                Target::Member(_) => None,
                Target::Balanced { name, .. } => {
                    match assignments.names().get(joined.network, name) {
                        Some(address) => Some(address),
                        None => continue,
                    }
                }
            };
            for target in target.members().iter().filter(|target| **target != name) {
                let Some((address, tap)) = resolve(config, local, remote, joined.network, target)
                else {
                    continue;
                };
                links.push(NetworkLink {
                    target: target.clone(),
                    opened,
                    address,
                    tap,
                    ports: ports.clone(),
                });
            }
        }
        members.push(MemberRules {
            network: joined.network.to_string(),
            name,
            primary_address: addr,
            address: addr,
            serve: vec![],
            links,
        });
    }
    members
}

/// What the directory last left for the firewall; nothing if it left
/// nothing.
// [spec:ars:req:network.access]
pub fn remote_members(lock: &StacksLock) -> Result<RemoteMembers> {
    let path = lock.dir().join(DIRECTORY_FILE);
    super::read_replaced(&path)
}

/// Replaces what [`remote_members`] reads, whole. The mesh writes it from
/// its directory.
// [spec:ars:req:network.directory]
pub fn save_remote_members(lock: &StacksLock, remote: &RemoteMembers) -> Result<()> {
    let json = serde_json::to_vec_pretty(remote)?;
    super::write_private_file(&lock.dir().join(DIRECTORY_FILE), &json)
}

pub(super) fn subnets(networks: &[NetworkRules]) -> Vec<String> {
    networks.iter().map(|n| n.subnet.to_string()).collect()
}

/// The mesh's devices, as one nft match.
pub(super) fn mesh_devices() -> String {
    one_or_set(&quoted(MESH_DEVICES))
}

fn blocks(networks: &[NetworkRules]) -> Vec<String> {
    networks
        .iter()
        .filter_map(|n| n.block)
        .map(|b| b.to_string())
        .collect()
}

/// Refuses a connection to a balanced name that no member was chosen for.
/// The mesh's own table does so first while the mesh runs; without the mesh
/// this one does.
// [spec:ars:req:network.balanced.choice+1]
fn no_member_rule(networks: &[NetworkRules]) -> String {
    let names: Vec<String> = networks
        .iter()
        .flat_map(|n| n.names.iter().map(Ipv4Addr::to_string))
        .collect();
    if names.is_empty() {
        return String::new();
    }
    format!(
        "    iifname \"{TAP_PREFIX}*\" ip daddr {} meta l4proto tcp ct state new reject with tcp reset\n",
        one_or_set(&names)
    )
}

/// Resets a TCP segment for one of this host's own addresses that no tap
/// leads to: its member's VM has ended, or it never had a member, so no
/// connection there is left to save. Dropped instead, the segment would
/// leave its sender retrying for minutes. Only the host's own block is
/// answered for: while the mesh restarts, other hosts' blocks lead nowhere
/// for a moment, and their members' connections live on. A balanced name's
/// address is no member's, and an open connection can meet it here, by a
/// segment outside its window, so [`no_member_rule`] and the mesh's table
/// answer for those.
// [spec:ars:req:network.failure.stopped]
fn stopped_member_rules(networks: &[NetworkRules]) -> String {
    let devices = one_or_set(&quoted(
        [format!("{TAP_PREFIX}*")]
            .into_iter()
            .chain(MESH_DEVICES.map(String::from)),
    ));
    let mut rules = String::new();
    for network in networks {
        let Some(block) = network.block else {
            continue;
        };
        let names: Vec<String> = network.names.iter().map(Ipv4Addr::to_string).collect();
        let spared = match names.as_slice() {
            [] => String::new(),
            names => format!(" ip daddr != {}", one_or_set(names)),
        };
        rules += &format!(
            "    iifname {devices} oifname != \"{TAP_PREFIX}*\" ip saddr {} ip daddr {block}{spared} meta l4proto tcp reject with tcp reset\n",
            network.subnet
        );
    }
    rules
}

/// Drops that hold for every packet, established or not, so that they
/// also cut connections an earlier table accepted. The mesh's devices
/// carry only network traffic between this host's members and other
/// hosts' blocks: never to or from a slot or sandbox run, the host, the
/// uplink or the host's own block, and only from sources routed to one of
/// them. So no peer can use this host as a router, over the carriage or
/// over WireGuard. Either device passes a source routed to the other, and
/// the forward chain's check that a packet for a tap came in where its
/// source routes back to spares them: the two hosts of a pair move between
/// them one at a time, and each device takes from a peer only sources in
/// its blocks (the carriage checks them, and WireGuard allows only them).
/// A network's addresses appear only on members' taps and the mesh's
/// devices, and only together with addresses of the same network. The
/// segments [`stopped_member_rules`] answers have passed the checks on what
/// the mesh's devices bring, so each reset goes back to a member.
// [spec:ars:req:network.isolation]
// [spec:ars:req:network.failure.stopped]
// [spec:ars:req:network.same-host]
// [spec:ars:req:network.wireguard]
pub(super) fn network_isolation_rules(networks: &[NetworkRules]) -> String {
    let mesh = mesh_devices();
    let mut rules = match blocks(networks).as_slice() {
        [] => format!("    iifname {mesh} drop\n    oifname {mesh} drop\n"),
        blocks => {
            let blocks = one_or_set(blocks);
            format!(
                r#"    iifname {mesh} fib saddr oifname != {mesh} drop
    iifname {mesh} ip saddr {blocks} drop
    iifname {mesh} ip daddr != {blocks} drop
{}    iifname {mesh} oifname != "{TAP_PREFIX}*" drop
    oifname {mesh} iifname != "{TAP_PREFIX}*" drop
    oifname {mesh} ip saddr != {blocks} drop
    oifname {mesh} ip daddr {blocks} drop
"#,
                stopped_member_rules(networks)
            )
        }
    };
    let subnets = subnets(networks);
    if subnets.is_empty() {
        return rules;
    }
    rules += &no_member_rule(networks);
    let all = one_or_set(&subnets);
    for (field, direction) in [
        ("saddr", "iifname"),
        ("saddr", "oifname"),
        ("daddr", "iifname"),
        ("daddr", "oifname"),
    ] {
        rules += &format!(
            "    ip {field} {all} {direction} != \"{TAP_PREFIX}*\" {direction} != {mesh} drop\n"
        );
    }
    for network in networks {
        let subnet = network.subnet;
        rules += &format!(
            "    ip saddr {subnet} ip daddr != {subnet} drop\n    ip daddr {subnet} ip saddr != {subnet} drop\n"
        );
    }
    rules
}

/// New connections on a network, after the isolation drops: from a
/// member's tap they must follow a link, and to a member's tap they must
/// reach a served port, so that both hold when the two members share this
/// host. Whatever else carries a network address, or crosses the mesh's
/// devices, is dropped.
// [spec:ars:req:network.access]
// [spec:ars:req:network.isolation]
pub(super) fn network_forward_rules(networks: &[NetworkRules]) -> String {
    let subnets = subnets(networks);
    if subnets.is_empty() {
        return String::new();
    }
    let all = one_or_set(&subnets);
    let mut rules = format!(
        r#"    iifname "{TAP_PREFIX}*" ip saddr {all} ct state new jump network_links
    oifname "{TAP_PREFIX}*" ip daddr {all} ct state new jump network_serve
    ip saddr {all} drop
    ip daddr {all} drop
"#
    );
    if !blocks(networks).is_empty() {
        let mesh = mesh_devices();
        rules += &format!("    iifname {mesh} drop\n    oifname {mesh} drop\n");
    }
    rules
}

/// The source host's half: each new connection from a member's tap and
/// network address must be one of its links, to the target's address and
/// port. One to a member on this host leaves by that member's tap and
/// returns to be checked against its served ports; one to another host's
/// member leaves by either of the mesh's devices, whose host checks those.
/// A link to a balanced name passes only what the member opened to the
/// name's address, and nothing opened to that address passes by a link to
/// one of the members it lists.
// [spec:ars:req:network.access]
// [spec:ars:req:network.same-host]
// [spec:ars:req:network.balanced.link]
fn network_link_rules(units: &[UnitRules]) -> String {
    let mut rules = String::new();
    for unit in units {
        for member in &unit.members {
            let (balanced, direct): (Vec<_>, Vec<_>) =
                member.links.iter().partition(|link| link.opened.is_some());
            let names: BTreeSet<String> = balanced
                .iter()
                .filter_map(|link| Some(link.opened?.to_string()))
                .collect();
            let end = balanced.len();
            for (i, link) in balanced.into_iter().chain(direct).enumerate() {
                if i == end && !names.is_empty() {
                    let names: Vec<String> = names.iter().cloned().collect();
                    rules += &format!(
                        "    iifname \"{}\" ct original ip daddr {} drop\n",
                        unit.tap,
                        one_or_set(&names)
                    );
                }
                let opened = match link.opened {
                    Some(address) => format!("ct original ip daddr {address} "),
                    None => String::new(),
                };
                let (leaves, verdict) = match &link.tap {
                    Some(tap) => (format!("\"{tap}\""), "return"),
                    None => (mesh_devices(), "accept"),
                };
                for ports in port_matches(link.ports.iter().copied()) {
                    rules += &format!(
                        "    iifname \"{}\" oifname {leaves} ip saddr {} {opened}ip daddr {} {ports} {verdict}\n",
                        unit.tap, member.address, link.address
                    );
                }
            }
        }
    }
    rules + "    drop\n"
}

/// The target host's half: each new connection to a member's network
/// address must be to one of its served ports, from an address of that
/// network arriving from the mesh's devices or another member's tap on
/// this host.
// [spec:ars:req:network.access]
fn network_serve_rules(networks: &[NetworkRules], units: &[UnitRules]) -> String {
    let mut rules = String::new();
    for unit in units {
        for member in unit.members.iter().filter(|m| !m.serve.is_empty()) {
            let Some(network) = networks.iter().find(|n| n.name == member.network) else {
                continue;
            };
            let peers = units
                .iter()
                .filter(|u| u.tap != unit.tap)
                .filter(|u| u.members.iter().any(|m| m.network == member.network))
                .map(|u| u.tap.as_str());
            let sources = quoted(MESH_DEVICES.into_iter().chain(peers));
            for ports in port_matches(member.serve.iter().copied()) {
                rules += &format!(
                    "    oifname \"{}\" ip daddr {} iifname {} ip saddr {} {ports} accept\n",
                    unit.tap,
                    member.address,
                    one_or_set(&sources),
                    network.subnet
                );
            }
        }
    }
    rules + "    drop\n"
}

/// The host is never a member of a network: nothing from the mesh's
/// devices, and nothing to or from a network address, reaches it, even as
/// a reply.
// [spec:ars:req:network.isolation]
// [spec:ars:req:network.wireguard]
pub(super) fn network_input_rules(networks: &[NetworkRules]) -> String {
    let mut rules = format!("    iifname {} drop\n", mesh_devices());
    let subnets = subnets(networks);
    if !subnets.is_empty() {
        let all = one_or_set(&subnets);
        rules += &format!("    ip saddr {all} drop\n    ip daddr {all} drop\n");
    }
    rules
}

/// Clamps the MSS of each TCP SYN and SYN-ACK into the mesh's devices to
/// its route's MTU, at mangle priority, so that a member's connection to
/// another host never relies on path MTU discovery alone.
pub(super) fn mesh_mss_chain(networks: &[NetworkRules]) -> String {
    if blocks(networks).is_empty() {
        return String::new();
    }
    format!(
        r#"  chain mesh_mss {{
    type filter hook forward priority mangle; policy accept;
    oifname {} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
  }}
"#,
        mesh_devices()
    )
}

/// The chains `network_links` and `network_serve`, which the forward
/// chain jumps to for new connections on a network.
// [spec:ars:req:network.access]
pub(super) fn network_chains(networks: &[NetworkRules], units: &[UnitRules]) -> String {
    if networks.is_empty() {
        return String::new();
    }
    format!(
        "  chain network_links {{\n{}  }}\n  chain network_serve {{\n{}  }}\n",
        network_link_rules(units),
        network_serve_rules(networks, units)
    )
}

/// Routes every admitted member whose tap exists to its tap, and
/// [`mesh_routes`] to the mesh's device.
// [spec:ars:req:network.same-host]
pub(super) fn sync_routes(config: &Config, units: &[UnitRules]) -> Result<()> {
    if units.iter().any(|u| !u.members.is_empty()) {
        let links = Cmd::new("ip").args(["-o", "link", "show"]).run()?.stdout;
        let up = guarded_devices(&links);
        for unit in units.iter().filter(|u| up.contains(&u.tap)) {
            route_members(&unit.tap, unit.members.iter().map(|m| m.address))?;
        }
    }
    mesh_routes_up(config)
}

/// Routes each of `addresses` to `tap`, so that a member on this host is
/// reached at its own tap, never through the mesh. The routes go with the
/// tap.
// [spec:ars:req:network.same-host]
fn route_members(tap: &str, addresses: impl IntoIterator<Item = Ipv4Addr>) -> Result<()> {
    for address in addresses {
        Cmd::new("ip")
            .args(["route", "replace", &format!("{address}/32"), "dev", tap])
            .run()?;
    }
    Ok(())
}

/// Routes the network addresses of `unit` of `stack` to its tap. The
/// supervisor calls it as soon as it brings the tap up, still under the
/// stacks lock, so that the unit is reachable on its networks from the
/// moment its tap exists. Memberships the firewall does not admit get no
/// route.
// [spec:ars:req:network.same-host]
pub fn member_routes_up(
    config: &Config,
    assignments: &Assignments,
    stack: &Stack,
    unit: &str,
    tap: &str,
) -> Result<()> {
    member_routes_up_for_slot(config, assignments, stack, unit, None, tap)
}

// [spec:ars:req:network.same-host]
// [spec:ars:req:stack.deploy.slots]
pub fn member_routes_up_for_slot(
    config: &Config,
    assignments: &Assignments,
    stack: &Stack,
    unit: &str,
    slot: Option<super::address::Slot>,
    tap: &str,
) -> Result<()> {
    if stack.memberships().all(|j| j.unit != unit) {
        return Ok(());
    }
    let blocks = config.network_blocks();
    let mut addresses = vec![];
    for j in stack.memberships().filter(|j| j.unit == unit) {
        let Some(block) = blocks.get(j.network) else {
            continue;
        };
        let Some(held) = assignments
            .members()
            .get(j.network, j.member())
            .filter(|h| h.stack == stack.name && h.unit == unit)
        else {
            continue;
        };
        let addr = held.address_for(slot);
        if super::member_address::check_member_address(*block, addr).is_ok() {
            addresses.push(addr);
        }
    }
    route_members(tap, addresses)
}

/// Every other host's block in each network that lists this host: what
/// the mesh's device carries.
// [spec:ars:req:network.same-host]
pub fn mesh_routes(config: &Config) -> Vec<Subnet> {
    let Some(mesh) = &config.mesh else {
        return vec![];
    };
    config
        .networks
        .values()
        .filter(|network| network.block(&mesh.name).is_some())
        .flat_map(|network| {
            network
                .hosts
                .iter()
                .filter(|(host, _)| **host != mesh.name)
                .map(|(_, block)| *block)
        })
        .collect()
}

/// The metric of the routes [`mesh_routes_up`] adds. A pair of hosts
/// that kernel WireGuard carries has its blocks routed to `arswg0` at
/// [`WIREGUARD_ROUTE_METRIC`] as well, which wins while it is there; taking
/// it away leaves this one in use at once, and reloading the firewall,
/// which calls [`mesh_routes_up`], never touches it.
// [spec:ars:req:network.wireguard]
pub const MESH_ROUTE_METRIC: u32 = 20;
pub const WIREGUARD_ROUTE_METRIC: u32 = 10;

/// Routes [`mesh_routes`] to the mesh's device, if it exists; the mesh
/// calls it once it has brought the device up, and `stack network up`
/// calls it too. This host's own block is never routed there.
// [spec:ars:req:network.same-host]
pub fn mesh_routes_up(config: &Config) -> Result<()> {
    let blocks = mesh_routes(config);
    if blocks.is_empty()
        || !Cmd::new("ip")
            .args(["link", "show", "dev", MESH_DEVICE])
            .succeeds()
    {
        return Ok(());
    }
    let metric = MESH_ROUTE_METRIC.to_string();
    for block in blocks {
        Cmd::new("ip")
            .args(["route", "replace", &block.to_string(), "dev", MESH_DEVICE])
            .args(["metric", &metric])
            .run()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;
    use crate::net::DeniedDestinations;
    use crate::stack::address::unit_address;
    use crate::stack::config::Stacks;
    use crate::stack::network::{stack_ruleset, unit_rules};
    use crate::stack::testing::{DIGEST, Rng, chain, cicada, network_host};
    use anyhow::ensure;

    /// A stacks host with no mesh or networks.
    fn plain_host() -> Config {
        let text = format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\n");
        Config::parse(&text, Path::new("c.toml"), 16).unwrap()
    }

    fn host() -> Stacks {
        plain_host().stacks.unwrap()
    }

    fn parse(text: &str) -> Stack {
        Stack::parse(text, Path::new("/srv/s/stack.toml")).unwrap()
    }

    fn chain_owned(rules: &str, name: &str) -> Vec<String> {
        chain(rules, name).into_iter().map(String::from).collect()
    }

    /// `units`, each a table header and its fields, as stack `name`.
    fn members_stack(name: &str, units: &str) -> Stack {
        parse(&format!(
            "name = \"{name}\"\n{}",
            units.replace("IMAGE", &format!("image = \"x@{DIGEST}\""))
        ))
    }

    /// Registers `stacks` on `config`'s host in order, as `stack up` would,
    /// with their members' addresses.
    fn register_members(config: &Config, stacks: &[Stack]) -> Assignments {
        let mut assignments = Assignments::default();
        for stack in stacks {
            let subnet = config.stacks().unwrap().subnet;
            assignments.register(stack, subnet).unwrap();
            assignments
                .register_members(stack, &config.network_blocks())
                .unwrap();
        }
        assignments
    }

    fn network_ruleset(config: &Config, units: &[UnitRules]) -> String {
        balanced_ruleset(config, units, &NameAddresses::default())
    }

    fn balanced_ruleset(config: &Config, units: &[UnitRules], names: &NameAddresses) -> String {
        let uplink_networks = ["144.76.103.128/26".parse().unwrap()];
        let subnet = config.stacks().unwrap().subnet;
        let networks = network_rules(config, names);
        stack_ruleset(subnet, "vmbr0", &uplink_networks, &networks, units, None)
    }

    fn remote(entries: &[(&str, &str, &str)]) -> RemoteMembers {
        let mut remote = RemoteMembers::new();
        for (network, name, address) in entries {
            remote
                .entry(network.to_string())
                .or_default()
                .insert(name.parse().unwrap(), address.parse().unwrap());
        }
        remote
    }

    /// The design's two stacks on arson-1: fdb serves 4500/tcp and links to
    /// fdb-3.arson-3, and cicada's server links to both.
    fn design_networks() -> Vec<Stack> {
        let fdb = members_stack(
            "fdb",
            "[services.fdb]\nIMAGE\nnetworks.fdb = { serve = [\"4500/tcp\"], links = { \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n",
        );
        let cicada = members_stack(
            "cicada",
            "[services.server]\nIMAGE\nnetworks.fdb = { links = { \"fdb.arson-1\" = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n",
        );
        vec![fdb, cicada]
    }

    /// The reset for a segment to an address of `block` no tap leads to.
    fn missing_member(subnet: &str, block: &str, spared: &str) -> String {
        format!(
            r#"iifname {{ "arsvc*", "arsmesh0", "arswg0" }} oifname != "arsvc*" ip saddr {subnet} ip daddr {block}{spared} meta l4proto tcp reject with tcp reset"#
        )
    }

    // [spec:ars:req:network.failure.stopped/test]
    #[test]
    fn missing_members_are_answered_for_after_the_checks() -> Result<()> {
        struct Answers {
            resets: Vec<String>,
            /// The rules before the first reset, and the one after the last.
            before: Vec<String>,
            after: String,
            in_no_network: String,
        }
        fn load() -> Answers {
            let config =
                network_host("[networks.fdb.names]\ndb = [\"fdb.arson-1\", \"fdb-2.arson-2\"]\n");
            let stacks = [members_stack(
                "cicada",
                "[services.server]\nIMAGE\nnetworks.fdb = { links = { db = [\"4500/tcp\"] } }\n",
            )];
            let mut assignments = register_members(&config, &stacks);
            assignments.assign_names(&config, &stacks);
            let rules = balanced_ruleset(&config, &[], assignments.names());
            let forward = chain_owned(&rules, "forward");
            let answers = |rule: &String| rule.ends_with("reset") && !rule.contains("ct state");
            let first = forward.iter().position(answers).expect("a reset");
            let resets: Vec<String> = forward.iter().filter(|r| answers(r)).cloned().collect();

            let mut far = network_host("");
            far.networks.retain(|name, _| name == "far");
            Answers {
                before: forward[..first].to_vec(),
                after: forward[first + resets.len()].clone(),
                resets,
                in_no_network: network_ruleset(&far, &[]),
            }
        }
        fn check(
            Answers {
                resets,
                before,
                after,
                in_no_network,
            }: Answers,
        ) -> Result<()> {
            ensure!(
                resets
                    == [
                        missing_member("10.77.0.0/24", "10.77.0.0/28", " ip daddr != 10.77.0.14"),
                        missing_member("10.79.0.0/24", "10.79.0.0/29", ""),
                    ],
                "only for the host's own blocks, and no balanced name: {resets:#?}"
            );
            for checked in ["fib saddr oifname !=", "} ip saddr {", "} ip daddr != {"] {
                ensure!(
                    before.iter().any(|r| r.contains(checked)),
                    "{checked} comes first: {before:#?}"
                );
            }
            ensure!(
                before.iter().all(|r| r.ends_with(" drop")),
                "before any accept: {before:#?}"
            );
            ensure!(
                after == r#"iifname { "arsmesh0", "arswg0" } oifname != "arsvc*" drop"#,
                "before what would drop it: {after}"
            );
            ensure!(!in_no_network.contains("reject"), "{in_no_network}");
            Ok(())
        }
        check(load())
    }

    // [spec:ars:req:network.access/test]
    // [spec:ars:req:network.isolation/test]
    // [spec:ars:req:network.same-host/test]
    #[test]
    fn the_design_networks_get_the_designed_rules() {
        let config = network_host("");
        let stacks = design_networks();
        let assignments = register_members(&config, &stacks);
        let directory = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")]);
        let units = unit_rules(&config, &stacks, &assignments, &directory).unwrap();
        let rules = network_ruleset(&config, &units);

        assert_eq!(
            chain(&rules, "sources"),
            [
                r#"iifname "arsvc*" fib saddr . iif oif missing drop"#,
                r#"iifname "arsvc*" ip saddr != { 10.78.0.0/24, 10.77.0.0/24, 10.79.0.0/24 } ip saddr & 0.0.0.3 != 0.0.0.2 drop"#,
                r#"iifname "arsvc*" iifname . ip saddr != { "arsvc0" . 172.31.0.2, "arsvc0" . 10.77.0.1, "arsvc1" . 172.31.0.6, "arsvc1" . 10.77.0.2 } drop"#,
            ]
        );
        // fdb's link leaves by the mesh; the server's link to fdb, on this
        // host, leaves by fdb's tap and returns for fdb's served ports.
        assert_eq!(
            chain(&rules, "network_links"),
            [
                r#"iifname "arsvc0" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.1 ip daddr 10.77.0.33 tcp dport 4500 accept"#,
                r#"iifname "arsvc1" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.2 ip daddr 10.77.0.33 tcp dport 4500 accept"#,
                r#"iifname "arsvc1" oifname "arsvc0" ip saddr 10.77.0.2 ip daddr 10.77.0.1 tcp dport 4500 return"#,
                "drop",
            ]
        );
        assert_eq!(
            chain(&rules, "network_serve"),
            [
                r#"oifname "arsvc0" ip daddr 10.77.0.1 iifname { "arsmesh0", "arswg0", "arsvc1" } ip saddr 10.77.0.0/24 tcp dport 4500 accept"#,
                "drop",
            ]
        );
        assert!(rules.contains("chain mesh_mss {\n    type filter hook forward priority mangle;"));
        assert_eq!(
            chain(&rules, "mesh_mss"),
            [
                r#"oifname { "arsmesh0", "arswg0" } tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"#
            ]
        );

        // Networks in the order the configuration's tables sort in.
        let all = "{ 10.78.0.0/24, 10.77.0.0/24, 10.79.0.0/24 }";
        let blocks = "{ 10.77.0.0/28, 10.79.0.0/29 }";
        let denied =
            DeniedDestinations::new(host().subnet, &["144.76.103.128/26".parse().unwrap()]);
        let mut forward = vec![
            r#"ip saddr 172.31.0.0/24 iifname != "arsvc*" drop"#.to_string(),
            r#"ip daddr 172.31.0.0/24 oifname != "arsvc*" drop"#.into(),
            r#"oifname "arsvc*" iifname != { "arsmesh0", "arswg0" } fib saddr . iif oif missing drop"#
                .into(),
            r#"iifname { "arsmesh0", "arswg0" } fib saddr oifname != { "arsmesh0", "arswg0" } drop"#
                .into(),
            format!(r#"iifname {{ "arsmesh0", "arswg0" }} ip saddr {blocks} drop"#),
            format!(r#"iifname {{ "arsmesh0", "arswg0" }} ip daddr != {blocks} drop"#),
            missing_member("10.77.0.0/24", "10.77.0.0/28", ""),
            missing_member("10.79.0.0/24", "10.79.0.0/29", ""),
            r#"iifname { "arsmesh0", "arswg0" } oifname != "arsvc*" drop"#.into(),
            r#"oifname { "arsmesh0", "arswg0" } iifname != "arsvc*" drop"#.into(),
            format!(r#"oifname {{ "arsmesh0", "arswg0" }} ip saddr != {blocks} drop"#),
            format!(r#"oifname {{ "arsmesh0", "arswg0" }} ip daddr {blocks} drop"#),
            format!(
                r#"ip saddr {all} iifname != "arsvc*" iifname != {{ "arsmesh0", "arswg0" }} drop"#
            ),
            format!(
                r#"ip saddr {all} oifname != "arsvc*" oifname != {{ "arsmesh0", "arswg0" }} drop"#
            ),
            format!(
                r#"ip daddr {all} iifname != "arsvc*" iifname != {{ "arsmesh0", "arswg0" }} drop"#
            ),
            format!(
                r#"ip daddr {all} oifname != "arsvc*" oifname != {{ "arsmesh0", "arswg0" }} drop"#
            ),
        ];
        for subnet in ["10.78.0.0/24", "10.77.0.0/24", "10.79.0.0/24"] {
            forward.push(format!("ip saddr {subnet} ip daddr != {subnet} drop"));
            forward.push(format!("ip daddr {subnet} ip saddr != {subnet} drop"));
        }
        forward.extend([
            r#"iifname "arsvc*" ct state established,related accept"#.to_string(),
            r#"oifname "arsvc*" ct state established,related accept"#.into(),
            format!(r#"iifname "arsvc*" ip saddr {all} ct state new jump network_links"#),
            format!(r#"oifname "arsvc*" ip daddr {all} ct state new jump network_serve"#),
            format!("ip saddr {all} drop"),
            format!("ip daddr {all} drop"),
            r#"iifname { "arsmesh0", "arswg0" } drop"#.into(),
            r#"oifname { "arsmesh0", "arswg0" } drop"#.into(),
            format!(r#"iifname "arsvc*" ip daddr {{ {} }} drop"#, denied.special),
            format!(r#"iifname "arsvc*" ip daddr {{ {} }} drop"#, denied.private),
            r#"iifname "arsvc*" drop"#.into(),
            r#"oifname "arsvc*" drop"#.into(),
        ]);
        assert_eq!(chain(&rules, "forward"), forward);
        assert_eq!(
            chain(&rules, "input"),
            [
                r#"iifname { "arsmesh0", "arswg0" } drop"#.to_string(),
                format!("ip saddr {all} drop"),
                format!("ip daddr {all} drop"),
                r#"iifname "arsvc*" ct state established,related accept"#.into(),
                r#"iifname "arsvc*" drop"#.into(),
            ]
        );

        // The mesh carries the other hosts' blocks of the networks that list
        // this host, and never this host's own.
        let routes: Vec<String> = mesh_routes(&config).iter().map(|b| b.to_string()).collect();
        assert_eq!(routes, ["10.77.0.16/28", "10.77.0.32/28", "10.79.0.8/29"]);
        assert!(mesh_routes(&plain_host()).is_empty());
        let names: Vec<(String, String, Option<String>)> =
            network_rules(&config, &NameAddresses::default())
                .into_iter()
                .map(|n| (n.name, n.subnet.to_string(), n.block.map(|b| b.to_string())))
                .collect();
        assert_eq!(
            names,
            [
                ("far".into(), "10.78.0.0/24".into(), None),
                (
                    "fdb".into(),
                    "10.77.0.0/24".into(),
                    Some("10.77.0.0/28".into())
                ),
                (
                    "spare".into(),
                    "10.79.0.0/24".into(),
                    Some("10.79.0.0/29".into())
                ),
            ]
        );
    }

    // [spec:ars:req:network.isolation/test]
    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn wireguard_peers_cannot_route_through_this_host() {
        let config = network_host("");
        let stacks = design_networks();
        let assignments = register_members(&config, &stacks);
        let directory = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")]);
        let units = unit_rules(&config, &stacks, &assignments, &directory).unwrap();
        let rules = network_ruleset(&config, &units);
        let forward = chain(&rules, "forward");
        let first_accept = forward.iter().position(|r| r.ends_with(" accept")).unwrap();
        let from_wg = |rule: &str| {
            let at = forward.iter().position(|r| *r == rule);
            assert!(
                at.is_some_and(|at| at < first_accept),
                "{rule} before any accept"
            );
            assert!(rule.contains(r#""arswg0""#));
        };
        // Whatever arrives on arswg0 goes only to a member's tap, at an
        // address in this host's own blocks, from a source outside them
        // that is routed to the mesh, as on arsmesh0.
        let blocks = "{ 10.77.0.0/28, 10.79.0.0/29 }";
        from_wg(r#"iifname { "arsmesh0", "arswg0" } oifname != "arsvc*" drop"#);
        from_wg(&format!(
            r#"iifname {{ "arsmesh0", "arswg0" }} ip daddr != {blocks} drop"#
        ));
        from_wg(
            r#"iifname { "arsmesh0", "arswg0" } fib saddr oifname != { "arsmesh0", "arswg0" } drop"#,
        );
        from_wg(&format!(
            r#"iifname {{ "arsmesh0", "arswg0" }} ip saddr {blocks} drop"#
        ));
        // Nor does it reach the host, even as a reply.
        assert_eq!(
            chain(&rules, "input")[0],
            r#"iifname { "arsmesh0", "arswg0" } drop"#
        );
        // New connections from it reach only served ports, as from arsmesh0.
        let serve = chain(&rules, "network_serve");
        assert!(
            serve[..serve.len() - 1]
                .iter()
                .all(|r| r.contains(r#""arswg0""#))
        );
    }

    // [spec:ars:req:network.isolation/test]
    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn either_mesh_device_takes_sources_routed_to_either() {
        let config = network_host("");
        let stacks = design_networks();
        let assignments = register_members(&config, &stacks);
        let units = unit_rules(&config, &stacks, &assignments, &RemoteMembers::new()).unwrap();
        let rules = network_ruleset(&config, &units);
        let forward = chain(&rules, "forward");
        let first_accept = forward.iter().position(|r| r.ends_with(" accept")).unwrap();
        // A pair of hosts moves between the carriage and WireGuard one host
        // at a time, so a peer's packet may arrive on the device that is not
        // this host's best route back to it. The check that a packet for a
        // tap came in where its source routes back to spares the mesh's
        // devices, and theirs asks only that the source be routed to one.
        let mesh = mesh_devices();
        assert_eq!(mesh, r#"{ "arsmesh0", "arswg0" }"#);
        let drops = &forward[..first_accept];
        let tied: Vec<_> = drops
            .iter()
            .filter(|r| r.contains(" fib saddr . iif "))
            .collect();
        assert_eq!(tied.len(), 1, "{forward:?}");
        assert_eq!(devices_after(tied[0], "iifname !="), mesh);
        let from_mesh = format!("iifname {mesh} ");
        let checks: Vec<_> = drops
            .iter()
            .filter(|r| r.starts_with(&from_mesh) && r.contains(" fib "))
            .collect();
        assert_eq!(checks.len(), 1, "{forward:?}");
        assert_eq!(devices_after(checks[0], "fib saddr oifname !="), mesh);
        assert!(checks[0].ends_with(" drop"));
    }

    // [spec:ars:req:network.isolation/test]
    #[test]
    fn hosts_in_no_network_drop_all_mesh_traffic() {
        let mut config = network_host("");
        config.networks.retain(|name, _| name == "far");
        let stacks = [parse(&cicada())];
        let assignments = register_members(&config, &stacks);
        let units = unit_rules(&config, &stacks, &assignments, &RemoteMembers::new()).unwrap();
        let rules = network_ruleset(&config, &units);
        let forward = chain(&rules, "forward");
        assert_eq!(
            forward[3..5],
            [
                r#"iifname { "arsmesh0", "arswg0" } drop"#,
                r#"oifname { "arsmesh0", "arswg0" } drop"#
            ]
        );
        assert!(!rules.contains("mesh_mss"));
        assert!(forward.contains(
            &r#"ip daddr 10.78.0.0/24 iifname != "arsvc*" iifname != { "arsmesh0", "arswg0" } drop"#
        ));
        assert!(forward.contains(&"ip saddr 10.78.0.0/24 drop"));
        assert_eq!(chain(&rules, "network_links"), ["drop"]);
        assert_eq!(chain(&rules, "network_serve"), ["drop"]);
        assert!(mesh_routes(&config).is_empty());
    }

    // [spec:ars:req:network.access/test]
    // [spec:ars:req:network.isolation/test]
    #[test]
    fn members_without_valid_addresses_get_no_rules() {
        let config = network_host("");
        let stacks = design_networks();
        let assignments = register_members(&config, &stacks);
        let directory = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")]);
        let rules = |config: &Config, assignments: &Assignments| {
            let units = unit_rules(config, &stacks, assignments, &directory).unwrap();
            network_ruleset(config, &units)
        };
        let fdb_gone = |rules: &str| {
            !chain(rules, "sources")
                .iter()
                .any(|r| r.contains("10.77.0.1,"))
                && chain(rules, "network_serve") == ["drop"]
                && chain(rules, "network_links")
                    == [
                        r#"iifname "arsvc1" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.2 ip daddr 10.77.0.33 tcp dport 4500 accept"#,
                        "drop",
                    ]
        };
        assert!(!fdb_gone(&rules(&config, &assignments)));

        // The host's block moved, and fdb has not been registered again:
        // both members are outside it, so neither has any rule.
        let mut moved = network_host("");
        moved.networks["fdb"]
            .hosts
            .insert("arson-1".into(), "10.77.0.64/28".parse().unwrap());
        moved.networks["fdb"].hosts.shift_remove("arson-2");
        let moved_rules = rules(&moved, &assignments);
        assert_eq!(chain(&moved_rules, "network_links"), ["drop"]);
        assert!(!moved_rules.contains("10.77.0.1 "), "{moved_rules}");

        // The address recorded for fdb belongs to another unit.
        let mut json = serde_json::to_value(&assignments).unwrap();
        json["members"]["fdb"]["fdb"]["unit"] = "other".into();
        let stolen: Assignments = serde_json::from_value(json).unwrap();
        assert!(fdb_gone(&rules(&config, &stolen)));

        // A network missing from the host's configuration.
        let mut dropped = network_host("");
        dropped.networks.shift_remove("fdb");
        let dropped_rules = rules(&dropped, &assignments);
        assert!(!dropped_rules.contains("10.77.0."), "{dropped_rules}");
    }

    // [spec:ars:req:network.access/test]
    // [spec:ars:req:network.same-host/test]
    #[test]
    fn link_targets_resolve_only_where_they_can_be() {
        let config = network_host("");
        let stacks = design_networks();
        let assignments = register_members(&config, &stacks);
        let links = |directory: &RemoteMembers| -> Vec<String> {
            let units = unit_rules(&config, &stacks, &assignments, directory).unwrap();
            chain_owned(&network_ruleset(&config, &units), "network_links")
        };
        let to = |address: &str| format!("ip daddr {address} ");
        // Unannounced, the remote target gets no rule; the local one needs
        // no directory.
        let none = links(&RemoteMembers::new());
        assert_eq!(none.len(), 2, "{none:?}");
        assert!(none[0].contains(r#"oifname "arsvc0" ip saddr 10.77.0.2 ip daddr 10.77.0.1 "#));
        for (name, address) in [
            ("fdb-3.arson-3", "10.77.0.32"), // the block's first address
            ("fdb-3.arson-3", "10.77.0.47"), // its last
            ("fdb-3.arson-3", "10.77.0.20"), // arson-2's block
            ("fdb-3.arson-3", "10.77.0.5"),  // this host's block
            ("fdb-3.arson-3", "10.77.1.33"), // outside the network
        ] {
            let found = links(&remote(&[("fdb", name, address)]));
            assert!(!found.iter().any(|r| r.contains(&to(address))), "{address}");
        }
        // A directory entry for one of this host's own names, or in another
        // network, is never used.
        let found = links(&remote(&[
            ("fdb", "fdb.arson-1", "10.77.0.6"),
            ("spare", "fdb-3.arson-3", "10.79.0.9"),
        ]));
        assert_eq!(found, none);
        let found = links(&remote(&[("fdb", "fdb-3.arson-3", "10.77.0.46")]));
        assert_eq!(found.len(), 4);
        assert!(
            found
                .iter()
                .filter(|r| r.contains(&to("10.77.0.46")))
                .all(|r| {
                    r.contains(r#"oifname { "arsmesh0", "arswg0" }"#) && r.ends_with(" accept")
                })
        );
    }

    // [spec:ars:req:network.balanced.link/test]
    // [spec:ars:req:network.balanced.choice+1/test]
    #[test]
    fn balanced_links_open_only_the_names_address() -> Result<()> {
        struct Rules {
            links: Vec<String>,
            answers: Vec<String>,
            unassigned: Vec<String>,
        }
        fn load() -> Rules {
            let load = || -> Result<Rules> {
                let config = network_host(
                    "[networks.fdb.names]\ndb = [\"fdb.arson-1\", \"fdb-2.arson-2\", \"fdb-3.arson-3\"]\n",
                );
                // The first is itself on the list; the second also links to one
                // of the listed members by its own name.
                let stacks = [
                    members_stack(
                        "fdb",
                        "[services.fdb]\nIMAGE\nnetworks.fdb = { serve = [\"4500/tcp\"], links = { db = [\"4500/tcp\"] } }\n",
                    ),
                    members_stack(
                        "cicada",
                        "[services.server]\nIMAGE\nnetworks.fdb = { links = { db = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"9000/tcp\"] } }\n",
                    ),
                ];
                // fdb-2.arson-2 is not known here.
                let directory = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")]);
                let mut assignments = register_members(&config, &stacks);
                let links = |assignments: &Assignments| -> Result<(Vec<String>, String)> {
                    let units = unit_rules(&config, &stacks, assignments, &directory)?;
                    let rules = balanced_ruleset(&config, &units, assignments.names());
                    Ok((chain_owned(&rules, "network_links"), rules))
                };
                let (unassigned, _) = links(&assignments)?;
                assignments.assign_names(&config, &stacks);
                let (links, rules) = links(&assignments)?;
                Ok(Rules {
                    links,
                    answers: chain_owned(&rules, "forward")
                        .into_iter()
                        .filter(|rule| rule.contains("10.77.0.14"))
                        .collect(),
                    unassigned,
                })
            };
            load().expect("the set-up")
        }
        fn check(
            Rules {
                links,
                answers,
                unassigned,
            }: Rules,
        ) -> Result<()> {
            let direct = r#"iifname "arsvc1" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.2 ip daddr 10.77.0.33 tcp dport 9000 accept"#;
            ensure!(
                links
                    == [
                        r#"iifname "arsvc0" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.1 ct original ip daddr 10.77.0.14 ip daddr 10.77.0.33 tcp dport 4500 accept"#,
                        r#"iifname "arsvc1" oifname "arsvc0" ip saddr 10.77.0.2 ct original ip daddr 10.77.0.14 ip daddr 10.77.0.1 tcp dport 4500 return"#,
                        r#"iifname "arsvc1" oifname { "arsmesh0", "arswg0" } ip saddr 10.77.0.2 ct original ip daddr 10.77.0.14 ip daddr 10.77.0.33 tcp dport 4500 accept"#,
                        r#"iifname "arsvc1" ct original ip daddr 10.77.0.14 drop"#,
                        direct,
                        "drop",
                    ],
                "{links:#?}"
            );
            ensure!(
                answers
                    == [
                        missing_member("10.77.0.0/24", "10.77.0.0/28", " ip daddr != 10.77.0.14"),
                        r#"iifname "arsvc*" ip daddr 10.77.0.14 meta l4proto tcp ct state new reject with tcp reset"#.into(),
                    ],
                "{answers:#?}"
            );
            ensure!(unassigned == [direct, "drop"], "{unassigned:#?}");
            Ok(())
        }
        check(load())
    }

    // [spec:ars:req:network.aliases/test]
    // [spec:ars:req:network.access/test]
    // [spec:ars:req:network.same-host/test]
    #[test]
    fn links_by_name_get_their_members_rules() {
        let mut config = network_host("");
        let names = &mut config.networks["fdb"].names;
        names.insert("db".into(), "fdb.arson-1".parse().unwrap());
        names.insert("db3".into(), "fdb-3.arson-3".parse().unwrap());
        // The design's stacks, linking by name, fdb to itself as well.
        let named = vec![
            members_stack(
                "fdb",
                "[services.fdb]\nIMAGE\nnetworks.fdb = { serve = [\"4500/tcp\"], links = { db3 = [\"4500/tcp\"], db = [\"4500/tcp\"] } }\n",
            ),
            members_stack(
                "cicada",
                "[services.server]\nIMAGE\nnetworks.fdb = { links = { db = [\"4500/tcp\"], db3 = [\"4500/tcp\"] } }\n",
            ),
        ];
        let directory = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")]);
        let links = |config: &Config, stacks: &[Stack]| {
            let assignments = register_members(config, stacks);
            let units = unit_rules(config, stacks, &assignments, &directory).unwrap();
            let mut rules = chain_owned(&network_ruleset(config, &units), "network_links");
            rules.sort();
            rules
        };
        let by_member = links(&config, &design_networks());
        assert_eq!(by_member.len(), 4, "{by_member:?}");
        assert_eq!(links(&config, &named), by_member);
        let units = unit_rules(
            &config,
            &named,
            &register_members(&config, &named),
            &directory,
        )
        .unwrap();
        let targets: Vec<String> = units
            .iter()
            .flat_map(|u| &u.members)
            .flat_map(|m| &m.links)
            .map(|l| l.target.to_string())
            .collect();
        assert_eq!(targets, ["fdb-3.arson-3", "fdb.arson-1", "fdb-3.arson-3"]);

        // Mapped to a member nothing announced, db3 has no rule, however
        // the directory places its old member; with no table, no name does.
        config.networks["fdb"].names["db3"] = "fdb-4.arson-3".parse().unwrap();
        let found = links(&config, &named);
        assert!(!found.iter().any(|r| r.contains("10.77.0.33")), "{found:?}");
        assert_eq!(found.len(), 2, "{found:?}");
        config.networks["fdb"].names.clear();
        assert_eq!(links(&config, &named), ["drop"]);
    }

    // [spec:ars:req:network.self-link/test]
    #[test]
    fn a_member_may_link_to_itself_opening_nothing() -> Result<()> {
        struct SelfLinks {
            refusals: Vec<String>,
            targets: Vec<Vec<String>>,
            rules: Vec<(String, Vec<String>)>,
        }
        fn link() -> SelfLinks {
            let mut config = network_host(
                "[stacks.grants.garage]\nvcpus = 2\nmemory = \"1G\"\nnetworks = [\"fdb\"]\n",
            );
            let names = &mut config.networks["fdb"].names;
            names.insert(
                "garage-1".into(),
                "store.arson-1".parse().expect("a member"),
            );
            names.insert(
                "garage-2".into(),
                "store.arson-2".parse().expect("a member"),
            );
            let directory = remote(&[("fdb", "store.arson-2", "10.77.0.17")]);
            // One stack file for both hosts, linking by the shared names, and
            // the same links by member name.
            let stacks = [
                "garage-1 = [\"3901/tcp\"], garage-2 = [\"3901/tcp\"]",
                "\"store.arson-1\" = [\"3901/tcp\"], \"store.arson-2\" = [\"3901/tcp\"]",
            ]
            .map(|links| {
                members_stack(
                    "garage",
                    &format!("[services.store]\nIMAGE\nnetworks.fdb = {{ serve = [\"3901/tcp\"], links = {{ {links} }} }}\n"),
                )
            });
            let mut found = SelfLinks {
                refusals: vec![],
                targets: vec![],
                rules: vec![],
            };
            for stack in stacks {
                if let Err(e) = crate::stack::members::check_network_grant(&stack, &config) {
                    found.refusals.push(format!("{e:#}"));
                }
                let stacks = [stack];
                let assignments = register_members(&config, &stacks);
                let units =
                    unit_rules(&config, &stacks, &assignments, &directory).expect("the rules");
                let member = &units[0].members[0];
                found
                    .targets
                    .push(member.links.iter().map(|l| l.target.to_string()).collect());
                let rules = chain_owned(&network_ruleset(&config, &units), "network_links");
                found.rules.push((member.address.to_string(), rules));
            }
            found
        }
        fn check(
            SelfLinks {
                refusals,
                targets,
                rules,
            }: SelfLinks,
        ) -> Result<()> {
            ensure!(refusals.is_empty(), "stack up refused: {refusals:?}");
            ensure!(
                targets == [["store.arson-2"], ["store.arson-2"]],
                "only the other host's member is a target: {targets:?}"
            );
            for (own, rules) in rules {
                ensure!(
                    rules
                        .iter()
                        .any(|r| r.contains("10.77.0.17") && r.contains("3901")),
                    "the other host's member is opened: {rules:?}"
                );
                ensure!(
                    !rules
                        .iter()
                        .any(|r| r.contains(&format!("ip daddr {own} "))),
                    "nothing is opened to {own} itself: {rules:?}"
                );
            }
            Ok(())
        }
        check(link())
    }

    // [spec:ars:req:network.access/test]
    #[cfg(unix)]
    #[test]
    fn the_directory_file_is_read_as_written() {
        use crate::stack::testing::temp_dir;

        let state = temp_dir("network-directory");
        let lock = StacksLock::acquire(&state).unwrap();
        assert!(remote_members(&lock).unwrap().is_empty());
        let path = lock.dir().join(DIRECTORY_FILE);
        std::fs::write(&path, r#"{"fdb": {"fdb-3.arson-3": "10.77.0.33"}}"#).unwrap();
        assert_eq!(
            remote_members(&lock).unwrap(),
            remote(&[("fdb", "fdb-3.arson-3", "10.77.0.33")])
        );
        for bad in [
            r#"{"fdb": {"fdb-3": "10.77.0.33"}}"#,
            r#"{"fdb": {"a.b": "x"}}"#,
            "[",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(remote_members(&lock).is_err(), "{bad}");
        }
        let saved = remote(&[("fdb", "fdb-3.arson-3", "10.77.0.34")]);
        save_remote_members(&lock, &saved).unwrap();
        assert_eq!(remote_members(&lock).unwrap(), saved);
        drop(lock);
        std::fs::remove_dir_all(&state).unwrap();
    }

    /// Up to three stacks of up to four units, each joining fdb, spare or
    /// both under its own name or another, serving random ports and linking
    /// to members on this host, on others, and to names nothing resolves.
    fn random_network_stacks(rng: &mut Rng) -> Vec<Stack> {
        let ports = |rng: &mut Rng| -> String {
            let list: Vec<String> = (0..1 + rng.below(3))
                .map(|_| {
                    let proto = if rng.chance(50) { "tcp" } else { "udp" };
                    format!("\"{}/{proto}\"", 1 + rng.below(6))
                })
                .collect();
            format!("[{}]", list.join(", "))
        };
        let mut stacks = vec![];
        for s in 0..1 + rng.below(3) {
            let mut text = format!("name = \"s{s}\"\n");
            for u in 0..1 + rng.below(4) {
                text += &format!("[services.s{s}u{u}]\nimage = \"x@{DIGEST}\"\n");
                for network in ["fdb", "spare"] {
                    if !rng.chance(if network == "fdb" { 70 } else { 30 }) {
                        continue;
                    }
                    let mut fields = vec![];
                    if rng.chance(20) {
                        fields.push(format!("name = \"m{s}{u}\""));
                    }
                    if rng.chance(60) {
                        fields.push(format!("serve = {}", ports(rng)));
                    }
                    let mut links = vec![];
                    for _ in 0..rng.below(4) {
                        let target = match rng.below(4) {
                            0 | 1 => format!("s{}u{}.arson-1", rng.below(3), rng.below(4)),
                            2 => format!("r{}.arson-{}", rng.below(3), 2 + rng.below(2)),
                            _ => format!("m{}{}.arson-1", rng.below(3), rng.below(4)),
                        };
                        if !links
                            .iter()
                            .any(|l: &String| l.starts_with(&format!("\"{target}\"")))
                        {
                            links.push(format!("\"{target}\" = {}", ports(rng)));
                        }
                    }
                    fields.push(format!("links = {{ {} }}", links.join(", ")));
                    text += &format!("networks.{network} = {{ {} }}\n", fields.join(", "));
                }
            }
            stacks.push(parse(&text));
        }
        stacks
    }

    /// Announced addresses for the remote names `random_network_stacks`
    /// links to: some inside the right host's block, some not.
    fn random_directory(rng: &mut Rng) -> RemoteMembers {
        let mut directory = RemoteMembers::new();
        for network in ["fdb", "spare"] {
            for r in 0..3 {
                for host in [2, 3] {
                    if rng.chance(30) {
                        continue;
                    }
                    let base = if network == "fdb" {
                        "10.77.0"
                    } else {
                        "10.79.0"
                    };
                    let address = format!("{base}.{}", rng.below(64));
                    directory.entry(network.to_string()).or_default().insert(
                        format!("r{r}.arson-{host}").parse().unwrap(),
                        address.parse().unwrap(),
                    );
                }
            }
        }
        directory
    }

    fn word_after<'a>(rule: &'a str, key: &str) -> &'a str {
        let at = rule
            .find(&format!("{key} "))
            .unwrap_or_else(|| panic!("{key} in {rule}"));
        rule[at + key.len() + 1..]
            .split_whitespace()
            .next()
            .unwrap()
            .trim_matches('"')
    }

    /// The interface or set of interfaces after `key` in `rule`.
    fn devices_after(rule: &str, key: &str) -> String {
        let rest = &rule[rule.find(&format!("{key} ")).unwrap() + key.len() + 1..];
        match rest.strip_prefix('{') {
            Some(set) => format!("{{{}", &set[..=set.find('}').unwrap()]),
            None => word_after(rule, key).to_string(),
        }
    }

    /// `PROTO dport PORT` or `PROTO dport { PORT, ... }` at the end of
    /// `rule`, before its verdict, as (protocol, port) pairs.
    fn rule_ports(rule: &str) -> Vec<(String, u16)> {
        let at = rule.find(" dport ").unwrap();
        let proto = rule[..at].rsplit(' ').next().unwrap().to_string();
        let mut words: Vec<&str> = rule[at + 7..].split_whitespace().collect();
        words.pop();
        words
            .iter()
            .map(|w| w.trim_matches(|c| c == '{' || c == '}' || c == ','))
            .filter(|w| !w.is_empty())
            .map(|w| (proto.clone(), w.parse().unwrap()))
            .collect()
    }

    // [spec:ars:req:network.access/test]
    // [spec:ars:req:network.same-host/test]
    #[test]
    fn network_access_opens_exactly_what_members_declare() {
        let config = network_host("");
        let mut rng = Rng::new(67);
        let (mut returns, mut accepts, mut served) = (0, 0, 0);
        for _ in 0..300 {
            let stacks = random_network_stacks(&mut rng);
            let mut assignments = Assignments::default();
            for stack in &stacks {
                assignments.register(stack, host().subnet).unwrap();
                // A full block leaves the stack's members without addresses.
                let _ = assignments.register_members(stack, &config.network_blocks());
            }
            let directory = random_directory(&mut rng);
            let units = unit_rules(&config, &stacks, &assignments, &directory).unwrap();
            let rules = network_ruleset(&config, &units);

            // The oracle: each member holding its address, and its tap.
            let mut local: BTreeMap<(String, String), (Ipv4Addr, String)> = BTreeMap::new();
            for stack in &stacks {
                for joined in stack.memberships() {
                    let Some(held) = assignments.members().get(joined.network, joined.member())
                    else {
                        continue;
                    };
                    if held.stack != stack.name || held.unit != joined.unit {
                        continue;
                    }
                    let block = assignments.block(&stack.name, joined.unit).unwrap();
                    let tap = unit_address(&host(), block).unwrap().link.tap;
                    local.insert(
                        (joined.network.into(), joined.member().into()),
                        (held.address, tap),
                    );
                }
            }
            let owned_by = |network: &str, host: &str| -> Option<Subnet> {
                config.networks[network].hosts.get(host).copied()
            };
            let usable = |block: Subnet, address: Ipv4Addr| {
                let first = u32::from(block.base());
                let last = first + (1 << (32 - block.prefix())) - 1;
                block.contains(address) && ![first, last].contains(&u32::from(address))
            };
            let mut links = BTreeSet::new();
            let mut serves = BTreeSet::new();
            for stack in &stacks {
                for joined in stack.memberships() {
                    let key = (joined.network.to_string(), joined.member().to_string());
                    let Some((address, tap)) = local.get(&key) else {
                        continue;
                    };
                    for (target, ports) in &joined.membership.links {
                        let crate::stack::LinkTarget::Member(target) = target else {
                            continue;
                        };
                        if target.host == "arson-1" && target.member == joined.member() {
                            continue;
                        }
                        let leads = if target.host == "arson-1" {
                            local
                                .get(&(joined.network.to_string(), target.member.clone()))
                                .map(|(a, t)| (*a, t.clone(), "return"))
                        } else {
                            directory
                                .get(joined.network)
                                .and_then(|d| d.get(target))
                                .filter(|a| {
                                    owned_by(joined.network, &target.host)
                                        .is_some_and(|b| usable(b, **a))
                                })
                                .map(|a| (*a, mesh_devices(), "accept"))
                        };
                        let Some((to, out, verdict)) = leads else {
                            continue;
                        };
                        for port in ports {
                            links.insert((
                                tap.clone(),
                                out.clone(),
                                *address,
                                to,
                                port.proto.to_string(),
                                port.port,
                                verdict,
                            ));
                        }
                    }
                    let mut sources: BTreeSet<String> = local
                        .iter()
                        .filter(|((n, _), (_, t))| *n == joined.network && t != tap)
                        .map(|(_, (_, t))| t.clone())
                        .collect();
                    sources.extend(MESH_DEVICES.map(String::from));
                    for port in &joined.membership.serve {
                        serves.insert((
                            tap.clone(),
                            *address,
                            sources.clone(),
                            config.networks[joined.network].subnet.to_string(),
                            port.proto.to_string(),
                            port.port,
                        ));
                    }
                }
            }

            let link_rules = chain(&rules, "network_links");
            assert_eq!(link_rules.last(), Some(&"drop"));
            let mut found = BTreeSet::new();
            for rule in &link_rules[..link_rules.len() - 1] {
                let verdict = if rule.ends_with(" return") {
                    "return"
                } else {
                    "accept"
                };
                let out = devices_after(rule, "oifname");
                // Only a target on this host returns for its served ports;
                // only one on another host leaves by the mesh, by either
                // of its devices.
                assert_eq!(out == mesh_devices(), verdict == "accept", "{rule}");
                for (proto, port) in rule_ports(rule) {
                    found.insert((
                        word_after(rule, "iifname").to_string(),
                        out.to_string(),
                        word_after(rule, "saddr").parse().unwrap(),
                        word_after(rule, "daddr").parse().unwrap(),
                        proto,
                        port,
                        verdict,
                    ));
                }
            }
            assert_eq!(found, links);
            returns += links.iter().filter(|l| l.6 == "return").count();
            accepts += links.iter().filter(|l| l.6 == "accept").count();
            served += serves.len();

            let serve_rules = chain(&rules, "network_serve");
            assert_eq!(serve_rules.last(), Some(&"drop"));
            let mut found = BTreeSet::new();
            for rule in &serve_rules[..serve_rules.len() - 1] {
                assert!(rule.ends_with(" accept"), "{rule}");
                let at = rule.find(" iifname ").unwrap();
                let sources: BTreeSet<String> = rule[at + 9..rule.find(" ip saddr").unwrap()]
                    .split([' ', '{', '}', ','])
                    .filter(|w| !w.is_empty())
                    .map(|w| w.trim_matches('"').to_string())
                    .collect();
                for (proto, port) in rule_ports(rule) {
                    found.insert((
                        word_after(rule, "oifname").to_string(),
                        word_after(rule, "daddr").parse().unwrap(),
                        sources.clone(),
                        word_after(rule, "saddr").to_string(),
                        proto,
                        port,
                    ));
                }
            }
            assert_eq!(found, serves);

            // Each tap sends from its guest address and its members' only.
            let mut owners: BTreeSet<String> = units
                .iter()
                .map(|u| format!("\"{}\" . {}", u.tap, u.guest))
                .collect();
            owners.extend(local.values().map(|(a, t)| format!("\"{t}\" . {a}")));
            let sources = chain_owned(&rules, "sources");
            let set = sources[2]
                .split_once("!= { ")
                .and_then(|(_, rest)| rest.strip_suffix(" } drop"))
                .unwrap();
            assert_eq!(
                set.split(", ").map(String::from).collect::<BTreeSet<_>>(),
                owners
            );

            // Nothing new reaches a member's tap, network address or the mesh
            // without passing both halves.
            let refuses =
                |rule: &String| rule.ends_with(" drop") || rule.ends_with(" reject with tcp reset");
            let forward = chain_owned(&rules, "forward");
            let replies = forward
                .iter()
                .position(|r| r.contains("established"))
                .unwrap();
            assert!(forward[..replies].iter().all(refuses));
            let jumps: Vec<&String> = forward.iter().filter(|r| r.contains(" jump ")).collect();
            assert_eq!(jumps.len(), 2);
            assert!(
                forward
                    .iter()
                    .all(|r| !r.contains("arsmesh0") && !r.contains("arswg0") || refuses(r))
            );
        }
        assert!(
            returns > 200 && accepts > 100 && served > 200,
            "{returns} {accepts} {served}"
        );
    }
}
