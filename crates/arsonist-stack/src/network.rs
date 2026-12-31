//! The stack firewall: the `ip arsonist_stacks` table, which publishes
//! services' ports, opens links and confines every unit's tap. Only stack
//! commands write it, each replacing it whole; it never touches the slot
//! table, `ip arsonist`.
//!
//! Every base chain on a hook sees every packet and a drop anywhere is
//! final, so this table drops whatever it does not accept to or from an
//! `arsvc` tap, whatever other tables accept.
//!
//! It also confines the host's stack networks, with the rules
//! [`super::networks`] makes.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use arsonist_base::cmd::Cmd;
use arsonist_base::net::Ipv4Cidr;
use arsonist_base::net::Subnet;
use arsonist_base::{info, warn};
use arsonist_config::Config;
use arsonist_config::Stacks;
use arsonist_vm::net;
use arsonist_vm::net::DeniedDestinations;

use super::address::{Assignments, Slot, TAP_PREFIX, unit_address};
use super::file::{NetworkMode, Stack, UnitKind};
use super::host::{MESH_DEVICE, MESH_DEVICES, WIREGUARD_DEVICE, is_mesh_device};
use super::networks::{
    MemberRules, NetworkRules, RemoteMembers, local_members, member_rules, mesh_mss_chain,
    network_chains, network_forward_rules, network_input_rules, network_isolation_rules,
    network_rules, remote_members, standby_member_rules, subnets, sync_routes,
};
use super::port::{HostPort, PortProto, Protocol, Publish};
use super::proxy_rules::{
    ProxyRules, proxy_forward_rules, proxy_publish_rules, proxy_source_rules, steer_chain,
    unchecked_sources,
};
use super::tls_routes::{Routes, routes_dir};
use super::{StacksLock, registration};

/// The name of the stack table in both the `ip` and `ip6` families.
pub const TABLE: &str = "arsonist_stacks";
/// The `ip` table that says which member of a balanced name each new
/// connection goes to. The mesh alone writes it, without the stacks lock.
// [spec:ars:req:network.balanced.failover]
pub const BALANCE_TABLE: &str = "arsonist_balance";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRules {
    /// `stack:unit`, for messages.
    pub name: String,
    pub tap: String,
    pub guest: Ipv4Addr,
    pub network: NetworkMode,
    /// Its tcp and udp publishes, which the firewall translates.
    pub publish: Vec<Publish>,
    /// Its tls publishes, which reach it through the publish proxy.
    pub tls: Vec<Publish>,
    pub links: Vec<LinkRules>,
    /// Its memberships of the host's networks.
    pub members: Vec<MemberRules>,
    /// The private networks it may reach beyond public ones: its grant's
    /// `reach` when it uses `egress`, and none otherwise.
    // [spec:ars:req:stack.network.reach]
    pub reach: Vec<Ipv4Cidr>,
}

/// The ports one unit may open on a linked service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRules {
    pub tap: String,
    /// Target's stable primary address (what linked callers resolve in `/etc/hosts`).
    pub primary_guest: Ipv4Addr,
    /// Target's active slot address (differs from `primary_guest` when overlap slot `b` is active).
    pub guest: Ipv4Addr,
    pub ports: Vec<PortProto>,
}

/// Each host port and protocol the stacks publish, with the unit that does.
/// Two units publishing the same one, but for tls, one unit publishing a
/// host port twice, or a TCP host port published as both tcp and tls, is an
/// error that names the later.
// [spec:ars:req:stack.network.publish+1]
fn published<'a>(stacks: impl IntoIterator<Item = &'a Stack>) -> Result<()> {
    let mut owners: Vec<(HostPort, String)> = vec![];
    for stack in stacks {
        for (name, kind, unit) in stack.units() {
            let owner = format!("{}:{name}", stack.name);
            for publish in unit.publish() {
                let host = publish.host();
                let taken = owners.iter().find(|(port, other)| {
                    host.clashes_with(port)
                        || (*other == owner
                            && port.port == host.port
                            && port.proto.transport() == host.proto.transport())
                });
                if let Some((port, other)) = taken {
                    bail!(
                        "{}.{name}.publish: host port {host} is already published as {port} by {other}",
                        kind.table(),
                    );
                }
                owners.push((host, owner.clone()));
            }
        }
    }
    Ok(())
}

/// Refuses to register `candidate` when one of its units publishes a host
/// port and protocol that another unit on the host publishes, but for tls.
/// `registered` is every registered stack; an earlier registration of the
/// candidate is the one it replaces, so it does not count.
// [spec:ars:req:stack.network.publish+1]
pub fn check_published(candidate: &Stack, registered: &[Stack]) -> Result<()> {
    let others = registered.iter().filter(|s| s.name != candidate.name);
    published(others.chain([candidate])).with_context(|| format!("stack {}", candidate.name))
}

pub(super) fn address_of(
    stacks: &Stacks,
    assignments: &Assignments,
    stack: &str,
    unit: &str,
) -> Result<(String, Ipv4Addr)> {
    slot_address_of(
        stacks,
        assignments,
        stack,
        unit,
        assignments.active_slot(stack, unit),
    )
}

pub(super) fn slot_address_of(
    stacks: &Stacks,
    assignments: &Assignments,
    stack: &str,
    unit: &str,
    slot: Option<Slot>,
) -> Result<(String, Ipv4Addr)> {
    let block = assignments
        .slot_block(stack, unit, slot)
        .with_context(|| format!("{stack}:{unit} has no address; run stack up again"))?;
    let link = unit_address(stacks, block)?.link;
    Ok((link.tap, link.guest_ip))
}

/// The links of `unit`, which must each name a service of its own stack.
// [spec:ars:req:stack.network.links]
// [spec:ars:req:stack.deploy.cutover]
fn link_rules(
    stacks: &Stacks,
    assignments: &Assignments,
    stack: &Stack,
    unit: &str,
) -> Result<Vec<LinkRules>> {
    let (_, definition) = stack.unit(unit).context("no such unit")?;
    let mut links = vec![];
    for (target, link) in &definition.links {
        if !matches!(stack.unit(target), Some((UnitKind::Service, _))) || target == unit {
            bail!(
                "{}:{unit} links to {target}, which is not another service of its stack",
                stack.name
            );
        }
        let (_, primary_guest) = slot_address_of(stacks, assignments, &stack.name, target, None)?;
        let (tap, guest) = address_of(stacks, assignments, &stack.name, target)?;
        links.push(LinkRules {
            tap,
            primary_guest,
            guest,
            ports: link.ports.clone(),
        });
    }
    Ok(links)
}

/// Every registered unit as the firewall sees it. Refuses registrations
/// whose units lack an address or share one, link outside their stack, or
/// publish the same host port, rather than load rules that would be wrong.
/// `remote` holds what the directory resolved of other hosts' members.
// [spec:ars:req:stack.network.rules]
// [spec:ars:req:stack.deploy.cutover]
pub fn unit_rules(
    config: &Config,
    registered: &[Stack],
    assignments: &Assignments,
    remote: &RemoteMembers,
) -> Result<Vec<UnitRules>> {
    let stacks = config.stacks()?;
    published(registered)?;
    let local = local_members(config, registered, assignments)?;
    let mut taps = BTreeSet::new();
    let mut units = vec![];
    for stack in registered {
        for (name, _, unit) in stack.units() {
            let (tap, guest) = address_of(stacks, assignments, &stack.name, name)?;
            if !taps.insert(tap.clone()) {
                bail!("{}:{name} shares {tap} with another unit", stack.name);
            }
            let links = link_rules(stacks, assignments, stack, name)?;
            let reach = match (unit.network, stacks.grants.get(&stack.name)) {
                (NetworkMode::Egress, Some(grant)) => grant.reach.clone(),
                _ => vec![],
            };
            units.push(UnitRules {
                name: format!("{}:{name}", stack.name),
                tap,
                guest,
                network: unit.network,
                publish: unit
                    .publish()
                    .iter()
                    .filter(|p| !p.is_tls())
                    .copied()
                    .collect(),
                tls: unit
                    .publish()
                    .iter()
                    .filter(|p| p.is_tls())
                    .copied()
                    .collect(),
                links: links.clone(),
                members: member_rules(config, &local, remote, assignments.names(), stack, name),
                reach: reach.clone(),
            });
            // Overlap standby slot gets source verification and outbound rules
            // so staging can warm up and draining connections finish replies,
            // while receiving no new inbound traffic until cutover.
            if unit.is_overlap()
                && let Some(active) = assignments.active_slot(&stack.name, name)
            {
                let standby = active.other();
                let (s_tap, s_guest) =
                    slot_address_of(stacks, assignments, &stack.name, name, Some(standby))?;
                if !taps.insert(s_tap.clone()) {
                    bail!(
                        "{}:{name} standby shares {s_tap} with another unit",
                        stack.name
                    );
                }
                units.push(UnitRules {
                    name: format!("{}:{name}:{}", stack.name, standby.as_str()),
                    tap: s_tap,
                    guest: s_guest,
                    network: unit.network,
                    publish: vec![],
                    tls: vec![],
                    links,
                    members: standby_member_rules(
                        config,
                        assignments,
                        &local,
                        remote,
                        stack,
                        name,
                        standby,
                    ),
                    reach,
                });
            }
        }
    }
    Ok(units)
}

/// An nft match on one value or a set of them.
pub(super) fn one_or_set(items: &[String]) -> String {
    match items {
        [one] => one.clone(),
        _ => format!("{{ {} }}", items.join(", ")),
    }
}

pub(super) fn quoted(names: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    names
        .into_iter()
        .map(|name| format!("\"{}\"", name.as_ref()))
        .collect()
}

/// `tcp dport ...` and `udp dport ...` for the ports of each protocol.
pub(super) fn port_matches(ports: impl IntoIterator<Item = PortProto>) -> Vec<String> {
    let mut by_proto: BTreeMap<Protocol, BTreeSet<u16>> = BTreeMap::new();
    for port in ports {
        by_proto.entry(port.proto).or_default().insert(port.port);
    }
    by_proto
        .into_iter()
        .map(|(proto, ports)| {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{proto} dport {}", one_or_set(&ports))
        })
        .collect()
}

fn egress(units: &[UnitRules]) -> impl Iterator<Item = &UnitRules> {
    units.iter().filter(|u| u.network == NetworkMode::Egress)
}

/// Before conntrack sees it, drops whatever a unit sends under a source
/// other than its own guest address or one of its network addresses. The
/// reverse-path check and the mask hold for any `arsvc` tap, as in the slot
/// table; network addresses are /32s anywhere in a block, so the mask spares
/// the networks' subnets. The set binds each registered unit's tap to its
/// addresses, so a tap no registered unit owns sends nothing at all.
// [spec:ars:req:stack.network.isolation+1]
// [spec:ars:req:network.access]
// [spec:ars:req:stack.network.tls]
fn source_check_rules(
    units: &[UnitRules],
    networks: &[NetworkRules],
    proxy: Option<&ProxyRules>,
) -> String {
    if units.is_empty() {
        return format!("    iifname \"{TAP_PREFIX}*\" drop\n");
    }
    let mut owners = vec![];
    owners.extend(proxy.map(|p| format!("\"{}\" . {}", p.tap, p.guest)));
    for unit in units {
        owners.push(format!("\"{}\" . {}", unit.tap, unit.guest));
        for member in &unit.members {
            owners.push(format!("\"{}\" . {}", unit.tap, member.address));
        }
    }
    let spared = match subnets(networks).as_slice() {
        [] => String::new(),
        subnets => format!(" ip saddr != {}", one_or_set(subnets)),
    };
    format!(
        r#"{}    iifname "{TAP_PREFIX}*" fib saddr . iif oif missing drop
    iifname "{TAP_PREFIX}*"{spared} ip saddr & 0.0.0.3 != 0.0.0.2 drop
    iifname "{TAP_PREFIX}*" iifname . ip saddr != {{ {} }} drop
"#,
        proxy_source_rules(proxy, units),
        owners.join(", ")
    )
}

/// Where a new connection to a published port may come in: the uplink, a
/// slot or sandbox run's tap, or a unit's. The forward chain narrows units
/// to those in `egress` mode.
fn publish_sources(uplink: &str) -> Vec<String> {
    let slot_taps = format!("{}*", net::TAP_PREFIX);
    let unit_taps = format!("{TAP_PREFIX}*");
    quoted([uplink, slot_taps.as_str(), unit_taps.as_str()])
}

/// Where a translated connection to a published port may be forwarded
/// from: the uplink, a slot or sandbox run's tap, or a unit in `egress`
/// mode.
fn forward_sources(uplink: &str, units: &[UnitRules]) -> Vec<String> {
    let slot_taps = format!("{}*", net::TAP_PREFIX);
    quoted(
        [uplink, slot_taps.as_str()]
            .into_iter()
            .chain(egress(units).map(|u| u.tap.as_str())),
    )
}

/// Translates a new connection to a published host port on any of the
/// host's own addresses to the service. Where it may come from is the
/// forward chain's to decide, so this matches every unit's tap.
// [spec:ars:req:stack.network.publish+1]
// [spec:ars:req:stack.deploy.cutover]
fn publish_rules(uplink: &str, units: &[UnitRules], proxy: Option<&ProxyRules>) -> String {
    let sources = publish_sources(uplink);
    let mut rules = proxy_publish_rules(&sources, proxy);
    for unit in units {
        for p in &unit.publish {
            rules += &format!(
                "    iifname {} fib daddr type local {} dport {} dnat to {}:{}\n",
                one_or_set(&sources),
                p.proto.transport(),
                p.host_port,
                unit.guest,
                p.port
            );
        }
        for link in &unit.links {
            if link.primary_guest != link.guest {
                for p in &link.ports {
                    rules += &format!(
                        "    iifname \"{}\" ip daddr {} {} dport {} dnat to {}:{}\n",
                        unit.tap, link.primary_guest, p.proto, p.port, link.guest, p.port
                    );
                }
            }
        }
        for member in &unit.members {
            if member.primary_address != member.address {
                for p in &member.serve {
                    rules += &format!(
                        "    ip daddr {} {} dport {} dnat to {}:{}\n",
                        member.primary_address, p.proto, p.port, member.address, p.port
                    );
                }
            }
        }
    }
    rules
}

// [spec:ars:req:stack.network.links]
fn link_forward_rules(units: &[UnitRules]) -> String {
    let mut rules = String::new();
    for unit in units {
        for link in &unit.links {
            for ports in port_matches(link.ports.iter().copied()) {
                rules += &format!(
                    "    iifname \"{}\" oifname \"{}\" ip daddr {} {ports} ct state new accept\n",
                    unit.tap, link.tap, link.guest
                );
            }
        }
    }
    rules
}

/// Connections the publish chain translated, to the service's published
/// guest ports, from the uplink, a slot or sandbox run's tap, or a unit in
/// `egress` mode.
// [spec:ars:req:stack.network.publish+1]
// [spec:ars:req:stack.network.modes+2]
// [spec:ars:req:stack.network.tls]
fn published_forward_rules(
    uplink: &str,
    units: &[UnitRules],
    proxy: Option<&ProxyRules>,
) -> String {
    let sources = forward_sources(uplink, units);
    let mut rules = proxy_forward_rules(&sources, proxy, units);
    for unit in units {
        for ports in port_matches(unit.publish.iter().map(Publish::guest)) {
            rules += &format!(
                "    iifname {} oifname \"{}\" ip daddr {} {ports} ct status dnat accept\n",
                one_or_set(&sources),
                unit.tap,
                unit.guest
            );
        }
    }
    rules
}

/// Units in `egress` mode out of the uplink, to public unicast destinations
/// only: the special and private sets the slot table keeps builders from,
/// this table's own subnet, and the uplink's directly connected networks
/// are dropped first. Between the two, a unit's `reach` leaves by whatever
/// device the host routes it by, but a tap or the mesh's.
// [spec:ars:req:stack.network.modes+2]
// [spec:ars:req:stack.network.reach]
fn egress_rules(
    subnet: Subnet,
    uplink: &str,
    uplink_networks: &[Ipv4Cidr],
    units: &[UnitRules],
) -> String {
    let denied = DeniedDestinations::new(subnet, uplink_networks);
    let mut rules = format!(
        "    iifname \"{TAP_PREFIX}*\" ip daddr {{ {} }} drop\n",
        denied.special
    );
    let inward = one_or_set(&quoted(
        [format!("{TAP_PREFIX}*"), format!("{}*", net::TAP_PREFIX)]
            .into_iter()
            .chain(MESH_DEVICES.map(String::from)),
    ));
    for unit in egress(units).filter(|u| !u.reach.is_empty()) {
        rules += &format!(
            "    iifname \"{}\" ip daddr {} oifname != {inward} ct state new accept\n",
            unit.tap,
            reach_set(&unit.reach)
        );
    }
    rules += &format!(
        "    iifname \"{TAP_PREFIX}*\" ip daddr {{ {} }} drop\n",
        denied.private
    );
    let taps = quoted(egress(units).map(|u| u.tap.as_str()));
    if !taps.is_empty() {
        rules += &format!(
            "    iifname {} oifname \"{uplink}\" ct state new accept\n",
            one_or_set(&taps)
        );
    }
    rules
}

/// The forward chain. Its first three rules hold for every packet,
/// established or not: a source in the stacks subnet comes from a unit's
/// tap, a destination in it leaves through one (so a connection translated
/// to a unit whose tap is down is not routed out of the uplink), and
/// anything a unit receives comes in where its source routes back to, so
/// that no one outside can inject into a unit's connections under a unit's,
/// slot's or client's address. The networks' isolation holds as absolutely,
/// and checks instead what the mesh's devices bring, whose sources may
/// route back through either device.
/// Then replies; then networks, which keep their addresses to themselves;
/// then links and published ports; then egress; then nothing else to or
/// from a unit's tap.
// [spec:ars:req:stack.network.isolation+1]
// [spec:ars:req:network.isolation]
// [spec:ars:req:stack.deploy.cutover]
fn forward_rules(
    subnet: Subnet,
    uplink: &str,
    uplink_networks: &[Ipv4Cidr],
    networks: &[NetworkRules],
    units: &[UnitRules],
    proxy: Option<&ProxyRules>,
) -> String {
    let mesh = unchecked_sources(&MESH_DEVICES, proxy);
    let has_overlap_dnat = units.iter().any(|u| {
        u.links.iter().any(|l| l.primary_guest != l.guest)
            || u.members
                .iter()
                .any(|m| m.primary_address != m.address && !m.serve.is_empty())
    });
    // Conntrack reverses link/member DNAT in prerouting before forward, so an
    // established reply from overlap slot b carries slot a's primary IP while
    // arriving on slot b's tap; chain sources already verified its wire IP at
    // priority raw. Keep the strict fib check on all original packets and all
    // non-DNAT replies.
    let reverse_path = if has_overlap_dnat {
        format!(
            "    oifname \"{TAP_PREFIX}*\" iifname != {mesh} ct direction original fib saddr . iif oif missing drop\n    oifname \"{TAP_PREFIX}*\" iifname != {mesh} ct direction reply ct status != dnat fib saddr . iif oif missing drop\n"
        )
    } else {
        format!(
            "    oifname \"{TAP_PREFIX}*\" iifname != {mesh} fib saddr . iif oif missing drop\n"
        )
    };
    format!(
        r#"    ip saddr {subnet} iifname != "{TAP_PREFIX}*" drop
    ip daddr {subnet} oifname != "{TAP_PREFIX}*" drop
{}{}{}    iifname "{TAP_PREFIX}*" ct state established,related accept
    oifname "{TAP_PREFIX}*" ct state established,related accept
{}{}{}{}    iifname "{TAP_PREFIX}*" drop
    oifname "{TAP_PREFIX}*" drop
"#,
        reverse_path,
        network_isolation_rules(networks),
        "",
        network_forward_rules(networks),
        link_forward_rules(units),
        published_forward_rules(uplink, units, proxy),
        egress_rules(subnet, uplink, uplink_networks, units),
    )
}

/// Masquerades units in `egress` mode out of the uplink, and to their
/// `reach` out of whatever device it leaves by; nothing else from a unit
/// leaves as a new connection, and replies to clients of published ports
/// keep the client's address.
// [spec:ars:req:stack.network.modes+2]
// [spec:ars:req:stack.network.reach]
fn masquerade_rules(uplink: &str, units: &[UnitRules]) -> String {
    let guests: Vec<String> = egress(units).map(|u| u.guest.to_string()).collect();
    if guests.is_empty() {
        return String::new();
    }
    let mut rules = format!(
        "    oifname \"{uplink}\" ip saddr {} masquerade\n",
        one_or_set(&guests)
    );
    for unit in egress(units).filter(|u| !u.reach.is_empty()) {
        rules += &format!(
            "    ip saddr {} ip daddr {} masquerade\n",
            unit.guest,
            reach_set(&unit.reach)
        );
    }
    rules
}

/// `reach` as one nft set element or a set of them, none covering another.
fn reach_set(reach: &[Ipv4Cidr]) -> String {
    let cidrs: Vec<String> = net::disjoint(reach.to_vec())
        .iter()
        .map(ToString::to_string)
        .collect();
    one_or_set(&cidrs)
}

/// The stack table for `units`, replacing any earlier one in the same
/// transaction, which keeps conntrack and so established connections. The
/// host itself answers a unit only on connections it opened.
// [spec:ars:req:stack.network.rules]
// [spec:ars:req:stack.network.isolation+1]
// [spec:ars:req:network.isolation]
// [spec:ars:req:stack.network.tls]
pub fn stack_ruleset(
    subnet: Subnet,
    uplink: &str,
    uplink_networks: &[Ipv4Cidr],
    networks: &[NetworkRules],
    units: &[UnitRules],
    proxy: Option<&ProxyRules>,
) -> String {
    format!(
        r#"table ip {TABLE}
delete table ip {TABLE}
table ip {TABLE} {{
  chain sources {{
    type filter hook prerouting priority raw; policy accept;
{}  }}
  chain publish {{
    type nat hook prerouting priority dstnat; policy accept;
{}  }}
{}{}{}  chain forward {{
    type filter hook forward priority filter; policy accept;
{}  }}
  chain input {{
    type filter hook input priority filter; policy accept;
{}    iifname "{TAP_PREFIX}*" ct state established,related accept
    iifname "{TAP_PREFIX}*" drop
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
{}  }}
}}
"#,
        source_check_rules(units, networks, proxy),
        publish_rules(uplink, units, proxy),
        steer_chain(proxy),
        network_chains(networks, units),
        mesh_mss_chain(networks),
        forward_rules(subnet, uplink, uplink_networks, networks, units, proxy),
        network_input_rules(networks),
        masquerade_rules(uplink, units),
    )
}

/// No IPv6 to or from a unit's tap or the mesh's devices: networks are
/// IPv4 only.
// [spec:ars:req:stack.network.modes+2]
// [spec:ars:req:network.isolation]
pub fn stack_ipv6_ruleset() -> String {
    let taps = format!("{TAP_PREFIX}*");
    net::ipv6_drop_ruleset(TABLE, &[&taps, MESH_DEVICE, WIREGUARD_DEVICE])
}

/// The uplink's name goes into the rules as a string. Refuses one that a
/// tap pattern would also match, one of the mesh's devices, or one that
/// holds anything but the characters interface names are made of.
pub(super) fn check_uplink(uplink: &str) -> Result<()> {
    let plain = !uplink.is_empty()
        && uplink.len() <= 15
        && uplink
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !plain {
        bail!("{uplink:?} is not an interface name the stack firewall can match");
    }
    if uplink.starts_with(TAP_PREFIX) || uplink.starts_with(net::TAP_PREFIX) {
        bail!("the uplink {uplink} is named like a VM tap");
    }
    if is_mesh_device(uplink) {
        bail!("the uplink cannot be the mesh's device {uplink}");
    }
    Ok(())
}

/// The recorded addresses, with [`Assignments::assign_names`] applied. A
/// changed configuration reaches this when the mesh starts or by `stack
/// network up`. A full block leaves a name without an address rather than
/// every other unit without a firewall.
// [spec:ars:req:network.balanced.address]
fn assign_names(lock: &StacksLock, config: &Config, registered: &[Stack]) -> Result<Assignments> {
    let recorded = Assignments::load(lock)?;
    let mut assignments = recorded.clone();
    for why in assignments.assign_names(config, registered) {
        warn!("{why}; units that link to it do not start");
    }
    if assignments != recorded {
        assignments.save(lock)?;
    }
    Ok(assignments)
}

/// Replaces the stack table with the rules for every registered unit, and
/// the publish proxy's routes with theirs. `stack up` and `stack down`
/// call it while still holding the lock they changed the registrations
/// under. Once the table is in place, it routes
/// the network addresses of members whose taps exist to those taps, and
/// other hosts' blocks to the mesh's TUN device if it exists. A route it
/// cannot add is only reported: the table already matches the
/// registrations, and a missing route only leaves traffic dropped.
// [spec:ars:req:stack.network.rules]
// [spec:ars:req:network.access]
// [spec:ars:req:stack.network.tls]
pub fn apply(lock: &StacksLock, config: &Config) -> Result<()> {
    arsonist_config::backend::Backend::Firecracker.check_host()?;
    let stacks = config.stacks()?;
    let uplink = net::uplink(config.network.uplink.as_deref())?;
    check_uplink(&uplink)?;
    let registered = registration::load_all(lock)?;
    let assignments = assign_names(lock, config, &registered)?;
    let remote = remote_members(lock)?;
    let units = unit_rules(config, &registered, &assignments, &remote)?;
    let (routes, unreachable) = Routes::build(stacks, &units)?;
    let proxy = ProxyRules::new(stacks, &assignments, &routes)?;
    let networks = network_rules(config, assignments.names());
    let mut rules = stack_ruleset(
        stacks.subnet,
        &uplink,
        &net::uplink_networks(&uplink)?,
        &networks,
        &units,
        proxy.as_ref(),
    );
    if net::host_has_ipv6() {
        rules.push_str(&stack_ipv6_ruleset());
    }
    Cmd::new("nft").args(["-f", "-"]).stdin(rules).run()?;
    info!(
        "stack firewall loaded for {} unit(s), out through {uplink}",
        units.len()
    );
    for why in unreachable {
        warn!("{why}");
    }
    routes.save(&routes_dir(&config.state_dir))?;
    if let Err(e) = sync_routes(config, &units) {
        warn!("stack networks: {e:#}");
    }
    Ok(())
}

/// `stack network up`. Forwarding comes on only once the table is loaded,
/// so that nothing is forwarded to or from a unit's tap unchecked.
// [spec:ars:req:stack.network.rules]
pub fn up(config: &Config) -> Result<()> {
    let lock = StacksLock::acquire(&config.state_dir)?;
    apply(&lock, config)?;
    net::enable_ipv4_forwarding()
}

/// The units' taps and the mesh's devices among `ip -o link show`'s
/// devices: those only this table confines.
pub(super) fn guarded_devices(links: &str) -> Vec<String> {
    links
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(|name| name.trim_end_matches(':'))
        .map(|name| name.split('@').next().unwrap_or(name))
        .filter(|name| super::host::is_stack_tap(name) || is_mesh_device(name))
        .map(String::from)
        .collect()
}

/// `stack network down`: removes the stack table, and the one the mesh
/// left for balanced names. Without it a unit's tap
/// would reach the host, other units and the uplink unchecked, and the
/// mesh's devices would forward whatever another host sent, so it refuses
/// while any unit's tap or either of the mesh's devices exists.
// [spec:ars:req:stack.network.rules]
// [spec:ars:req:stack.network.isolation+1]
// [spec:ars:req:network.isolation]
pub fn down(config: &Config) -> Result<()> {
    arsonist_config::backend::Backend::Firecracker.check_host()?;
    let _lock = StacksLock::acquire(&config.state_dir)?;
    let links = Cmd::new("ip").args(["-o", "link", "show"]).run()?.stdout;
    let devices = guarded_devices(&links);
    if !devices.is_empty() {
        bail!(
            "stack units' taps or the mesh's devices still exist ({}); stop them before removing the stack firewall",
            devices.join(", ")
        );
    }
    for (family, table) in [("ip", TABLE), ("ip6", TABLE), ("ip", BALANCE_TABLE)] {
        Cmd::new("nft")
            .args(["delete", "table", family, table])
            .ok_codes(&[1])
            .run()?;
    }
    #[cfg(target_os = "linux")]
    super::proxy_wire::remove_rules()?;
    Ok(())
}

/// Whether the stack table is loaded, with its IPv6 counterpart on a host
/// with IPv6. A unit must not boot without it, nor the mesh bring up its
/// devices; anything `nft` cannot confirm counts as absent. `down` checks
/// for taps and the mesh's devices and removes the table under the
/// [`StacksLock`], so either must hold that lock from this check until its
/// devices are up, or the table may go between the two.
// [spec:ars:req:stack.network.rules]
pub fn table_present() -> Result<bool> {
    let families: &[&str] = if net::host_has_ipv6() {
        &["ip", "ip6"]
    } else {
        &["ip"]
    };
    for family in families {
        let listed = Cmd::new("nft")
            .args(["list", "table", family, TABLE])
            .ok_codes(&[1])
            .run()?;
        if listed.code != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::testing::{DIGEST, Rng, chain, cicada};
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

    /// Registers `stacks` in order, as `stack up` would.
    fn register(stacks: &[Stack]) -> Vec<UnitRules> {
        let mut assignments = Assignments::default();
        for stack in stacks {
            assignments.register(stack, host().subnet).unwrap();
        }
        unit_rules(&plain_host(), stacks, &assignments, &RemoteMembers::new()).unwrap()
    }

    fn ruleset(units: &[UnitRules]) -> String {
        let uplink_networks = ["144.76.103.128/26".parse().unwrap()];
        stack_ruleset(host().subnet, "vmbr0", &uplink_networks, &[], units, None)
    }

    fn one_service(name: &str, fields: &str) -> Stack {
        parse(&format!(
            "name = \"{name}\"\n[services.a]\nimage = \"x@{DIGEST}\"\n{fields}\n"
        ))
    }

    // [spec:ars:req:stack.network.rules/test]
    // [spec:ars:req:stack.network.links/test]
    // [spec:ars:req:stack.network.publish+1/test]
    #[test]
    fn the_design_stack_gets_the_designed_rules() {
        let rules = ruleset(&register(&[parse(&cicada())]));
        assert!(rules.starts_with(
            "table ip arsonist_stacks\ndelete table ip arsonist_stacks\ntable ip arsonist_stacks {\n"
        ));
        let denied =
            DeniedDestinations::new(host().subnet, &["144.76.103.128/26".parse().unwrap()]);
        let special = format!(r#"iifname "arsvc*" ip daddr {{ {} }} drop"#, denied.special);
        let private = format!(r#"iifname "arsvc*" ip daddr {{ {} }} drop"#, denied.private);
        let published = r#"iifname { "vmbr0", "arsonist*", "arsvc2" }"#;
        assert_eq!(
            chain(&rules, "forward"),
            [
                r#"ip saddr 172.31.0.0/24 iifname != "arsvc*" drop"#,
                r#"ip daddr 172.31.0.0/24 oifname != "arsvc*" drop"#,
                r#"oifname "arsvc*" iifname != { "arsmesh0", "arswg0" } fib saddr . iif oif missing drop"#,
                r#"iifname { "arsmesh0", "arswg0" } drop"#,
                r#"oifname { "arsmesh0", "arswg0" } drop"#,
                r#"iifname "arsvc*" ct state established,related accept"#,
                r#"oifname "arsvc*" ct state established,related accept"#,
                r#"iifname "arsvc2" oifname "arsvc0" ip daddr 172.31.0.2 tcp dport 4500 ct state new accept"#,
                r#"iifname "arsvc2" oifname "arsvc1" ip daddr 172.31.0.6 tcp dport { 3900, 3903 } ct state new accept"#,
                r#"iifname "arsvc3" oifname "arsvc2" ip daddr 172.31.0.10 tcp dport 8433 ct state new accept"#,
                r#"iifname "arsvc4" oifname "arsvc1" ip daddr 172.31.0.6 tcp dport 3901 ct state new accept"#,
                &format!(
                    r#"{published} oifname "arsvc2" ip daddr 172.31.0.10 tcp dport {{ 80, 8433 }} ct status dnat accept"#
                ),
                &format!(
                    r#"{published} oifname "arsvc2" ip daddr 172.31.0.10 udp dport {{ 4433, 4434 }} ct status dnat accept"#
                ),
                &format!(
                    r#"{published} oifname "arsvc3" ip daddr 172.31.0.14 tcp dport 443 ct status dnat accept"#
                ),
                &special,
                &private,
                r#"iifname "arsvc2" oifname "vmbr0" ct state new accept"#,
                r#"iifname "arsvc*" drop"#,
                r#"oifname "arsvc*" drop"#,
            ]
        );
        let local = r#"iifname { "vmbr0", "arsonist*", "arsvc*" } fib daddr type local"#;
        assert_eq!(
            chain(&rules, "publish"),
            [
                format!("{local} tcp dport 80 dnat to 172.31.0.10:80"),
                format!("{local} tcp dport 8433 dnat to 172.31.0.10:8433"),
                format!("{local} udp dport 4433 dnat to 172.31.0.10:4433"),
                format!("{local} udp dport 4434 dnat to 172.31.0.10:4434"),
                format!("{local} tcp dport 443 dnat to 172.31.0.14:443"),
            ]
        );
        assert_eq!(
            chain(&rules, "postrouting"),
            [r#"oifname "vmbr0" ip saddr 172.31.0.10 masquerade"#]
        );
        assert!(rules.contains("chain publish {\n    type nat hook prerouting priority dstnat;"));
        assert!(
            rules.contains("chain postrouting {\n    type nat hook postrouting priority srcnat;")
        );
    }

    // [spec:ars:req:stack.network.isolation+1/test]
    #[test]
    fn units_send_only_from_their_own_address() {
        let rules = ruleset(&register(&[parse(&cicada())]));
        assert!(rules.contains("chain sources {\n    type filter hook prerouting priority raw;"));
        assert_eq!(
            chain(&rules, "sources"),
            [
                r#"iifname "arsvc*" fib saddr . iif oif missing drop"#,
                r#"iifname "arsvc*" ip saddr & 0.0.0.3 != 0.0.0.2 drop"#,
                r#"iifname "arsvc*" iifname . ip saddr != { "arsvc0" . 172.31.0.2, "arsvc1" . 172.31.0.6, "arsvc2" . 172.31.0.10, "arsvc3" . 172.31.0.14, "arsvc4" . 172.31.0.18 } drop"#,
            ]
        );
        assert_eq!(
            chain(&rules, "input"),
            [
                r#"iifname { "arsmesh0", "arswg0" } drop"#,
                r#"iifname "arsvc*" ct state established,related accept"#,
                r#"iifname "arsvc*" drop"#,
            ]
        );

        // With nothing registered, no unit's tap sends or receives anything
        // but replies to connections the host opened.
        let empty = ruleset(&[]);
        assert_eq!(chain(&empty, "sources"), [r#"iifname "arsvc*" drop"#]);
        assert!(chain(&empty, "publish").is_empty());
        assert!(chain(&empty, "postrouting").is_empty());
        let forward = chain(&empty, "forward");
        assert!(
            forward
                .iter()
                .all(|r| r.ends_with("drop") || r.contains("established")),
            "{forward:?}"
        );
    }

    // [spec:ars:req:stack.network.isolation+1/test]
    #[test]
    fn nothing_reaches_a_unit_after_the_drops() {
        let mut rng = Rng::new(41);
        for _ in 0..200 {
            let units = register(&random_stacks(&mut rng));
            let forward = chain_owned(&ruleset(&units), "forward");
            let drops = forward
                .iter()
                .position(|r| r == r#"iifname "arsvc*" drop"#)
                .unwrap();
            assert_eq!(forward[drops + 1..], [r#"oifname "arsvc*" drop"#]);
            let replies = forward
                .iter()
                .position(|r| r.contains("established"))
                .unwrap();
            // Before the replies, only drops; after them, every accept a
            // new connection can meet names the tap it leaves by or, for
            // egress, the uplink.
            assert!(forward[..replies].iter().all(|r| r.ends_with(" drop")));
            for rule in forward[replies + 2..drops]
                .iter()
                .filter(|r| r.ends_with("accept"))
            {
                assert!(
                    rule.contains("ct state new") || rule.contains("ct status dnat"),
                    "{rule}"
                );
                assert!(rule.contains(r#"oifname ""#), "{rule}");
                assert!(!rule.contains(r#"oifname "arsvc*""#), "{rule}");
            }
        }
    }

    fn chain_owned(rules: &str, name: &str) -> Vec<String> {
        chain(rules, name).into_iter().map(String::from).collect()
    }

    /// Up to three stacks of up to five units with random modes, published
    /// ports (each host port once on the host) and links.
    fn random_stacks(rng: &mut Rng) -> Vec<Stack> {
        let mut host_ports = BTreeSet::new();
        let mut stacks = vec![];
        for s in 0..1 + rng.below(3) {
            let mut text = format!("name = \"s{s}\"\n");
            let count = 1 + rng.below(5);
            for u in 0..count {
                text += &format!("[services.u{u}]\nimage = \"x@{DIGEST}\"\n");
                if rng.chance(40) {
                    text += "network = \"egress\"\n";
                }
                let mut publish = vec![];
                for _ in 0..rng.below(3) {
                    let host_port = 1 + rng.below(40) as u16;
                    let proto = if rng.chance(50) { "tcp" } else { "udp" };
                    if host_ports.insert((host_port, proto)) {
                        publish.push(format!("\"{host_port}:{}/{proto}\"", 1 + rng.below(9)));
                    }
                }
                text += &format!("publish = [{}]\n", publish.join(", "));
                let mut links = vec![];
                for t in (0..count).filter(|t| *t != u) {
                    if rng.chance(40) {
                        let ports: Vec<String> = (0..1 + rng.below(3))
                            .map(|_| {
                                format!(
                                    "\"{}/{}\"",
                                    1 + rng.below(9),
                                    if rng.chance(50) { "tcp" } else { "udp" }
                                )
                            })
                            .collect();
                        links.push(format!("u{t} = [{}]", ports.join(", ")));
                    }
                }
                text += &format!("links = {{ {} }}\n", links.join(", "));
            }
            stacks.push(parse(&text));
        }
        stacks
    }

    /// The (from tap, to tap, guest, protocol, port) tuples the link rules
    /// accept, read back from the rule text.
    fn accepted_links(rules: &str) -> BTreeSet<(String, String, String, String, u16)> {
        let mut found = BTreeSet::new();
        for rule in chain(rules, "forward") {
            let Some(rest) = rule.strip_suffix(" ct state new accept") else {
                continue;
            };
            let words: Vec<&str> = rest.split_whitespace().collect();
            if words.first() != Some(&"iifname") || words.get(4) != Some(&"ip") {
                continue;
            }
            let (from, to, guest, proto) = (words[1], words[3], words[6], words[7]);
            let ports = words[9..]
                .iter()
                .map(|w| w.trim_matches(|c| c == '{' || c == '}' || c == ','));
            for port in ports.filter(|p| !p.is_empty()) {
                found.insert((
                    from.into(),
                    to.into(),
                    guest.into(),
                    proto.into(),
                    port.parse().unwrap(),
                ));
            }
        }
        found
    }

    // [spec:ars:req:stack.network.links/test]
    #[test]
    fn links_open_exactly_their_ports() {
        let mut rng = Rng::new(43);
        for _ in 0..300 {
            let stacks = random_stacks(&mut rng);
            let units = register(&stacks);
            let mut expected = BTreeSet::new();
            for unit in &units {
                let (stack, name) = unit.name.split_once(':').unwrap();
                let stack = stacks.iter().find(|s| s.name == stack).unwrap();
                for (target, link) in &stack.unit(name).unwrap().1.links {
                    let target = units
                        .iter()
                        .find(|u| u.name == format!("{}:{target}", stack.name))
                        .unwrap();
                    for port in &link.ports {
                        expected.insert((
                            format!("\"{}\"", unit.tap),
                            format!("\"{}\"", target.tap),
                            target.guest.to_string(),
                            port.proto.to_string(),
                            port.port,
                        ));
                    }
                }
            }
            assert_eq!(accepted_links(&ruleset(&units)), expected);
        }

        // A link to a job, or out of the stack, is refused even if a
        // registration slipped past validation.
        let mut stack = parse(&format!(
            "name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\nlinks = {{ b = [\"80/tcp\"] }}\n[services.b]\nimage = \"x@{DIGEST}\"\n[jobs.j]\nimage = \"x@{DIGEST}\"\n"
        ));
        let mut assignments = Assignments::default();
        assignments.register(&stack, host().subnet).unwrap();
        let link = stack.services["a"].links["b"].clone();
        stack.services["a"].links.insert("j".into(), link.clone());
        let e = format!(
            "{:#}",
            unit_rules(
                &plain_host(),
                std::slice::from_ref(&stack),
                &assignments,
                &RemoteMembers::new()
            )
            .unwrap_err()
        );
        assert!(e.contains("s:a links to j"), "{e}");
        stack.services["a"].links.shift_remove("j");
        stack.services["a"].links.insert("elsewhere".into(), link);
        assert!(unit_rules(&plain_host(), &[stack], &assignments, &RemoteMembers::new()).is_err());
    }

    // [spec:ars:req:stack.network.publish+1/test]
    #[test]
    fn published_ports_translate_to_the_guest_port() {
        let units = register(&[one_service("s", "publish = [\"8080:80/tcp\", \"53/udp\"]")]);
        let rules = ruleset(&units);
        let publish = chain(&rules, "publish");
        assert!(publish[0].ends_with("fib daddr type local tcp dport 8080 dnat to 172.31.0.2:80"));
        assert!(publish[1].ends_with("fib daddr type local udp dport 53 dnat to 172.31.0.2:53"));
        let forward = chain(&rules, "forward");
        assert!(forward.contains(&r#"iifname { "vmbr0", "arsonist*" } oifname "arsvc0" ip daddr 172.31.0.2 tcp dport 80 ct status dnat accept"#));
        assert!(!forward.iter().any(|r| r.contains("dport 8080")));
    }

    // [spec:ars:req:stack.network.publish+1/test]
    #[test]
    fn a_host_port_is_published_once_per_host() {
        let web = one_service("web", "publish = [\"80/tcp\", \"443/tcp\"]");
        let other = one_service("other", "publish = [\"8080:80/tcp\"]");
        let udp = one_service("dns", "publish = [\"80/udp\", \"443:8443/udp\"]");
        check_published(&web, &[]).unwrap();
        check_published(&udp, std::slice::from_ref(&web)).unwrap();
        check_published(&other, &[web.clone(), udp.clone()]).unwrap();
        // Registering a stack again replaces its earlier registration.
        check_published(&web, &[web.clone(), other.clone()]).unwrap();

        let clash = one_service("clash", "publish = [\"443:8443/tcp\"]");
        let e = format!(
            "{:#}",
            check_published(&clash, &[udp.clone(), web.clone()]).unwrap_err()
        );
        assert!(
            e.contains(
                "stack clash: services.a.publish: host port 443/tcp is already published as 443/tcp by web:a"
            ),
            "{e}"
        );
        let twice = parse(&format!(
            "name = \"twice\"\n[services.a]\nimage = \"x@{DIGEST}\"\npublish = [\"81/tcp\"]\n[services.b]\nimage = \"x@{DIGEST}\"\npublish = [\"81:82/tcp\"]\n"
        ));
        let e = format!("{:#}", check_published(&twice, &[]).unwrap_err());
        assert!(
            e.contains(
                "services.b.publish: host port 81/tcp is already published as 81/tcp by twice:a"
            ),
            "{e}"
        );
        let same_unit = one_service("same", "publish = [\"90/tcp\", \"90:91/tcp\"]");
        assert!(check_published(&same_unit, &[]).is_err());

        // Any number of units share a tls port, but not with tcp, and no
        // unit publishes one port twice.
        let ui = one_service("ui", "publish = [\"8443/tls\", \"8443/udp\"]");
        let relay = one_service("relay", "publish = [\"8443:3340/tls\"]");
        check_published(&relay, std::slice::from_ref(&ui)).unwrap();
        let plain = one_service("plain", "publish = [\"8443:443/tcp\"]");
        let e = format!(
            "{:#}",
            check_published(&plain, &[ui.clone(), relay]).unwrap_err()
        );
        assert!(
            e.contains("host port 8443/tcp is already published as 8443/tls by ui:a"),
            "{e}"
        );
        let e = format!(
            "{:#}",
            check_published(&ui, std::slice::from_ref(&plain)).unwrap_err()
        );
        assert!(
            e.contains("host port 8443/tls is already published as 8443/tcp by plain:a"),
            "{e}"
        );
        let tls_twice = one_service("twice", "publish = [\"8443/tls\", \"8443:9000/tls\"]");
        assert!(check_published(&tls_twice, &[]).is_err());

        // The firewall refuses to load a host's registrations that clash.
        let mut assignments = Assignments::default();
        for s in [&web, &clash] {
            assignments.register(s, host().subnet).unwrap();
        }
        let none = RemoteMembers::new();
        assert!(unit_rules(&plain_host(), &[web, clash], &assignments, &none).is_err());
    }

    // [spec:ars:req:stack.network.modes+2/test]
    #[test]
    fn only_egress_units_leave_or_use_published_ports() {
        let none = one_service("quiet", "publish = [\"80/tcp\"]");
        let rules = ruleset(&register(&[none]));
        let forward = chain(&rules, "forward");
        assert!(forward.contains(&r#"iifname { "vmbr0", "arsonist*" } oifname "arsvc0" ip daddr 172.31.0.2 tcp dport 80 ct status dnat accept"#));
        assert!(
            !forward.iter().any(|r| r.contains(r#"oifname "vmbr0""#)),
            "{forward:?}"
        );
        assert!(chain(&rules, "postrouting").is_empty());

        let mixed = parse(&format!(
            "name = \"m\"\n[services.a]\nimage = \"x@{DIGEST}\"\nnetwork = \"egress\"\n[services.b]\nimage = \"x@{DIGEST}\"\npublish = [\"80/tcp\"]\n[jobs.c]\nimage = \"x@{DIGEST}\"\nnetwork = \"egress\"\n"
        ));
        let rules = ruleset(&register(&[mixed]));
        let forward = chain(&rules, "forward");
        let egress = r#"iifname { "arsvc0", "arsvc2" } oifname "vmbr0" ct state new accept"#;
        let at = forward.iter().position(|r| *r == egress).unwrap();
        assert!(forward.contains(&r#"iifname { "vmbr0", "arsonist*", "arsvc0", "arsvc2" } oifname "arsvc1" ip daddr 172.31.0.6 tcp dport 80 ct status dnat accept"#));
        assert_eq!(
            chain(&rules, "postrouting"),
            [r#"oifname "vmbr0" ip saddr { 172.31.0.2, 172.31.0.10 } masquerade"#]
        );
        let denied: Vec<&str> = forward[..at]
            .iter()
            .filter(|r| r.starts_with(r#"iifname "arsvc*" ip daddr {"#))
            .copied()
            .collect();
        assert_eq!(denied.len(), 2);
        for cidr in [
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "172.31.0.0/24",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "144.76.103.128/26",
        ] {
            assert!(
                denied.iter().any(|r| r.contains(&format!(" {cidr}"))),
                "{cidr}"
            );
        }

        let v6 = stack_ipv6_ruleset();
        assert!(v6.starts_with("table ip6 arsonist_stacks\ndelete table ip6 arsonist_stacks\n"));
        assert_eq!(
            chain(&v6, "input"),
            [
                r#"iifname "arsvc*" drop"#,
                r#"iifname "arsmesh0" drop"#,
                r#"iifname "arswg0" drop"#
            ]
        );
        assert_eq!(
            chain(&v6, "forward"),
            [
                r#"iifname "arsvc*" drop"#,
                r#"oifname "arsvc*" drop"#,
                r#"iifname "arsmesh0" drop"#,
                r#"oifname "arsmesh0" drop"#,
                r#"iifname "arswg0" drop"#,
                r#"oifname "arswg0" drop"#
            ]
        );
    }

    // [spec:ars:req:stack.network.rules/test]
    #[test]
    fn stack_rules_never_name_the_slot_table() {
        let rules = ruleset(&register(&[parse(&cicada())]));
        for line in rules.lines().filter(|l| l.contains("table")) {
            assert!(
                line.ends_with("ip arsonist_stacks") || line.ends_with("ip arsonist_stacks {"),
                "{line}"
            );
        }

        let stack = parse(&cicada());
        let mut assignments = Assignments::default();
        let e = format!(
            "{:#}",
            unit_rules(
                &plain_host(),
                std::slice::from_ref(&stack),
                &assignments,
                &RemoteMembers::new()
            )
            .unwrap_err()
        );
        assert!(e.contains("cicada:fdb has no address"), "{e}");
        assignments.register(&stack, host().subnet).unwrap();
        let mut copy = stack.clone();
        copy.name = "copy".into();
        let shared = r#"{"stacks":{"cicada":{"fdb":0},"copy":{"fdb":0}}}"#;
        let shared: Assignments = serde_json::from_str(shared).unwrap();
        let only_fdb = |s: &Stack| {
            let mut s = s.clone();
            s.services.retain(|n, _| n == "fdb");
            s.jobs.clear();
            s
        };
        let e = format!(
            "{:#}",
            unit_rules(
                &plain_host(),
                &[only_fdb(&stack), only_fdb(&copy)],
                &shared,
                &RemoteMembers::new()
            )
            .unwrap_err()
        );
        assert!(
            e.contains("copy:fdb shares arsvc0 with another unit"),
            "{e}"
        );

        for good in ["vmbr0", "eth0", "enp3s0f1", "bond0.100", "br-1a2b"] {
            check_uplink(good).unwrap();
        }
        for bad in [
            "",
            "arsvc0",
            "arsonist",
            "arsmesh0",
            "arswg0",
            "a\"b",
            "has space",
            "sixteen-chars-xx",
        ] {
            assert!(check_uplink(bad).is_err(), "{bad:?}");
        }

        let links = "1: lo: <LOOPBACK,UP> mtu 65536\n\
                     2: vmbr0: <BROADCAST,UP> mtu 1500\n\
                     7: arsvc0@if6: <BROADCAST,UP> mtu 1500\n\
                     9: arsvc12: <NO-CARRIER,BROADCAST,UP> mtu 1500\n\
                     10: arsvcx: <BROADCAST> mtu 1500\n\
                     11: arsonist3: <BROADCAST> mtu 1500\n\
                     12: arsmesh0: <POINTOPOINT,NOARP,UP> mtu 1420\n\
                     13: arsmesh01: <POINTOPOINT> mtu 1420\n\
                     14: arswg0: <POINTOPOINT,NOARP,UP> mtu 8920\n\
                     15: arswg01: <POINTOPOINT,NOARP> mtu 1420\n";
        assert_eq!(
            guarded_devices(links),
            ["arsvc0", "arsvc12", "arsmesh0", "arswg0"]
        );
    }

    // [spec:ars:req:stack.network.reach/test]
    #[test]
    fn reach_leaves_by_any_route_for_egress_units() -> Result<()> {
        struct Reached {
            reach: Vec<(String, Vec<String>)>,
            forward: Vec<String>,
            postrouting: Vec<String>,
        }
        fn rules() -> Reached {
            let text = format!(
                r#"[stacks]
kernel = "kernel@{DIGEST}"
[stacks.grants.m]
vcpus = 2
memory = "1G"
egress = true
reach = ["100.88.89.55", "100.64.0.0/10", "192.168.1.0/24"]
[stacks.grants.n]
vcpus = 2
memory = "1G"
egress = true
"#
            );
            let config = Config::parse(&text, Path::new("c.toml"), 16).expect("a host");
            let m = parse(&format!(
                "name = \"m\"\n[services.a]\nimage = \"x@{DIGEST}\"\nnetwork = \"egress\"\n[services.b]\nimage = \"x@{DIGEST}\"\n"
            ));
            let stacks = [m, one_service("n", "network = \"egress\"")];
            let mut assignments = Assignments::default();
            for stack in &stacks {
                assignments
                    .register(stack, host().subnet)
                    .expect("registered");
            }
            let units = unit_rules(&config, &stacks, &assignments, &RemoteMembers::new())
                .expect("the units' rules");
            let rules = ruleset(&units);
            let lines = |name| chain(&rules, name).into_iter().map(String::from).collect();
            Reached {
                reach: units
                    .iter()
                    .map(|u| {
                        (
                            u.name.clone(),
                            u.reach.iter().map(ToString::to_string).collect(),
                        )
                    })
                    .collect(),
                forward: lines("forward"),
                postrouting: lines("postrouting"),
            }
        }
        fn check(
            Reached {
                reach,
                forward,
                postrouting,
            }: Reached,
        ) -> Result<()> {
            let granted: Vec<String> = ["100.88.89.55/32", "100.64.0.0/10", "192.168.1.0/24"]
                .map(String::from)
                .to_vec();
            ensure!(
                reach
                    == [
                        ("m:a".to_string(), granted),
                        ("m:b".to_string(), vec![]),
                        ("n:a".to_string(), vec![])
                    ],
                "only an egress unit of a stack whose grant reaches: {reach:?}"
            );
            let drops = r#"iifname "arsvc*" ip daddr {"#;
            let special = forward
                .iter()
                .position(|r| r.starts_with(drops))
                .ok_or_else(|| anyhow::anyhow!("no special drop in {forward:?}"))?;
            let order =
                |at: usize, rule: &str| forward.get(at).is_some_and(|r| r.starts_with(rule));
            ensure!(
                order(
                    special + 1,
                    r#"iifname "arsvc0" ip daddr { 100.64.0.0/10, 192.168.1.0/24 } oifname != { "arsvc*", "arsonist*", "arsmesh0", "arswg0" } ct state new accept"#
                ) && order(special + 2, drops)
                    && order(
                        special + 3,
                        r#"iifname { "arsvc0", "arsvc2" } oifname "vmbr0" ct state new accept"#
                    ),
                "between the special and private drops, then the uplink: {forward:?}"
            );
            ensure!(
                forward
                    .iter()
                    .filter(|r| r.contains("oifname != {"))
                    .count()
                    == 1,
                "{forward:?}"
            );
            ensure!(
                postrouting
                    == [
                        r#"oifname "vmbr0" ip saddr { 172.31.0.2, 172.31.0.10 } masquerade"#,
                        r#"ip saddr 172.31.0.2 ip daddr { 100.64.0.0/10, 192.168.1.0/24 } masquerade"#,
                    ],
                "{postrouting:?}"
            );
            Ok(())
        }
        check(rules())
    }

    // [spec:ars:req:stack.deploy.cutover/test]
    #[test]
    fn overlap_cutover_switches_publish_tls_and_link_dnat() -> Result<()> {
        struct Facts {
            slot_a_owns_publish_tls_and_link_without_dnat: bool,
            slot_b_owns_publish_and_tls_after_flip: bool,
            slot_b_emits_same_stack_link_dnat_from_primary: bool,
            both_slots_allowed_in_sources_and_safe_reply_fib: bool,
        }
        fn produce() -> Facts {
            let cfg_text = format!(
                r#"
[stacks]
kernel = "k@{DIGEST}"
subnet = "172.31.0.0/24"
[stacks.grants.app]
publish = ["80/tcp", "443/tls"]
server_names = {{ web = ["app.example.org"] }}
vcpus = 8
memory = "8G"
"#
            );
            let config = Config::parse(&cfg_text, Path::new("c.toml"), 16).unwrap();
            let stacks = config.stacks().unwrap();
            let st = parse(&format!(
                r#"
name = "app"
[services.web]
image = "x@{DIGEST}"
deploy = "overlap"
publish = ["80:8080/tcp", "443:8443/tls"]
ready = {{ tcp = 8080 }}

[services.proxy]
image = "x@{DIGEST}"
links = {{ web = ["8080/tcp"] }}
"#
            ));
            let mut assignments = Assignments::default();
            assignments.register(&st, stacks.subnet).unwrap();
            assignments.register_publish(stacks.subnet).unwrap();
            let remote = RemoteMembers::new();

            let units_a =
                unit_rules(&config, std::slice::from_ref(&st), &assignments, &remote).unwrap();
            let (routes_a, _) = Routes::build(stacks, &units_a).unwrap();
            let proxy_a = ProxyRules::new(stacks, &assignments, &routes_a).unwrap();
            let rules_a =
                stack_ruleset(stacks.subnet, "vmbr0", &[], &[], &units_a, proxy_a.as_ref());
            let a_guest = unit_address(
                stacks,
                assignments.slot_block("app", "web", Some(Slot::A)).unwrap(),
            )
            .unwrap()
            .link
            .guest_ip;
            let b_link = unit_address(
                stacks,
                assignments.slot_block("app", "web", Some(Slot::B)).unwrap(),
            )
            .unwrap()
            .link;
            let b_guest = b_link.guest_ip;
            let proxy_tap = unit_address(stacks, assignments.block("app", "proxy").unwrap())
                .unwrap()
                .link
                .tap;

            let pub_a = chain(&rules_a, "publish");
            let slot_a_owns_publish_tls_and_link_without_dnat = pub_a
                .iter()
                .any(|r| r.contains(&format!("dnat to {a_guest}:8080")))
                && !pub_a
                    .iter()
                    .any(|r| r.contains(&format!("ip daddr {a_guest}")))
                && routes_a
                    .route(443, Some(b"app.example.org"))
                    .map(|t| t.address)
                    == Some(std::net::SocketAddrV4::new(a_guest, 8443));

            assignments.overlap_mut("app", "web").unwrap().active = Slot::B;
            let units_b =
                unit_rules(&config, std::slice::from_ref(&st), &assignments, &remote).unwrap();
            let (routes_b, _) = Routes::build(stacks, &units_b).unwrap();
            let proxy_b = ProxyRules::new(stacks, &assignments, &routes_b).unwrap();
            let rules_b =
                stack_ruleset(stacks.subnet, "vmbr0", &[], &[], &units_b, proxy_b.as_ref());
            let pub_b = chain(&rules_b, "publish");
            let fwd_b = chain(&rules_b, "forward");
            let src_b = chain(&rules_b, "sources");

            let slot_b_owns_publish_and_tls_after_flip = pub_b
                .iter()
                .any(|r| r.contains(&format!("dnat to {b_guest}:8080")))
                && !pub_b
                    .iter()
                    .any(|r| r.contains(&format!("dnat to {a_guest}:8080")))
                && routes_b
                    .route(443, Some(b"app.example.org"))
                    .map(|t| t.address)
                    == Some(std::net::SocketAddrV4::new(b_guest, 8443));

            let link_dnat = format!(
                r#"iifname "{proxy_tap}" ip daddr {a_guest} tcp dport 8080 dnat to {b_guest}:8080"#
            );
            let link_fwd = format!(
                r#"iifname "{proxy_tap}" oifname "{}" ip daddr {b_guest} tcp dport 8080 ct state new accept"#,
                b_link.tap
            );
            let slot_b_emits_same_stack_link_dnat_from_primary =
                pub_b.contains(&link_dnat.as_str()) && fwd_b.contains(&link_fwd.as_str());

            let both_slots_allowed_in_sources_and_safe_reply_fib = src_b
                .iter()
                .any(|r| r.contains(&a_guest.to_string()) && r.contains(&b_guest.to_string()))
                && fwd_b
                    .iter()
                    .any(|r| r.contains("ct direction original fib saddr . iif oif missing drop"))
                && fwd_b.iter().any(|r| {
                    r.contains(
                        "ct direction reply ct status != dnat fib saddr . iif oif missing drop",
                    )
                });

            Facts {
                slot_a_owns_publish_tls_and_link_without_dnat,
                slot_b_owns_publish_and_tls_after_flip,
                slot_b_emits_same_stack_link_dnat_from_primary,
                both_slots_allowed_in_sources_and_safe_reply_fib,
            }
        }
        fn check(
            Facts {
                slot_a_owns_publish_tls_and_link_without_dnat,
                slot_b_owns_publish_and_tls_after_flip,
                slot_b_emits_same_stack_link_dnat_from_primary,
                both_slots_allowed_in_sources_and_safe_reply_fib,
            }: Facts,
        ) -> Result<()> {
            ensure!(slot_a_owns_publish_tls_and_link_without_dnat);
            ensure!(slot_b_owns_publish_and_tls_after_flip);
            ensure!(slot_b_emits_same_stack_link_dnat_from_primary);
            ensure!(both_slots_allowed_in_sources_and_safe_reply_fib);
            Ok(())
        }
        check(produce())
    }
}
