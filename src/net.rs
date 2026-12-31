//! Host networking: a tap and a /30 per slot, NAT out of the host, and a
//! firewall keeping guests off each other and off the host.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer};

use crate::cmd::Cmd;
use crate::info;
use crate::sandbox::network::Ipv4Cidr;
use crate::stack::address::TAP_PREFIX as STACK_TAP_PREFIX;
use crate::stack::host::{MESH_DEVICES, is_mesh_device};

/// Every slot's tap is this plus the slot index; the firewall matches on it.
pub const TAP_PREFIX: &str = "arsonist";
pub const NFT_TABLE: &str = "arsonist";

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

/// Guests reach the internet through the uplink alone, masqueraded: not
/// each other, not the host, and not other networks the host is on, such as
/// a tailnet it would otherwise let them into as itself. Nothing reaches a
/// guest but replies. Replaced whole every time, so it never accumulates.
// [spec:ars:req:host.network.forwarding]
pub fn nft_ruleset(
    subnet: Subnet,
    uplink: &str,
    uplink_networks: &[Ipv4Cidr],
    networks: &[Subnet],
) -> String {
    let source_check = source_check_rules(TAP_PREFIX);
    let mark_reset = allowed_mark_reset();
    let destinations = destination_rules(subnet, uplink_networks);
    let networks = network_rules(networks);
    let stack_taps = stack_tap_rules();
    format!(
        r#"table ip {NFT_TABLE}
delete table ip {NFT_TABLE}
table ip {NFT_TABLE} {{
  chain prerouting {{
    type filter hook prerouting priority raw; policy accept;
{source_check}{mark_reset}  }}
  chain forward {{
    type filter hook forward priority filter; policy accept;
{networks}{stack_taps}    iifname "{TAP_PREFIX}*" oifname != "{uplink}" drop
    oifname "{TAP_PREFIX}*" iifname != "{uplink}" drop
    oifname "{TAP_PREFIX}*" ct state established,related accept
    oifname "{TAP_PREFIX}*" drop
{destinations}  }}
  chain input {{
    type filter hook input priority filter; policy accept;
    iifname "{TAP_PREFIX}*" ct state established,related accept
    iifname "{TAP_PREFIX}*" drop
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {subnet} oifname "{uplink}" masquerade
  }}
}}
"#
    )
}

/// Drops whatever a guest sends under a source other than its own address,
/// before conntrack sees it. The reverse-path lookup passes only sources
/// routed back out of the tap the packet came in on: that tap's /30, less
/// the host's own `.1`, which is local. Every block is four-aligned with the
/// guest on `.2`, so the mask rejects the block's other two addresses.
/// Neither rule needs to know which taps exist, so they cover sandbox runs
/// whose taps another Arsonist configuration on the same host brought up.
/// The stack table applies the same checks to `arsvc` taps, whose blocks
/// have the same shape.
// [spec:ars:req:host.network.source-check]
fn source_check_rules(tap_prefix: &str) -> String {
    format!(
        r#"    iifname "{tap_prefix}*" fib saddr . iif oif missing drop
    iifname "{tap_prefix}*" ip saddr & 0.0.0.3 != 0.0.0.2 drop
"#
    )
}

/// Slots and sandbox runs never reach a stack network's subnet, nor the
/// mesh's devices that carry networks between hosts, in either direction,
/// whatever the stack table holds or whether it is loaded. These come
/// before the exception for stack taps, so that no translation can carry a
/// slot's connection onto a network.
// [spec:ars:req:network.isolation]
fn network_rules(networks: &[Subnet]) -> String {
    let mesh = MESH_DEVICES.map(|d| format!("\"{d}\"")).join(", ");
    let mut rules = format!(
        r#"    iifname "{TAP_PREFIX}*" oifname {{ {mesh} }} drop
    iifname {{ {mesh} }} oifname "{TAP_PREFIX}*" drop
"#
    );
    if !networks.is_empty() {
        let subnets: Vec<String> = networks.iter().map(ToString::to_string).collect();
        let subnets = subnets.join(", ");
        rules += &format!(
            r#"    iifname "{TAP_PREFIX}*" ip daddr {{ {subnets} }} drop
    oifname "{TAP_PREFIX}*" ip saddr {{ {subnets} }} drop
"#
        );
    }
    rules
}

/// The stack table publishes a unit's ports on the host's own addresses,
/// and a guest reaches them as an outside client would: the stack table
/// translates the destination to the unit's guest address. These accepts
/// must come before the forward chain's drops, which would refuse that
/// traffic, because an accept in the stack table cannot overrule a drop in
/// this one. Only translated connections a guest opened, and replies to
/// them, pass, so a guest dialing a unit's guest address directly is still
/// dropped, whether or not the stack table exists. Spoofed sources never
/// get this far: prerouting has dropped them.
// [spec:ars:req:host.network.stack-taps+1]
fn stack_tap_rules() -> String {
    format!(
        r#"    iifname "{TAP_PREFIX}*" oifname "{STACK_TAP_PREFIX}*" ct status dnat ct direction original accept
    iifname "{STACK_TAP_PREFIX}*" oifname "{TAP_PREFIX}*" ct status dnat ct direction reply accept
"#
    )
}

/// The mark bit an allowlist run's own table sets on traffic to a
/// destination the run names, so the slot table lets that traffic reach a
/// private address. The slot table clears the bit on every packet from a
/// tap as it arrives, so a mark set before routing cannot stand in for it.
pub const ALLOWED_MARK: u32 = 0x1000_0000;

/// Never reachable from a guest in any mode: "this network", loopback,
/// link-local, IETF protocol assignments, the documentation networks, the
/// 6to4 relay anycast block, benchmarking, multicast, and the reserved
/// block that holds the limited broadcast address.
const SPECIAL_DESTINATIONS: [Ipv4Cidr; 11] = [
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
const PRIVATE_DESTINATIONS: [Ipv4Cidr; 4] = [
    Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
];

// [spec:ars:req:host.network.destination-isolation]
// [spec:ars:req:macos-linux.link.destination-isolation]
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
pub(crate) fn is_special_destination(ip: Ipv4Addr) -> bool {
    SPECIAL_DESTINATIONS.iter().any(|cidr| cidr.contains(ip))
}

// [spec:ars:req:host.network.destination-isolation]
// [spec:ars:req:macos-linux.link.destination-isolation]
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
pub(crate) fn is_private_destination(ip: Ipv4Addr) -> bool {
    PRIVATE_DESTINATIONS.iter().any(|cidr| cidr.contains(ip))
}

// [spec:ars:req:host.network.destination-isolation]
fn allowed_mark_reset() -> String {
    format!(
        "    iifname \"{TAP_PREFIX}*\" meta mark set meta mark & {:#010x}\n",
        !ALLOWED_MARK
    )
}

/// Forward rules confining a guest to public unicast destinations. The
/// private drop spares a packet carrying [`ALLOWED_MARK`]. Traffic to the
/// host itself is the input chain's to drop.
// [spec:ars:req:host.network.destination-isolation]
fn destination_rules(subnet: Subnet, uplink_networks: &[Ipv4Cidr]) -> String {
    let denied = DeniedDestinations::new(subnet, uplink_networks);
    format!(
        r#"    iifname "{TAP_PREFIX}*" ip daddr {{ {} }} drop
    iifname "{TAP_PREFIX}*" meta mark & {ALLOWED_MARK:#010x} == 0 ip daddr {{ {} }} drop
"#,
        denied.special, denied.private,
    )
}

/// The destinations a guest's traffic must not reach, as the elements of an
/// nft set. `special` holds the special destinations and the guests' own
/// subnet; `private` holds private and shared address space and the
/// uplink's directly connected networks.
// [spec:ars:req:host.network.destination-isolation]
pub(crate) struct DeniedDestinations {
    pub special: String,
    pub private: String,
}

impl DeniedDestinations {
    // [spec:ars:req:host.network.destination-isolation]
    pub(crate) fn new(guest_subnet: Subnet, uplink_networks: &[Ipv4Cidr]) -> DeniedDestinations {
        let set = |cidrs: Vec<Ipv4Cidr>| {
            let listed: Vec<String> = disjoint(cidrs).iter().map(ToString::to_string).collect();
            listed.join(", ")
        };
        let mut special = SPECIAL_DESTINATIONS.to_vec();
        special.push(Ipv4Cidr::new(guest_subnet.base(), guest_subnet.prefix()));
        let mut private = PRIVATE_DESTINATIONS.to_vec();
        private.extend_from_slice(uplink_networks);
        DeniedDestinations {
            special: set(special),
            private: set(private),
        }
    }
}

/// The destination no guest may reach in any mode that `cidr` overlaps,
/// if any.
// [spec:ars:req:stack.network.reach]
pub(crate) fn special_overlap(cidr: &Ipv4Cidr) -> Option<Ipv4Cidr> {
    SPECIAL_DESTINATIONS
        .iter()
        .copied()
        .find(|special| special.overlaps(cidr))
}

/// `cidrs` less every entry another one covers: nft releases differ on
/// whether they merge overlapping intervals in one set or reject them.
pub(crate) fn disjoint(mut cidrs: Vec<Ipv4Cidr>) -> Vec<Ipv4Cidr> {
    cidrs.sort_by_key(Ipv4Cidr::prefix);
    let mut kept: Vec<Ipv4Cidr> = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if !kept.iter().any(|wider| wider.covers(&cidr)) {
            kept.push(cidr);
        }
    }
    kept
}

/// IPv6 from or to a tap goes nowhere: guests have no IPv6 route out, and
/// the host side of a tap left with a link-local address would otherwise
/// answer for every host service listening on `::`. Taps Arsonist brings up
/// also have IPv6 disabled; the table still covers a tap that another
/// revision of Arsonist on the same host brought up without that.
// [spec:ars:req:host.network.destination-isolation]
pub fn nft_ipv6_ruleset() -> String {
    let taps = format!("{TAP_PREFIX}*");
    ipv6_drop_ruleset(NFT_TABLE, &[&taps])
}

/// The `ip6` table `table`, dropping all IPv6 into the host from the
/// interfaces `devices` match and all IPv6 forwarded from or to them.
// [spec:ars:req:host.network.destination-isolation]
pub(crate) fn ipv6_drop_ruleset(table: &str, devices: &[&str]) -> String {
    let (mut input, mut forward) = (String::new(), String::new());
    for device in devices {
        input += &format!("    iifname \"{device}\" drop\n");
        forward += &format!("    iifname \"{device}\" drop\n    oifname \"{device}\" drop\n");
    }
    format!(
        r#"table ip6 {table}
delete table ip6 {table}
table ip6 {table} {{
  chain input {{
    type filter hook input priority filter; policy accept;
{input}  }}
  chain forward {{
    type filter hook forward priority filter; policy accept;
{forward}  }}
}}
"#
    )
}

/// The networks the uplink reaches without a gateway, from
/// `ip -4 route show dev <uplink> scope link`. A default route bound
/// to the link, as on a point-to-point uplink, is not one of them.
// [spec:ars:req:host.network.destination-isolation]
fn link_networks(routes: &str) -> Vec<Ipv4Cidr> {
    routes
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .filter(|cidr: &Ipv4Cidr| cidr.prefix() > 0)
        .collect()
}

// [spec:ars:req:host.network.destination-isolation]
pub(crate) fn uplink_networks(uplink: &str) -> Result<Vec<Ipv4Cidr>> {
    let routes = Cmd::new("ip")
        .args(["-4", "route", "show", "dev", uplink, "scope", "link"])
        .run()?
        .stdout;
    Ok(link_networks(&routes))
}

/// Whether the host has an IPv6 stack; booted with `ipv6.disable=1`, it
/// has none to filter.
pub(crate) fn host_has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

/// The interface of the default IPv4 route, from `ip -4 route show default`.
fn default_route_interface(routes: &str) -> Option<&str> {
    routes.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        words.next().filter(|w| *w == "default")?;
        words.skip_while(|w| *w != "dev").nth(1)
    })
}

// [spec:ars:sem:host.network.uplink]
pub fn uplink(configured: Option<&str>) -> Result<String> {
    if let Some(uplink) = configured {
        return Ok(uplink.to_string());
    }
    let routes = Cmd::new("ip")
        .args(["-4", "route", "show", "default"])
        .run()?
        .stdout;
    default_route_interface(&routes)
        .map(String::from)
        .context("no default IPv4 route to send the guests out of; set network.uplink")
}

/// Docker on the same host sets the iptables FORWARD policy to DROP, which
/// overrides an accept in any other table. DOCKER-USER is where Docker lets
/// other forwarding in.
fn docker_user_rules() -> [Vec<String>; 2] {
    let tap = format!("{TAP_PREFIX}+");
    [
        vec!["-i".into(), tap.clone(), "-j".into(), "ACCEPT".into()],
        [
            "-o",
            &tap,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ]
        .map(String::from)
        .to_vec(),
    ]
}

fn has_docker_user_chain() -> bool {
    Cmd::new("iptables")
        .args(["-n", "-L", "DOCKER-USER"])
        .succeeds()
}

/// `networks` are the subnets of the host's stack networks, which slots
/// never reach.
// [spec:ars:req:host.network.rule-lifecycle]
pub fn network_up(
    subnet: Subnet,
    configured_uplink: Option<&str>,
    networks: &[Subnet],
) -> Result<()> {
    crate::backend::Backend::Firecracker.check_host()?;
    let uplink = uplink(configured_uplink)?;
    if is_mesh_device(&uplink) {
        bail!("the uplink cannot be the mesh's device {uplink}");
    }
    enable_ipv4_forwarding()?;
    let mut rules = nft_ruleset(subnet, &uplink, &uplink_networks(&uplink)?, networks);
    crate::proxmox::verify_nft_coexistence(&rules, "ip", NFT_TABLE)?;
    if host_has_ipv6() {
        let v6 = nft_ipv6_ruleset();
        crate::proxmox::verify_nft_coexistence(&v6, "ip6", NFT_TABLE)?;
        rules.push_str(&v6);
    }
    Cmd::new("nft").args(["-f", "-"]).stdin(rules).run()?;
    if has_docker_user_chain() {
        for rule in docker_user_rules() {
            if !Cmd::new("iptables")
                .args(["-C", "DOCKER-USER"])
                .args(&rule)
                .succeeds()
            {
                Cmd::new("iptables")
                    .args(["-I", "DOCKER-USER"])
                    .args(&rule)
                    .run()?;
            }
        }
        info!("let microVM traffic through Docker's DOCKER-USER chain");
    }
    info!("host networking is up for {subnet}, out through {uplink}");
    Ok(())
}

// [spec:ars:req:host.network.rule-lifecycle]
pub(crate) fn enable_ipv4_forwarding() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1\n").context("enabling IPv4 forwarding")
}

// [spec:ars:req:host.network.rule-lifecycle]
pub fn network_down() -> Result<()> {
    crate::backend::Backend::Firecracker.check_host()?;
    for family in ["ip", "ip6"] {
        Cmd::new("nft")
            .args(["delete", "table", family, NFT_TABLE])
            .ok_codes(&[1])
            .run()?;
    }
    if has_docker_user_chain() {
        for rule in docker_user_rules() {
            while Cmd::new("iptables")
                .args(["-C", "DOCKER-USER"])
                .args(&rule)
                .succeeds()
            {
                Cmd::new("iptables")
                    .args(["-D", "DOCKER-USER"])
                    .args(&rule)
                    .run()?;
            }
        }
    }
    Ok(())
}

/// Recreate the slot's tap, owned by its jail uid so Firecracker can open it.
// [spec:ars:req:host.network]
pub fn tap_up(addr: &SlotAddress, uid: u32) -> Result<()> {
    crate::backend::Backend::Firecracker.check_host()?;
    tap_down(addr)?;
    Cmd::new("ip")
        .args(["tuntap", "add", "dev", &addr.tap, "mode", "tap", "user"])
        .arg(uid.to_string())
        .run()?;
    disable_ipv6(&addr.tap)?;
    Cmd::new("ip")
        .args([
            "addr",
            "add",
            &format!("{}/30", addr.host_ip),
            "dev",
            &addr.tap,
        ])
        .run()?;
    Cmd::new("ip")
        .args(["link", "set", &addr.tap, "up"])
        .run()?;
    Ok(())
}

/// Done before the link comes up, so the host side never gets a link-local
/// address a guest could reach the host through.
// [spec:ars:req:host.network.destination-isolation]
pub(crate) fn disable_ipv6(tap: &str) -> Result<()> {
    if !host_has_ipv6() {
        return Ok(());
    }
    let path = format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6");
    std::fs::write(&path, "1\n").with_context(|| format!("disabling IPv6 on {tap}"))
}

// [spec:ars:req:host.network]
pub fn tap_down(addr: &SlotAddress) -> Result<()> {
    crate::backend::Backend::Firecracker.check_host()?;
    if Cmd::new("ip").args(["link", "show", &addr.tap]).succeeds() {
        Cmd::new("ip").args(["link", "del", &addr.tap]).run()?;
    }
    Ok(())
}

/// The first two IPv4 nameservers in a resolv.conf that a guest can reach
/// through the uplink: not loopback (the host's own stub resolver), and not
/// shared address space (100.64.0.0/10, where Tailscale's MagicDNS lives).
// [spec:ars:sem:host.network.host-resolvers]
fn upstream_nameservers(resolv_conf: &str) -> Vec<Ipv4Addr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("nameserver"), Some(ip)) => ip.parse::<Ipv4Addr>().ok(),
                _ => None,
            }
        })
        .filter(|ip| !ip.is_loopback() && !ip.is_link_local() && !is_shared(*ip))
        .take(2)
        .collect()
}

fn is_shared(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

/// The host's upstream resolvers, which the guests reach through the NAT.
// [spec:ars:sem:host.network.host-resolvers]
pub fn host_resolvers() -> Result<Vec<Ipv4Addr>> {
    for file in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            let servers = upstream_nameservers(&text);
            if !servers.is_empty() {
                return Ok(servers);
            }
        }
    }
    bail!("the host has no nameserver a guest could reach through the uplink; set network.dns")
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:def:host.network.slot-link/test]
    #[test]
    fn each_slot_gets_its_own_slash_30() {
        let subnet: Subnet = "172.30.0.0/16".parse().unwrap();
        assert_eq!(
            subnet.slot(0).unwrap(),
            SlotAddress {
                tap: "arsonist0".into(),
                host_ip: "172.30.0.1".parse().unwrap(),
                guest_ip: "172.30.0.2".parse().unwrap(),
                netmask: "255.255.255.252".parse().unwrap(),
                guest_mac: "06:00:ac:1e:00:02".into(),
            }
        );
        let far = subnet.slot(100).unwrap();
        assert_eq!(far.host_ip.to_string(), "172.30.1.145");
        assert_eq!(far.guest_ip.to_string(), "172.30.1.146");
        assert_eq!(far.tap, "arsonist100");
    }

    // [spec:ars:def:host.network.slot-link/test]
    #[test]
    fn subnets_must_fit_and_align() {
        let small: Subnet = "10.9.0.0/29".parse().unwrap();
        for last in 0..=7 {
            assert!(small.contains(Ipv4Addr::new(10, 9, 0, last)));
        }
        assert!(!small.contains(Ipv4Addr::new(10, 9, 0, 8)));
        assert!(!small.contains(Ipv4Addr::new(10, 8, 255, 255)));
        assert!(small.slot(1).is_ok());
        assert!(format!("{:#}", small.slot(2).unwrap_err()).contains("room for 2 slots"));
        assert!("10.9.0.1/24".parse::<Subnet>().is_err());
        assert!("10.9.0.0/31".parse::<Subnet>().is_err());
    }

    #[test]
    fn taps_fit_in_an_interface_name() {
        let subnet: Subnet = "10.0.0.0/8".parse().unwrap();
        let last = subnet.slot((1 << 22) - 1).unwrap();
        assert!(last.tap.len() <= 15, "{}", last.tap);
    }

    fn chain<'a>(rules: &'a str, name: &str) -> &'a str {
        rules
            .split_once(&format!("chain {name} {{"))
            .and_then(|(_, rest)| rest.split_once("\n  }"))
            .map(|(chain, _)| chain)
            .unwrap_or_else(|| panic!("no {name} chain in {rules}"))
    }

    fn cidrs(cidrs: &[&str]) -> Vec<Ipv4Cidr> {
        cidrs.iter().map(|cidr| cidr.parse().unwrap()).collect()
    }

    // [spec:ars:req:host.network.forwarding/test]
    #[test]
    fn guests_only_go_out_through_the_uplink() {
        let rules = nft_ruleset("172.30.0.0/16".parse().unwrap(), "vmbr0", &[], &[]);
        assert!(rules.starts_with("table ip arsonist\ndelete table ip arsonist\n"));
        assert!(rules.contains(r#"iifname "arsonist*" oifname != "vmbr0" drop"#));
        assert!(rules.contains(r#"oifname "arsonist*" iifname != "vmbr0" drop"#));
        assert!(rules.contains(r#"ip saddr 172.30.0.0/16 oifname "vmbr0" masquerade"#));
    }

    // [spec:ars:req:host.network.source-check/test]
    #[test]
    fn guests_only_send_from_their_own_address() {
        let rules = nft_ruleset("172.30.0.0/16".parse().unwrap(), "vmbr0", &[], &[]);
        let prerouting = chain(&rules, "prerouting");
        assert!(prerouting.contains("type filter hook prerouting priority raw;"));
        assert!(prerouting.contains(r#"iifname "arsonist*" fib saddr . iif oif missing drop"#));
        assert!(prerouting.contains(r#"iifname "arsonist*" ip saddr & 0.0.0.3 != 0.0.0.2 drop"#));

        for subnet in ["172.30.0.0/16", "10.0.0.0/8", "192.168.7.0/30"] {
            let subnet: Subnet = subnet.parse().unwrap();
            let last = (1u32 << (32 - subnet.prefix)) / 4 - 1;
            for index in [0, last / 2, last] {
                let slot = subnet.slot(index).unwrap();
                assert_eq!(u32::from(slot.guest_ip) & 3, 2, "{slot:?}");
                assert_eq!(u32::from(slot.host_ip) & 3, 1, "{slot:?}");
            }
        }
    }

    // [spec:ars:req:host.network.destination-isolation/test]
    #[test]
    fn guests_reach_only_public_unicast_destinations() {
        let uplink_networks = cidrs(&["144.76.103.128/26", "192.168.1.0/24"]);
        let rules = nft_ruleset(
            "172.30.0.0/16".parse().unwrap(),
            "vmbr0",
            &uplink_networks,
            &[],
        );
        assert!(
            chain(&rules, "prerouting")
                .contains(r#"iifname "arsonist*" meta mark set meta mark & 0xefffffff"#)
        );
        let forward = chain(&rules, "forward");
        let special = forward
            .lines()
            .find(|line| line.starts_with(r#"    iifname "arsonist*" ip daddr {"#))
            .expect("a special destination drop");
        for cidr in SPECIAL_DESTINATIONS
            .iter()
            .copied()
            .chain(["172.30.0.0/16".parse().unwrap()])
        {
            assert!(
                special.contains(&format!(" {cidr},")) || special.contains(&format!(" {cidr} ")),
                "{cidr}"
            );
        }
        assert!(special.ends_with("} drop"));
        let private = forward
            .lines()
            .find(|line| line.contains("meta mark & 0x10000000 == 0 ip daddr {"))
            .expect("a private destination drop");
        for cidr in PRIVATE_DESTINATIONS
            .iter()
            .copied()
            .chain(["144.76.103.128/26".parse().unwrap()])
        {
            assert!(private.contains(&cidr.to_string()), "{cidr}");
        }
        assert!(!private.contains("192.168.1.0/24"), "{private}");
        assert!(private.starts_with(r#"    iifname "arsonist*" "#) && private.ends_with("} drop"));

        let is_denied = |ip: &str| {
            let ip: Ipv4Addr = ip.parse().unwrap();
            is_special_destination(ip) || is_private_destination(ip)
        };
        for ip in [
            "0.1.2.3",
            "10.1.2.3",
            "100.100.100.100",
            "127.0.0.53",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.19.255.255",
            "203.0.113.9",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
        ] {
            assert!(is_denied(ip), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "223.255.255.255",
        ] {
            assert!(!is_denied(ip), "{ip}");
        }
    }

    // [spec:ars:req:host.network.stack-taps+1/test]
    // [spec:ars:req:network.isolation/test]
    #[test]
    fn guests_reach_stack_units_only_through_translation() {
        let rules = nft_ruleset("172.30.0.0/16".parse().unwrap(), "vmbr0", &[], &[]);
        let forward: Vec<&str> = chain(&rules, "forward")
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("arsonist") || line.contains("arsvc"))
            .collect();
        assert_eq!(
            forward[2..4],
            [
                r#"iifname "arsonist*" oifname "arsvc*" ct status dnat ct direction original accept"#,
                r#"iifname "arsvc*" oifname "arsonist*" ct status dnat ct direction reply accept"#,
            ]
        );
        assert!(forward[..2].iter().all(|line| line.ends_with(" drop")));
        assert!(forward[4..].iter().all(|line| !line.contains("arsvc")));
        assert!(forward.contains(&r#"iifname "arsonist*" oifname != "vmbr0" drop"#));
        assert!(forward.contains(&r#"oifname "arsonist*" iifname != "vmbr0" drop"#));
        assert!(!chain(&rules, "input").contains("arsvc"));
        assert!(chain(&rules, "prerouting").contains("fib saddr . iif oif missing drop"));

        // Nor any stack network or the mesh's devices, with or without the
        // stack table.
        let networks: Vec<Subnet> = ["10.77.0.0/24", "10.79.0.0/24"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let with = nft_ruleset("172.30.0.0/16".parse().unwrap(), "vmbr0", &[], &networks);
        let mesh = [
            r#"iifname "arsonist*" oifname { "arsmesh0", "arswg0" } drop"#,
            r#"iifname { "arsmesh0", "arswg0" } oifname "arsonist*" drop"#,
        ];
        let subnets = [
            r#"iifname "arsonist*" ip daddr { 10.77.0.0/24, 10.79.0.0/24 } drop"#,
            r#"oifname "arsonist*" ip saddr { 10.77.0.0/24, 10.79.0.0/24 } drop"#,
        ];
        let all_forward = |rules: &str| -> Vec<String> {
            chain(rules, "forward")
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with("type "))
                .collect()
        };
        // Before the exception for stack taps, so that it cannot let a
        // translated connection onto a network.
        assert_eq!(all_forward(&rules)[..2], mesh);
        assert_eq!(all_forward(&with)[..4], [&mesh[..], &subnets[..]].concat());
        assert!(all_forward(&with)[4].contains("ct status dnat"));
        // Nothing else changes.
        assert_eq!(all_forward(&rules)[2..], all_forward(&with)[4..]);
        for name in ["prerouting", "input", "postrouting"] {
            assert_eq!(chain(&rules, name), chain(&with, name));
        }
    }

    // [spec:ars:req:host.network.destination-isolation/test]
    #[test]
    fn taps_carry_no_ipv6() {
        let rules = nft_ipv6_ruleset();
        assert!(rules.starts_with("table ip6 arsonist\ndelete table ip6 arsonist\n"));
        assert!(chain(&rules, "input").contains(r#"iifname "arsonist*" drop"#));
        let forward = chain(&rules, "forward");
        assert!(forward.contains(r#"iifname "arsonist*" drop"#));
        assert!(forward.contains(r#"oifname "arsonist*" drop"#));
    }

    // [spec:ars:req:host.network.destination-isolation/test]
    #[test]
    fn uplink_networks_are_its_link_routes() {
        let routes = "144.76.103.128/26 proto kernel src 144.76.103.150 \n\
                      144.76.103.129 proto static \n\
                      default proto static \n";
        assert_eq!(
            link_networks(routes),
            cidrs(&["144.76.103.128/26", "144.76.103.129/32"])
        );
        assert_eq!(
            disjoint(cidrs(&[
                "192.168.1.0/24",
                "192.168.0.0/16",
                "10.0.0.0/8",
                "192.168.0.0/16"
            ])),
            cidrs(&["10.0.0.0/8", "192.168.0.0/16"])
        );
    }

    // [spec:ars:sem:host.network.uplink/test]
    #[test]
    fn the_uplink_is_the_default_routes_interface() {
        let routes = "default via 144.76.103.129 dev vmbr0 proto kernel onlink \n";
        assert_eq!(default_route_interface(routes), Some("vmbr0"));
        assert_eq!(default_route_interface("10.0.0.0/8 dev eth1\n"), None);
    }

    // [spec:ars:sem:host.network.host-resolvers/test]
    #[test]
    fn resolvers_guests_cannot_reach_are_skipped() {
        let conf = "nameserver 127.0.0.53\nnameserver 100.100.100.100\nnameserver 192.168.1.1\n# x\nnameserver ::1\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(
            upstream_nameservers(conf),
            [
                "192.168.1.1".parse::<Ipv4Addr>().unwrap(),
                "1.1.1.1".parse().unwrap()
            ]
        );
    }
}
