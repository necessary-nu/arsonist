//! The stack table's rules for the publish proxy. The proxy runs in a
//! network namespace of its own, behind a veth whose host side is named
//! like a unit's tap and holds a block of `stacks.subnet`, so that a tls
//! publish reaches it as a tcp publish reaches a unit: translated by the
//! publish chain, forwarded, never delivered to the host. The proxy opens
//! its connections to units from the clients' addresses, so the rules let
//! its veth send under any source to the tls units' ports alone, and mark
//! those connections so that the units' answers, addressed to the clients,
//! reach the proxy.

use std::net::Ipv4Addr;

use anyhow::{Result, bail};

use super::address::{Assignments, unit_address};
use super::config::Stacks;
use super::network::{UnitRules, one_or_set, port_matches, quoted};
use super::tls_routes::Routes;

/// The connection mark bit the proxy's connections carry, and the packet
/// mark bit their answers get. Bit 28 is the slot table's allowlist mark.
pub const PUBLISH_MARK: u32 = 0x2000_0000;

/// The route table, and the preference of the rule that looks it up, that
/// send answers to the proxy: on the host, by [`PUBLISH_MARK`], to the
/// proxy's veth; in the proxy's namespace, from its veth, to itself. The
/// rule comes before the main table's and Tailscale's (5210 on).
pub const PUBLISH_TABLE: u32 = 1443;

/// The preference of the host's rule for the kernel's reverse-path filter,
/// ahead of [`PUBLISH_TABLE`]'s. Where the host sets `src_valid_mark`, the
/// filter looks up the way back to a unit with its answer's mark, as if from
/// the device the answer leaves by, the proxy's veth. The main table names
/// the unit's tap; [`PUBLISH_TABLE`] would name the veth, and a strict filter
/// on the tap would drop the answer.
pub const REVERSE_PREF: u32 = 1442;

/// The proxy as the firewall sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRules {
    pub tap: String,
    pub guest: Ipv4Addr,
    /// The host ports published as tls, which the publish chain sends to
    /// the proxy's address on the same port.
    pub ports: Vec<u16>,
}

impl ProxyRules {
    /// The proxy for `routes`, which needs one only if they route a port.
    // [spec:ars:req:stack.network.tls]
    pub fn new(
        stacks: &Stacks,
        assignments: &Assignments,
        routes: &Routes,
    ) -> Result<Option<ProxyRules>> {
        if routes.ports.is_empty() {
            return Ok(None);
        }
        let Some(block) = assignments.publish_block() else {
            bail!(
                "tls publishes are registered but the publish proxy has no block; run stack up again"
            );
        };
        let link = unit_address(stacks, block)?.link;
        Ok(Some(ProxyRules {
            tap: link.tap,
            guest: link.guest_ip,
            ports: routes.ports.keys().copied().collect(),
        }))
    }

    fn ports(&self) -> String {
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        one_or_set(&ports)
    }
}

/// The tls units' guest addresses and ports, as `address . port` elements.
fn targets(units: &[UnitRules]) -> Vec<String> {
    let mut found: Vec<String> = units
        .iter()
        .flat_map(|u| {
            u.tls
                .iter()
                .map(move |p| format!("{} . {}", u.guest, p.port))
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Before the source checks: what the proxy's veth sends under a client's
/// address, which goes only to a tls unit's guest address and port.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.isolation+1]
pub(super) fn proxy_source_rules(proxy: Option<&ProxyRules>, units: &[UnitRules]) -> String {
    let Some(proxy) = proxy else {
        return String::new();
    };
    match targets(units).as_slice() {
        [] => String::new(),
        targets => format!(
            "    iifname \"{}\" ip daddr . tcp dport {{ {} }} accept\n",
            proxy.tap,
            targets.join(", ")
        ),
    }
}

/// Translates a new connection to a tls host port on the host's own
/// addresses to the proxy, from wherever a tcp publish is reachable.
// [spec:ars:req:stack.network.tls]
pub(super) fn proxy_publish_rules(sources: &[String], proxy: Option<&ProxyRules>) -> String {
    let Some(proxy) = proxy else {
        return String::new();
    };
    format!(
        "    iifname {} fib daddr type local tcp dport {} dnat to {}\n",
        one_or_set(sources),
        proxy.ports(),
        proxy.guest
    )
}

/// Marks the connections the proxy opens, then each answer to one, so that
/// the host's [`PUBLISH_TABLE`] routes the answer to the proxy.
// [spec:ars:req:stack.network.tls]
pub(super) fn steer_chain(proxy: Option<&ProxyRules>) -> String {
    let Some(proxy) = proxy else {
        return String::new();
    };
    format!(
        r#"  chain steer {{
    type filter hook prerouting priority mangle; policy accept;
    iifname "{tap}" ct state new ct mark set ct mark | {PUBLISH_MARK:#010x}
    iifname "{prefix}*" ct direction reply ct mark & {PUBLISH_MARK:#010x} == {PUBLISH_MARK:#010x} meta mark set meta mark | {PUBLISH_MARK:#010x}
  }}
"#,
        tap = proxy.tap,
        prefix = super::address::TAP_PREFIX,
    )
}

/// Connections the publish chain translated to the proxy, from the sources
/// a tcp publish takes; then the proxy's own, to the tls units' ports.
// [spec:ars:req:stack.network.tls]
pub(super) fn proxy_forward_rules(
    sources: &[String],
    proxy: Option<&ProxyRules>,
    units: &[UnitRules],
) -> String {
    let Some(proxy) = proxy else {
        return String::new();
    };
    let mut rules = format!(
        "    iifname {} oifname \"{}\" ip daddr {} tcp dport {} ct status dnat accept\n",
        one_or_set(sources),
        proxy.tap,
        proxy.guest,
        proxy.ports()
    );
    for unit in units.iter().filter(|u| !u.tls.is_empty()) {
        for ports in port_matches(unit.tls.iter().map(|p| p.guest())) {
            rules += &format!(
                "    iifname \"{}\" oifname \"{}\" ip daddr {} {ports} ct state new accept\n",
                proxy.tap, unit.tap, unit.guest
            );
        }
    }
    rules
}

/// The devices whose packets to a unit's tap skip the reverse-path check:
/// the mesh's, whose sources may route back through either, and the
/// proxy's veth, which sends under its clients' addresses.
pub(super) fn unchecked_sources(mesh: &[&str], proxy: Option<&ProxyRules>) -> String {
    let mut devices: Vec<&str> = mesh.to_vec();
    devices.extend(proxy.map(|p| p.tap.as_str()));
    one_or_set(&quoted(devices))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::Config;
    use crate::stack::file::Stack;
    use crate::stack::network::{stack_ruleset, unit_rules};
    use crate::stack::networks::RemoteMembers;
    use crate::stack::testing::{DIGEST, chain};

    const GRANT: &str = r#"
[stacks.grants.cicada]
publish = ["80/tcp", "443/tls", "8443/tls", "7842/udp"]
server_names = { ui = ["ci.example.com"], relay = ["relay.ci.example.com"] }
tls_default = { 443 = "ui" }
egress = true
vcpus = 8
memory = "8G"
"#;

    /// cicada's stack with the ui and relay sharing 443, the relay also on
    /// 8443 and 7842/udp, and the server on plain 80, as the firewall
    /// rules them.
    fn cicada() -> String {
        let config = Config::parse(
            &format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\n{GRANT}"),
            Path::new("c.toml"),
            16,
        )
        .unwrap();
        let stack = Stack::parse(
            &format!(
                r#"name = "cicada"
[services.server]
image = "x@{DIGEST}"
address = "172.31.0.2"
network = "egress"
publish = ["80/tcp"]
[services.ui]
image = "x@{DIGEST}"
address = "172.31.0.6"
publish = ["443/tls"]
[services.relay]
image = "x@{DIGEST}"
address = "172.31.0.10"
publish = ["443:3340/tls", "8443:3340/tls", "7842/udp"]
"#
            ),
            Path::new("/srv/stack.toml"),
        )
        .unwrap();
        let stacks = config.stacks().unwrap();
        let mut assignments = Assignments::default();
        assignments.register(&stack, stacks.subnet).unwrap();
        assert_eq!(assignments.register_publish(stacks.subnet).unwrap(), 3);
        let units = unit_rules(&config, &[stack], &assignments, &RemoteMembers::new()).unwrap();
        let (routes, _) = Routes::build(stacks, &units).unwrap();
        let proxy = ProxyRules::new(stacks, &assignments, &routes)
            .unwrap()
            .unwrap();
        assert_eq!(
            (proxy.tap.as_str(), proxy.guest),
            ("arsvc3", Ipv4Addr::new(172, 31, 0, 14))
        );
        let uplink = ["144.76.103.128/26".parse().unwrap()];
        stack_ruleset(stacks.subnet, "vmbr0", &uplink, &[], &units, Some(&proxy))
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn tls_ports_are_translated_to_the_proxy() {
        let rules = cicada();
        let local = r#"iifname { "vmbr0", "arsonist*", "arsvc*" } fib daddr type local"#;
        assert_eq!(
            chain(&rules, "publish"),
            [
                format!("{local} tcp dport {{ 443, 8443 }} dnat to 172.31.0.14"),
                format!("{local} udp dport 7842 dnat to 172.31.0.10:7842"),
                format!("{local} tcp dport 80 dnat to 172.31.0.2:80"),
            ]
        );
        let forward = chain(&rules, "forward");
        let from = r#"iifname { "vmbr0", "arsonist*", "arsvc0" }"#;
        for rule in [
            format!(r#"{from} oifname "arsvc3" ip daddr 172.31.0.14 tcp dport {{ 443, 8443 }} ct status dnat accept"#),
            r#"iifname "arsvc3" oifname "arsvc1" ip daddr 172.31.0.6 tcp dport 443 ct state new accept"#.into(),
            r#"iifname "arsvc3" oifname "arsvc2" ip daddr 172.31.0.10 tcp dport 3340 ct state new accept"#.into(),
            format!(r#"{from} oifname "arsvc0" ip daddr 172.31.0.2 tcp dport 80 ct status dnat accept"#),
            format!(r#"{from} oifname "arsvc2" ip daddr 172.31.0.10 udp dport 7842 ct status dnat accept"#),
        ] {
            assert!(forward.contains(&rule.as_str()), "{rule} in {forward:#?}");
        }
        assert!(
            !forward
                .iter()
                .any(|r| r.contains("dport 443 ct status dnat") && r.contains("arsvc1"))
        );
    }

    // [spec:ars:req:stack.network.tls/test]
    // [spec:ars:req:stack.network.isolation+1/test]
    #[test]
    fn the_proxy_sends_as_clients_to_tls_only() {
        let rules = cicada();
        assert_eq!(
            chain(&rules, "sources"),
            [
                r#"iifname "arsvc3" ip daddr . tcp dport { 172.31.0.10 . 3340, 172.31.0.6 . 443 } accept"#,
                r#"iifname "arsvc*" fib saddr . iif oif missing drop"#,
                r#"iifname "arsvc*" ip saddr & 0.0.0.3 != 0.0.0.2 drop"#,
                r#"iifname "arsvc*" iifname . ip saddr != { "arsvc3" . 172.31.0.14, "arsvc2" . 172.31.0.10, "arsvc0" . 172.31.0.2, "arsvc1" . 172.31.0.6 } drop"#,
            ]
        );
        let forward = chain(&rules, "forward");
        assert_eq!(
            forward[2],
            r#"oifname "arsvc*" iifname != { "arsmesh0", "arswg0", "arsvc3" } fib saddr . iif oif missing drop"#
        );
        assert_eq!(
            chain(&rules, "steer"),
            [
                r#"iifname "arsvc3" ct state new ct mark set ct mark | 0x20000000"#,
                r#"iifname "arsvc*" ct direction reply ct mark & 0x20000000 == 0x20000000 meta mark set meta mark | 0x20000000"#,
            ]
        );
        assert!(rules.contains("chain steer {\n    type filter hook prerouting priority mangle;"));
        // The proxy reaches nothing but the tls units' ports: no other
        // accept names its veth as where a connection comes from.
        let from_proxy: Vec<&&str> = forward
            .iter()
            .filter(|r| r.contains(r#"iifname "arsvc3""#))
            .collect();
        assert_eq!(from_proxy.len(), 2, "{from_proxy:#?}");
        assert!(chain(&rules, "input").iter().all(|r| !r.contains("arsvc3")));
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn without_tls_ports_there_is_no_proxy() {
        let stacks = Config::parse(
            &format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\n"),
            Path::new("c.toml"),
            16,
        )
        .unwrap()
        .stacks
        .unwrap();
        let assignments = Assignments::default();
        assert_eq!(
            ProxyRules::new(&stacks, &assignments, &Routes::default()).unwrap(),
            None
        );
        let mut routes = Routes::default();
        routes.ports.insert(443, Default::default());
        let e = format!(
            "{:#}",
            ProxyRules::new(&stacks, &assignments, &routes).unwrap_err()
        );
        assert!(e.contains("the publish proxy has no block"), "{e}");
        assert_eq!(steer_chain(None), "");
        assert_eq!(
            unchecked_sources(&["arsmesh0", "arswg0"], None),
            r#"{ "arsmesh0", "arswg0" }"#
        );
    }
}
