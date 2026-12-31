//! Per-run network modes for on-demand sandboxes: `none`, `egress`, and
//! `allowlist` (IPv4 CIDRs and host-resolved hostnames).

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

use anyhow::{Context, Result, bail, ensure};

use arsonist_base::cmd::Cmd;
use arsonist_config::backend::Backend;

use crate::net::ALLOWED_MARK;

pub use arsonist_base::net::Ipv4Cidr;
pub use arsonist_client::NetworkMode;

// [spec:ars:req:sandbox.network]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedNetwork {
    None,
    Egress,
    Allowlist(Vec<Ipv4Cidr>),
}

impl ResolvedNetwork {
    pub fn resolve(mode: &NetworkMode) -> Result<Self> {
        Self::resolve_with(mode, |host| {
            let addrs = (host, 443)
                .to_socket_addrs()
                .with_context(|| format!("resolving allowlist host {host:?}"))?;
            Ok(addrs
                .filter_map(|addr| match addr.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .collect())
        })
    }

    pub fn resolve_with(
        mode: &NetworkMode,
        mut resolve_host: impl FnMut(&str) -> Result<Vec<Ipv4Addr>>,
    ) -> Result<Self> {
        match mode {
            NetworkMode::None => Ok(Self::None),
            NetworkMode::Egress => Ok(Self::Egress),
            NetworkMode::Allowlist { cidrs, hosts } => {
                let mut entries = Vec::new();
                for raw in cidrs {
                    let cidr: Ipv4Cidr = raw.parse()?;
                    if !entries.contains(&cidr) {
                        entries.push(cidr);
                    }
                }
                for host in hosts {
                    let host = host.trim();
                    ensure!(!host.is_empty(), "allowlist host must not be empty");
                    ensure!(
                        !host.contains('/') && !host.contains(':') && !host.contains(' '),
                        "invalid allowlist hostname {host:?}"
                    );
                    let ips = resolve_host(host)?;
                    if ips.is_empty() {
                        bail!("allowlist host {host:?} resolved to no IPv4 addresses");
                    }
                    for ip in ips {
                        let cidr = Ipv4Cidr::host(ip);
                        if !entries.contains(&cidr) {
                            entries.push(cidr);
                        }
                    }
                }
                ensure!(
                    !entries.is_empty(),
                    "allowlist network mode requires at least one CIDR or resolvable host"
                );
                Ok(Self::Allowlist(entries))
            }
        }
    }

    pub fn allows(&self, ip: Ipv4Addr) -> bool {
        match self {
            Self::None => false,
            Self::Egress => true,
            Self::Allowlist(cidrs) => cidrs.iter().any(|c| c.contains(ip)),
        }
    }
}

fn slot_table_name(tap: &str) -> String {
    format!("arsonist_slot_{tap}")
}

/// Per-slot nftables ruleset enforcing an IPv4 allowlist on `tap` ahead of the
/// global `arsonist` forward table. Traffic to a listed destination, and every
/// packet of a connection already let through, carries [`ALLOWED_MARK`],
/// without which the global table drops private destinations. A resolver the
/// run did not list therefore has to be public, as it does for `egress`.
// [spec:ars:req:sandbox.network]
// [spec:ars:req:host.network.destination-isolation]
pub fn slot_allowlist_ruleset(tap: &str, allowed: &[Ipv4Cidr], dns: &[Ipv4Addr]) -> String {
    let table = slot_table_name(tap);
    let allowed_mark = format!("meta mark set meta mark | {ALLOWED_MARK:#010x}");
    let cidrs: Vec<String> = allowed.iter().map(ToString::to_string).collect();
    let dns_rules = if dns.is_empty() {
        String::new()
    } else {
        let servers: Vec<String> = dns.iter().map(ToString::to_string).collect();
        let set = servers.join(", ");
        format!(
            "        iifname \"{tap}\" ip daddr {{ {set} }} udp dport 53 accept\n\
             iifname \"{tap}\" ip daddr {{ {set} }} tcp dport 53 accept\n"
        )
    };
    format!(
        "\
table ip {table}
delete table ip {table}

table ip {table} {{
    chain forward {{
        type filter hook forward priority -1; policy accept;
        iifname \"{tap}\" ct state established,related {allowed_mark} accept
        iifname \"{tap}\" ip daddr {{ {} }} {allowed_mark} accept
{dns_rules}        iifname \"{tap}\" drop
    }}
}}
",
        cidrs.join(", ")
    )
}

// [spec:ars:req:sandbox.network]
pub fn apply_slot_allowlist(tap: &str, allowed: &[Ipv4Cidr], dns: &[Ipv4Addr]) -> Result<()> {
    Backend::Firecracker.check_host()?;
    Cmd::new("nft")
        .args(["-f", "-"])
        .stdin(slot_allowlist_ruleset(tap, allowed, dns))
        .run()?;
    Ok(())
}

// [spec:ars:req:sandbox.network]
pub fn remove_slot_allowlist(tap: &str) -> Result<()> {
    Backend::Firecracker.check_host()?;
    Cmd::new("nft")
        .args(["delete", "table", "ip", &slot_table_name(tap)])
        .ok_codes(&[1])
        .run()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.network/test]
    #[test]
    fn network_modes_resolve_and_filter_destinations() {
        assert!(
            !ResolvedNetwork::resolve(&NetworkMode::None)
                .unwrap()
                .allows(Ipv4Addr::new(1, 1, 1, 1))
        );
        assert!(
            ResolvedNetwork::resolve(&NetworkMode::Egress)
                .unwrap()
                .allows(Ipv4Addr::new(1, 1, 1, 1))
        );

        let mode = NetworkMode::Allowlist {
            cidrs: vec!["203.0.113.0/24".into(), "198.51.100.7".into()],
            hosts: vec!["api.example".into()],
        };
        let resolved = ResolvedNetwork::resolve_with(&mode, |host| {
            assert_eq!(host, "api.example");
            Ok(vec![Ipv4Addr::new(93, 184, 216, 34)])
        })
        .unwrap();

        assert!(resolved.allows(Ipv4Addr::new(203, 0, 113, 42)));
        assert!(resolved.allows(Ipv4Addr::new(198, 51, 100, 7)));
        assert!(resolved.allows(Ipv4Addr::new(93, 184, 216, 34)));
        assert!(!resolved.allows(Ipv4Addr::new(198, 51, 100, 8)));
        assert!(!resolved.allows(Ipv4Addr::new(8, 8, 8, 8)));

        let empty = NetworkMode::Allowlist {
            cidrs: vec![],
            hosts: vec![],
        };
        assert!(ResolvedNetwork::resolve(&empty).is_err());
        let bad_cidr = NetworkMode::Allowlist {
            cidrs: vec!["1.2.3.4/33".into()],
            hosts: vec![],
        };
        assert!(ResolvedNetwork::resolve(&bad_cidr).is_err());

        let ResolvedNetwork::Allowlist(cidrs) = resolved else {
            panic!("expected allowlist");
        };
        let rules = slot_allowlist_ruleset("arsonist9", &cidrs, &[Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(rules.contains("table ip arsonist_slot_arsonist9"));
        assert!(rules.contains("203.0.113.0/24"));
        assert!(rules.contains("93.184.216.34/32"));
        assert!(rules.contains("udp dport 53 accept"));
        assert!(rules.contains("iifname \"arsonist9\" drop"));
    }

    // [spec:ars:req:host.network.destination-isolation/test]
    #[test]
    fn only_listed_destinations_carry_the_allowed_mark() {
        let listed = ["10.1.0.0/16".parse().unwrap()];
        let rules = slot_allowlist_ruleset("arsonist9", &listed, &[Ipv4Addr::new(192, 168, 1, 1)]);
        let mark = "meta mark set meta mark | 0x10000000 accept";
        assert!(rules.contains(&format!(
            "iifname \"arsonist9\" ct state established,related {mark}"
        )));
        assert!(rules.contains(&format!(
            "iifname \"arsonist9\" ip daddr {{ 10.1.0.0/16 }} {mark}"
        )));
        let resolvers: Vec<&str> = rules.lines().filter(|l| l.contains("dport 53")).collect();
        assert_eq!(resolvers.len(), 2);
        assert!(resolvers.iter().all(|line| !line.contains("mark")));
        assert!(rules.find("10.1.0.0/16").unwrap() < rules.find("dport 53").unwrap());
    }
}
