//! Windows Host Networking Service (HNS / `computenetwork.dll`) NAT network
//! and Virtual Filtering Platform (VFP) outbound ACL enforcement for
//! `none`, `egress`, and `allowlist` policies.

use std::net::Ipv4Addr;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    net::{SlotAddress, Subnet},
    sandbox::network::{Ipv4Cidr, ResolvedNetwork},
};

pub const HNS_NETWORK_NAME: &str = "arsonist-nat";

/// Derive a stable RFC 4122 UUID string for a named HNS NAT network so every
/// slot and sandbox shares one host NAT switch.
pub fn hns_network_id(name: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"arsonist-hns-network:");
    h.update(name.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize()[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Discover non-loopback IPv4 addresses bound to this host so VFP ACLs deny
/// guest traffic to host interfaces at highest priority.
#[cfg(windows)]
pub fn host_ipv4_addresses() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Ok(output) = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetIPAddress -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress) -join \"`n\"",
        ])
        .output()
        && output.status.success()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Ok(ip) = line.trim().parse::<Ipv4Addr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

const PRIO_DENY_PROTECTED: u16 = 100;
const PRIO_ALLOW_EGRESS: u16 = 200;
const PRIO_DENY_DEFAULT: u16 = 300;

/// Single outbound VFP ACL rule embedded in an HNS endpoint `Policies` list.
// [spec:ars:req:arrowslit.isolation.network]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfpAclRule {
    #[serde(rename = "Type")]
    pub kind: String,
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "Direction")]
    pub direction: String,
    #[serde(rename = "RemoteAddresses")]
    pub remote_addresses: String,
    #[serde(rename = "Priority")]
    pub priority: u16,
}

impl VfpAclRule {
    fn outbound(action: &str, remote_cidr: String, priority: u16) -> Self {
        Self {
            kind: "ACL".into(),
            action: action.into(),
            direction: "Out".into(),
            remote_addresses: remote_cidr,
            priority,
        }
    }
}

/// Build the HNS NAT network JSON document for Arsonist's slot subnet.
pub fn build_hns_network_document(name: &str, subnet: Subnet) -> Result<Value> {
    let first = subnet.slot(0)?;
    Ok(json!({
        "SchemaVersion": { "Major": 2, "Minor": 0 },
        "Name": name,
        "Type": "NAT",
        "Ipams": [{
            "Subnets": [{
                "IpAddressPrefix": subnet.to_string(),
                "Routes": [{
                    "NextHop": first.host_ip.to_string(),
                    "DestinationPrefix": "0.0.0.0/0",
                }]
            }]
        }]
    }))
}

/// Synthesize priority-ordered outbound VFP ACL rules enforcing `policy`
/// outside the guest. Always denies host IPs, the slot subnet, loopback,
/// link-local, multicast, and broadcast at highest priority.
// [spec:ars:req:arrowslit.isolation.network]
pub fn build_vfp_acl_rules(
    subnet: Subnet,
    host_ips: &[Ipv4Addr],
    policy: &ResolvedNetwork,
) -> Option<Vec<VfpAclRule>> {
    if matches!(policy, ResolvedNetwork::None) {
        return None;
    }
    let mut rules = vec![
        VfpAclRule::outbound("Block", "127.0.0.0/8".into(), PRIO_DENY_PROTECTED),
        VfpAclRule::outbound("Block", "169.254.0.0/16".into(), PRIO_DENY_PROTECTED),
        VfpAclRule::outbound("Block", "224.0.0.0/4".into(), PRIO_DENY_PROTECTED),
        VfpAclRule::outbound("Block", "255.255.255.255/32".into(), PRIO_DENY_PROTECTED),
        VfpAclRule::outbound("Block", subnet.to_string(), PRIO_DENY_PROTECTED),
    ];
    for ip in host_ips {
        rules.push(VfpAclRule::outbound(
            "Block",
            format!("{ip}/32"),
            PRIO_DENY_PROTECTED,
        ));
    }
    match policy {
        ResolvedNetwork::None => unreachable!(),
        ResolvedNetwork::Egress => {
            rules.push(VfpAclRule::outbound(
                "Allow",
                "0.0.0.0/0".into(),
                PRIO_ALLOW_EGRESS,
            ));
        }
        ResolvedNetwork::Allowlist(allowed) => {
            for cidr in allowed {
                rules.push(VfpAclRule::outbound(
                    "Allow",
                    cidr.to_string(),
                    PRIO_ALLOW_EGRESS,
                ));
            }
            rules.push(VfpAclRule::outbound(
                "Block",
                "0.0.0.0/0".into(),
                PRIO_DENY_DEFAULT,
            ));
        }
    }
    Some(rules)
}

/// Build the HNS endpoint creation JSON, or `None` when `policy` is `None`.
// [spec:ars:req:arrowslit.isolation.network]
pub fn build_endpoint_document(
    network_id: &str,
    endpoint_name: &str,
    addr: &SlotAddress,
    subnet: Subnet,
    host_ips: &[Ipv4Addr],
    dns: &[Ipv4Addr],
    policy: &ResolvedNetwork,
) -> Result<Option<Value>> {
    let Some(rules) = build_vfp_acl_rules(subnet, host_ips, policy) else {
        return Ok(None);
    };
    arrowslit::validate_uuid(network_id)?;
    let policies: Vec<Value> = rules
        .iter()
        .map(|rule| {
            json!({
                "Type": "ACL",
                "Settings": rule,
            })
        })
        .collect();
    let dns_list: Vec<String> = dns.iter().map(ToString::to_string).collect();
    Ok(Some(json!({
        "SchemaVersion": { "Major": 2, "Minor": 0 },
        "Name": endpoint_name,
        "HostComputeNetwork": network_id,
        "MacAddress": addr.guest_mac.replace(':', "-"),
        "IpConfigurations": [{
            "IpAddress": addr.guest_ip.to_string(),
            "PrefixLength": 30,
        }],
        "Routes": [{
            "NextHop": addr.host_ip.to_string(),
            "DestinationPrefix": "0.0.0.0/0",
        }],
        "Dns": {
            "ServerList": dns_list,
        },
        "Policies": policies,
    })))
}

/// Evaluate priority-ordered VFP ACL rules against destination `dest`.
/// Lower numeric priority wins, matching Windows VFP evaluation order.
pub fn evaluate_vfp_rules(rules: &[VfpAclRule], dest: Ipv4Addr) -> bool {
    let mut ordered: Vec<&VfpAclRule> = rules.iter().collect();
    ordered.sort_by_key(|r| r.priority);
    for rule in ordered {
        if let Ok(cidr) = rule.remote_addresses.parse::<Ipv4Cidr>()
            && cidr.contains(dest)
        {
            return rule.action.eq_ignore_ascii_case("Allow");
        }
    }
    false
}

#[cfg(windows)]
pub use arrowslit::hcn::{HcnApi, HnsEndpointLease};

/// Allocate an HNS endpoint on Windows when `policy` permits outbound traffic,
/// returning `None` for `ResolvedNetwork::None`. A same-named endpoint is
/// first removed: callers name each endpoint for the boot directory they
/// have just cleared.
// [spec:ars:req:arrowslit.lifecycle.recovery]
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn allocate_hns_endpoint(
    network_id: &str,
    network_name: &str,
    endpoint_id: &str,
    endpoint_name: &str,
    addr: &SlotAddress,
    subnet: Subnet,
    host_ips: &[Ipv4Addr],
    dns: &[Ipv4Addr],
    policy: &ResolvedNetwork,
) -> Result<Option<HnsEndpointLease>> {
    let Some(ep_doc) = build_endpoint_document(
        network_id,
        endpoint_name,
        addr,
        subnet,
        host_ips,
        dns,
        policy,
    )?
    else {
        return Ok(None);
    };
    let net_doc = build_hns_network_document(network_name, subnet)?;
    let api = HcnApi::load()?;
    // Only a boot whose process died leaves an endpoint of this name: a live
    // one holds the boot directory its caller has just cleared.
    let stale = api.delete_endpoints_named(endpoint_name)?;
    if stale > 0 {
        crate::warn!("removed {stale} HNS endpoint(s) named {endpoint_name} that a dead boot left");
    }
    let lease = api.create_endpoint(
        network_id,
        &net_doc.to_string(),
        endpoint_id,
        &ep_doc.to_string(),
    )?;
    Ok(Some(lease))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.isolation.network/test]
    #[test]
    fn vfp_acls_enforce_none_egress_and_allowlist() {
        let subnet: Subnet = "172.30.0.0/16".parse().unwrap();
        let addr = subnet.slot(0).unwrap();
        let host_ips = [Ipv4Addr::new(192, 168, 1, 10)];
        let net_id = "11111111-2222-4333-8444-555555555555";

        // NetworkMode::None attaches no HNS endpoint at all.
        assert!(
            build_endpoint_document(
                net_id,
                "win-1",
                &addr,
                subnet,
                &host_ips,
                &[],
                &ResolvedNetwork::None,
            )
            .unwrap()
            .is_none()
        );

        // Egress permits internet while denying host, slots, loopback, link-local, broadcast.
        let egress = build_vfp_acl_rules(subnet, &host_ips, &ResolvedNetwork::Egress).unwrap();
        assert!(evaluate_vfp_rules(&egress, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!evaluate_vfp_rules(&egress, Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!evaluate_vfp_rules(
            &egress,
            Ipv4Addr::new(169, 254, 169, 254)
        ));
        assert!(!evaluate_vfp_rules(&egress, Ipv4Addr::new(172, 30, 0, 6)));
        assert!(!evaluate_vfp_rules(&egress, Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!evaluate_vfp_rules(&egress, Ipv4Addr::BROADCAST));

        // Allowlist denies arbitrary internet and still blocks host/slot even if overlapping.
        let allow = build_vfp_acl_rules(
            subnet,
            &host_ips,
            &ResolvedNetwork::Allowlist(vec![
                "203.0.113.0/24".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
            ]),
        )
        .unwrap();
        assert!(evaluate_vfp_rules(&allow, Ipv4Addr::new(203, 0, 113, 42)));
        assert!(!evaluate_vfp_rules(&allow, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!evaluate_vfp_rules(&allow, Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!evaluate_vfp_rules(&allow, Ipv4Addr::new(172, 30, 0, 2)));

        let ep = build_endpoint_document(
            net_id,
            "win-1",
            &addr,
            subnet,
            &host_ips,
            &[Ipv4Addr::new(1, 1, 1, 1)],
            &ResolvedNetwork::Egress,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ep["HostComputeNetwork"], net_id);
        assert_eq!(ep["IpConfigurations"][0]["IpAddress"], "172.30.0.2");
    }
}
