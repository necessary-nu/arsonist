//! Windows Host Networking Service (HNS / `computenetwork.dll`) NAT network
//! and Virtual Filtering Platform (VFP) outbound ACL enforcement for
//! `none`, `egress`, and `allowlist` policies.

use std::net::Ipv4Addr;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    net::{SlotAddress, Subnet},
    sandbox::network::{Ipv4Cidr, ResolvedNetwork},
};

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
mod hcn {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::{HMODULE, LocalFree};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::{build_endpoint_document, build_hns_network_document};
    use crate::{
        net::{SlotAddress, Subnet},
        sandbox::network::ResolvedNetwork,
        windows::hv_socket::parse_guid_bytes,
    };

    type HcnNetwork = *mut c_void;
    type HcnEndpoint = *mut c_void;
    type Hresult = i32;

    type FnCreateNetwork = unsafe extern "system" fn(
        *const [u8; 16],
        *const u16,
        *mut HcnNetwork,
        *mut *mut u16,
    ) -> Hresult;
    type FnCloseNetwork = unsafe extern "system" fn(HcnNetwork) -> Hresult;
    type FnCreateEndpoint = unsafe extern "system" fn(
        HcnNetwork,
        *const [u8; 16],
        *const u16,
        *mut HcnEndpoint,
        *mut *mut u16,
    ) -> Hresult;
    type FnDeleteEndpoint = unsafe extern "system" fn(*const [u8; 16], *mut *mut u16) -> Hresult;
    type FnCloseEndpoint = unsafe extern "system" fn(HcnEndpoint) -> Hresult;

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    unsafe fn take_hcn_string(ptr: *mut u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            LocalFree(ptr as *mut c_void);
            text
        }
    }

    pub struct HcnApi {
        _module: HMODULE,
        create_network: FnCreateNetwork,
        close_network: FnCloseNetwork,
        create_endpoint: FnCreateEndpoint,
        delete_endpoint: FnDeleteEndpoint,
        close_endpoint: FnCloseEndpoint,
    }

    impl HcnApi {
        pub fn load() -> Result<Self> {
            let dll = wide("computenetwork.dll");
            let module = unsafe { LoadLibraryW(dll.as_ptr()) };
            if module.is_null() {
                bail!(
                    "computenetwork.dll is unavailable: {}",
                    std::io::Error::last_os_error()
                );
            }
            unsafe fn sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
                let p = unsafe { GetProcAddress(module, name.as_ptr()) };
                if p.is_none() {
                    bail!(
                        "computenetwork.dll missing export {}",
                        String::from_utf8_lossy(name)
                    );
                }
                Ok(unsafe { std::mem::transmute_copy(&p) })
            }
            unsafe {
                Ok(Self {
                    _module: module,
                    create_network: sym(module, b"HcnCreateNetwork\0")?,
                    close_network: sym(module, b"HcnCloseNetwork\0")?,
                    create_endpoint: sym(module, b"HcnCreateEndpoint\0")?,
                    delete_endpoint: sym(module, b"HcnDeleteEndpoint\0")?,
                    close_endpoint: sym(module, b"HcnCloseEndpoint\0")?,
                })
            }
        }

        pub fn create_endpoint(
            &self,
            network_id: &str,
            network_name: &str,
            endpoint_id: &str,
            endpoint_name: &str,
            addr: &SlotAddress,
            subnet: Subnet,
            host_ips: &[std::net::Ipv4Addr],
            dns: &[std::net::Ipv4Addr],
            policy: &ResolvedNetwork,
        ) -> Result<Option<HnsEndpointLease<'_>>> {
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
            let net_guid = parse_guid_bytes(network_id)?;
            let ep_guid = parse_guid_bytes(endpoint_id)?;
            let net_doc = build_hns_network_document(network_name, subnet)?;
            let net_doc_w = wide(&net_doc.to_string());
            let mut net_handle: HcnNetwork = ptr::null_mut();
            let mut err_doc: *mut u16 = ptr::null_mut();
            let hr = unsafe {
                (self.create_network)(&net_guid, net_doc_w.as_ptr(), &mut net_handle, &mut err_doc)
            };
            let detail = unsafe { take_hcn_string(err_doc) };
            if hr < 0 {
                bail!("HcnCreateNetwork failed (0x{:08x}): {detail}", hr as u32);
            }
            let ep_doc_w = wide(&ep_doc.to_string());
            let mut ep_handle: HcnEndpoint = ptr::null_mut();
            let mut ep_err: *mut u16 = ptr::null_mut();
            let hr = unsafe {
                (self.create_endpoint)(
                    net_handle,
                    &ep_guid,
                    ep_doc_w.as_ptr(),
                    &mut ep_handle,
                    &mut ep_err,
                )
            };
            let ep_detail = unsafe { take_hcn_string(ep_err) };
            unsafe { (self.close_network)(net_handle) };
            if hr < 0 {
                bail!(
                    "HcnCreateEndpoint failed (0x{:08x}): {ep_detail}",
                    hr as u32
                );
            }
            unsafe { (self.close_endpoint)(ep_handle) };
            Ok(Some(HnsEndpointLease {
                api: self,
                endpoint_id: endpoint_id.to_owned(),
                endpoint_guid: ep_guid,
            }))
        }
    }

    pub struct HnsEndpointLease<'a> {
        api: &'a HcnApi,
        pub endpoint_id: String,
        endpoint_guid: [u8; 16],
    }

    impl Drop for HnsEndpointLease<'_> {
        fn drop(&mut self) {
            let mut err_doc: *mut u16 = ptr::null_mut();
            unsafe {
                (self.api.delete_endpoint)(&self.endpoint_guid, &mut err_doc);
                let _ = take_hcn_string(err_doc);
            }
        }
    }
}

#[cfg(windows)]
pub use hcn::{HcnApi, HnsEndpointLease};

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
