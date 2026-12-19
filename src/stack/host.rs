//! Checking `stacks.subnet` against the addresses and routes the host
//! already has. Another program may run slots or sandbox runs on this host
//! from its own configuration, which loading ours cannot see.

use std::net::Ipv4Addr;

use anyhow::{Result, bail};

use super::address::TAP_PREFIX;
use crate::cmd::Cmd;
use crate::net::Subnet;

/// An IPv4 address on one of the host's interfaces, from `ip -4 -o addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddress {
    pub dev: String,
    pub address: Ipv4Addr,
}

/// A route in any of the host's tables, from `ip -4 route show table all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRoute {
    pub dev: Option<String>,
    pub base: Ipv4Addr,
    pub prefix: u8,
    pub line: String,
}

fn parse_cidr(text: &str) -> Option<(Ipv4Addr, u8)> {
    if text == "default" {
        return Some((Ipv4Addr::UNSPECIFIED, 0));
    }
    let (ip, prefix) = text.split_once('/').unwrap_or((text, "32"));
    let prefix: u8 = prefix.parse().ok().filter(|p| *p <= 32)?;
    Some((ip.parse().ok()?, prefix))
}

/// `ip -4 -o addr show`: one line per address, such as
/// `2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\ ...`, or
/// `inet 10.8.0.2 peer 10.8.0.1/32` on a point-to-point link.
// [spec:ars:req:stack.host+1]
pub fn parse_addresses(text: &str) -> Vec<HostAddress> {
    let mut found = vec![];
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(dev) = words.get(1) else { continue };
        let dev = dev.split('@').next().unwrap_or(dev);
        let mut rest = words.iter().skip_while(|w| **w != "inet").skip(1);
        let Some(local) = rest.next().and_then(|w| parse_cidr(w)) else {
            continue;
        };
        found.push(HostAddress {
            dev: dev.to_string(),
            address: local.0,
        });
        if rest.next() == Some(&"peer")
            && let Some((peer, _)) = rest.next().and_then(|w| parse_cidr(w))
        {
            found.push(HostAddress {
                dev: dev.to_string(),
                address: peer,
            });
        }
    }
    found
}

const ROUTE_TYPES: &[&str] = &[
    "unicast",
    "local",
    "broadcast",
    "multicast",
    "throw",
    "unreachable",
    "prohibit",
    "blackhole",
    "nat",
    "anycast",
];

/// `ip -4 route show table all`: one route per line, its type first unless
/// it is unicast, such as `local 10.0.0.5 dev eth0 table local ...` or
/// `172.30.0.0/30 dev arsonist0 proto kernel ...`. Indented lines are the
/// next hops of the route above them.
// [spec:ars:req:stack.host+1]
pub fn parse_routes(text: &str) -> Vec<HostRoute> {
    let mut found = vec![];
    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let mut words = line.split_whitespace().peekable();
        if words.peek().is_some_and(|w| ROUTE_TYPES.contains(w)) {
            words.next();
        }
        let Some((base, prefix)) = words.next().and_then(parse_cidr) else {
            continue;
        };
        let dev = words.skip_while(|w| *w != "dev").nth(1).map(String::from);
        found.push(HostRoute {
            dev,
            base,
            prefix,
            line: line.trim().to_string(),
        });
    }
    found
}

pub(crate) fn is_stack_tap(dev: &str) -> bool {
    dev.strip_prefix(TAP_PREFIX)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// What the host has on devices other than its own that shares addresses
/// with `subnet`. Default routes cover every address and so are no sign
/// that anything else uses the subnet.
// [spec:ars:req:stack.host+1]
fn conflicts_outside(
    subnet: Subnet,
    addresses: &[HostAddress],
    routes: &[HostRoute],
    own: impl Fn(&str) -> bool,
) -> Vec<String> {
    let addresses = addresses
        .iter()
        .filter(|a| !own(&a.dev) && subnet.contains(a.address))
        .map(|a| format!("address {} on {}", a.address, a.dev));
    let routes = routes
        .iter()
        .filter(|r| r.prefix > 0 && !r.dev.as_deref().is_some_and(&own))
        .filter(|r| subnet.overlaps_prefix(r.base, r.prefix))
        .map(|r| format!("route {:?}", r.line));
    addresses.chain(routes).collect()
}

/// What the host has, outside stack taps, that shares addresses with
/// `subnet`.
// [spec:ars:req:stack.host+1]
pub fn conflicts(subnet: Subnet, addresses: &[HostAddress], routes: &[HostRoute]) -> Vec<String> {
    conflicts_outside(subnet, addresses, routes, is_stack_tap)
}

/// The mesh's TUN device. Routes to other hosts' blocks go through it, as
/// routes to this host's members go to their stack taps.
pub const MESH_DEVICE: &str = "arsmesh0";

/// The mesh's kernel WireGuard device, which carries the pairs of hosts
/// on jumbo-frame direct paths. Everything that confines the mesh's device
/// confines it alike.
pub const WIREGUARD_DEVICE: &str = "arswg0";

/// The devices that carry networks between hosts.
pub const MESH_DEVICES: [&str; 2] = [MESH_DEVICE, WIREGUARD_DEVICE];

pub fn is_mesh_device(dev: &str) -> bool {
    MESH_DEVICES.contains(&dev)
}

/// What the host has, outside stack taps and the mesh's devices, that
/// shares addresses with a network's `subnet`.
// [spec:ars:syn:network.definition]
pub fn network_conflicts(
    subnet: Subnet,
    addresses: &[HostAddress],
    routes: &[HostRoute],
) -> Vec<String> {
    conflicts_outside(subnet, addresses, routes, |dev| {
        is_stack_tap(dev) || is_mesh_device(dev)
    })
}

fn host_addresses_and_routes() -> Result<(Vec<HostAddress>, Vec<HostRoute>)> {
    let addresses = Cmd::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .run()?
        .stdout;
    let routes = Cmd::new("ip")
        .args(["-4", "route", "show", "table", "all"])
        .run()?
        .stdout;
    Ok((parse_addresses(&addresses), parse_routes(&routes)))
}

/// Refuses each network subnet, given with its field, that overlaps an
/// IPv4 address or route the host has outside stack taps and the mesh's
/// devices. `stack up` checks the networks a stack joins; the mesh checks
/// every network it carries when it starts.
// [spec:ars:syn:network.definition]
pub fn check_networks_unused(subnets: &[(String, Subnet)]) -> Result<()> {
    if subnets.is_empty() {
        return Ok(());
    }
    let (addresses, routes) = host_addresses_and_routes()?;
    for (field, subnet) in subnets {
        let found = network_conflicts(*subnet, &addresses, &routes);
        if !found.is_empty() {
            bail!(
                "{field} {subnet} overlaps what the host already has outside stack taps, {MESH_DEVICE} and {WIREGUARD_DEVICE}: {}",
                found.join("; ")
            );
        }
    }
    Ok(())
}

/// Refuses a stacks subnet that overlaps an IPv4 address or route the host
/// has outside stack taps.
// [spec:ars:req:stack.host+1]
pub fn check_subnet_unused(subnet: Subnet) -> Result<()> {
    let (addresses, routes) = host_addresses_and_routes()?;
    let found = conflicts(subnet, &addresses, &routes);
    if !found.is_empty() {
        bail!(
            "stacks.subnet {subnet} overlaps what the host already has outside stack taps: {}",
            found.join("; ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::testing::Rng;

    const ADDRESSES: &str = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: vmbr0    inet 144.76.103.130/27 brd 144.76.103.159 scope global vmbr0\\       valid_lft forever preferred_lft forever
4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever
7: wg0    inet 10.8.0.2 peer 10.8.0.1/32 scope global wg0\\       valid_lft forever preferred_lft forever
9: arsonist0    inet 172.30.0.1/30 scope global arsonist0\\       valid_lft forever preferred_lft forever
11: arsvc0    inet 172.31.0.1/30 scope global arsvc0\\       valid_lft forever preferred_lft forever
12: veth1@if11    inet 192.168.77.1/24 scope global veth1\\       valid_lft forever preferred_lft forever
";

    const ROUTES: &str = "\
default via 144.76.103.129 dev vmbr0 proto static onlink 
default proto static metric 1024 
	nexthop via 10.0.0.1 dev eth0 weight 1 
	nexthop via 10.0.0.2 dev eth1 weight 1 
144.76.103.128/27 dev vmbr0 proto kernel scope link src 144.76.103.130 
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown 
172.30.0.0/30 dev arsonist0 proto kernel scope link src 172.30.0.1 
172.31.0.0/30 dev arsvc0 proto kernel scope link src 172.31.0.1 
100.64.0.0/10 dev tailscale0 table 52 
default dev wg0 table 51820 scope link 
local default dev lo table 100 scope host 
unreachable 10.99.0.0/16 proto static 
local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1 
local 172.31.0.1 dev arsvc0 table local proto kernel scope host src 172.31.0.1 
broadcast 172.31.0.3 dev arsvc0 table local proto kernel scope link src 172.31.0.1 
local 172.30.0.1 dev arsonist0 table local proto kernel scope host src 172.30.0.1 
multicast 224.0.0.0/4 dev eth0 table local proto kernel 
garbage line here
";

    fn subnet(text: &str) -> Subnet {
        text.parse().unwrap()
    }

    // [spec:ars:req:stack.host+1/test]
    #[test]
    fn host_addresses_and_routes_are_read_from_ip() {
        let addresses = parse_addresses(ADDRESSES);
        let found: Vec<(&str, String)> = addresses
            .iter()
            .map(|a| (a.dev.as_str(), a.address.to_string()))
            .collect();
        assert_eq!(
            found,
            [
                ("lo", "127.0.0.1".into()),
                ("vmbr0", "144.76.103.130".into()),
                ("docker0", "172.17.0.1".into()),
                ("wg0", "10.8.0.2".into()),
                ("wg0", "10.8.0.1".into()),
                ("arsonist0", "172.30.0.1".into()),
                ("arsvc0", "172.31.0.1".into()),
                ("veth1", "192.168.77.1".into()),
            ]
        );

        let routes = parse_routes(ROUTES);
        let found: Vec<(String, Option<&str>)> = routes
            .iter()
            .map(|r| (format!("{}/{}", r.base, r.prefix), r.dev.as_deref()))
            .collect();
        assert_eq!(
            found,
            [
                ("0.0.0.0/0".into(), Some("vmbr0")),
                ("0.0.0.0/0".into(), None),
                ("144.76.103.128/27".into(), Some("vmbr0")),
                ("172.17.0.0/16".into(), Some("docker0")),
                ("172.30.0.0/30".into(), Some("arsonist0")),
                ("172.31.0.0/30".into(), Some("arsvc0")),
                ("100.64.0.0/10".into(), Some("tailscale0")),
                ("0.0.0.0/0".into(), Some("wg0")),
                ("0.0.0.0/0".into(), Some("lo")),
                ("10.99.0.0/16".into(), None),
                ("127.0.0.0/8".into(), Some("lo")),
                ("172.31.0.1/32".into(), Some("arsvc0")),
                ("172.31.0.3/32".into(), Some("arsvc0")),
                ("172.30.0.1/32".into(), Some("arsonist0")),
                ("224.0.0.0/4".into(), Some("eth0")),
            ]
        );
    }

    // [spec:ars:req:stack.host+1/test]
    #[test]
    fn subnet_in_use_outside_stack_taps_is_refused() {
        let addresses = parse_addresses(ADDRESSES);
        let routes = parse_routes(ROUTES);
        assert_eq!(
            conflicts(subnet("172.31.0.0/24"), &addresses, &routes),
            Vec::<String>::new()
        );
        let cases = [
            (
                "172.30.0.0/24",
                vec![
                    "address 172.30.0.1 on arsonist0",
                    "route \"172.30.0.0/30",
                    "route \"local 172.30.0.1",
                ],
            ),
            (
                "172.16.0.0/12",
                vec![
                    "address 172.17.0.1 on docker0",
                    "route \"172.17.0.0/16",
                    "route \"172.30.0.0/30",
                ],
            ),
            (
                "10.8.0.0/30",
                vec!["address 10.8.0.2 on wg0", "address 10.8.0.1 on wg0"],
            ),
            ("10.99.4.0/24", vec!["route \"unreachable 10.99.0.0/16"]),
            (
                "100.100.0.0/16",
                vec!["route \"100.64.0.0/10 dev tailscale0 table 52\""],
            ),
            ("192.168.77.0/30", vec!["address 192.168.77.1 on veth1"]),
        ];
        for (text, expected) in cases {
            let found = conflicts(subnet(text), &addresses, &routes);
            for want in &expected {
                assert!(
                    found.iter().any(|f| f.starts_with(want)),
                    "{text}: {want} in {found:?}"
                );
            }
        }
        // Another program's slot taps take the subnet as soon as they exist.
        let other_slots =
            parse_routes("172.31.0.4/30 dev arsonist1 proto kernel scope link src 172.31.0.5\n");
        assert_eq!(
            conflicts(subnet("172.31.0.0/24"), &[], &other_slots).len(),
            1
        );
        let not_a_stack_tap =
            parse_addresses("3: arsvcx    inet 172.31.0.9/30 scope global arsvcx\n");
        assert_eq!(
            conflicts(subnet("172.31.0.0/24"), &not_a_stack_tap, &[]).len(),
            1
        );
    }

    // [spec:ars:syn:network.definition/test]
    #[test]
    fn network_subnet_used_outside_the_mesh_is_refused() {
        let mut addresses = parse_addresses(ADDRESSES);
        addresses.extend(parse_addresses(
            "13: arsmesh0    inet 10.77.0.254/32 scope global arsmesh0\n",
        ));
        let mut routes = parse_routes(ROUTES);
        routes.extend(parse_routes(
            "10.77.0.16/28 dev arsmesh0 scope link metric 20\n10.77.0.16/28 dev arswg0 scope link metric 10 mtu 8920\n10.77.0.1 dev arsvc3 scope link\n",
        ));
        // The network's own routes: to other hosts' blocks through the mesh,
        // and to this host's members through their taps.
        assert_eq!(
            network_conflicts(subnet("10.77.0.0/24"), &addresses, &routes),
            Vec::<String>::new()
        );
        let found = conflicts(subnet("10.77.0.0/24"), &addresses, &routes);
        assert_eq!(found.len(), 3, "{found:?}");
        let cases = [
            ("10.99.0.0/24", "route \"unreachable 10.99.0.0/16"),
            ("100.100.0.0/16", "route \"100.64.0.0/10 dev tailscale0"),
            ("10.8.0.0/24", "address 10.8.0.2 on wg0"),
            ("172.17.0.0/24", "address 172.17.0.1 on docker0"),
            ("172.30.0.0/24", "route \"172.30.0.0/30 dev arsonist0"),
        ];
        for (text, expected) in cases {
            let found = network_conflicts(subnet(text), &addresses, &routes);
            assert!(
                found.iter().any(|f| f.starts_with(expected)),
                "{text}: {expected} in {found:?}"
            );
        }
        let lookalikes = parse_routes(
            "10.77.0.32/28 dev arsmesh01 scope link\n10.77.0.48/28 dev arswg01 scope link\n",
        );
        assert_eq!(
            network_conflicts(subnet("10.77.0.0/24"), &[], &lookalikes).len(),
            2
        );
        assert!(check_networks_unused(&[]).is_ok());
    }

    // [spec:ars:req:stack.host+1/test]
    #[test]
    fn overlap_agrees_with_counting_shared_addresses() {
        let mut rng = Rng::new(31);
        for _ in 0..3000 {
            let prefix = 24 + rng.below(7) as u8;
            let base =
                (0x0A00_0000 | (rng.below(1 << 12) as u32) << 8) & (u32::MAX << (32 - prefix));
            let ours: Subnet = format!("{}/{prefix}", Ipv4Addr::from(base))
                .parse()
                .unwrap();
            let route_prefix = 20 + rng.below(13) as u8;
            let near = base ^ (rng.below(1 << 10) as u32);
            let mask = u32::MAX
                .checked_shl(32 - u32::from(route_prefix))
                .unwrap_or(0);
            let route = Ipv4Addr::from(near & mask);
            let shares = (0..1u32 << (32 - prefix)).any(|i| (base + i) & mask == near & mask);
            assert_eq!(
                ours.overlaps_prefix(route, route_prefix),
                shares,
                "{ours} {route}/{route_prefix}"
            );
        }
        assert!(subnet("172.31.0.0/24").overlaps_prefix(Ipv4Addr::UNSPECIFIED, 0));
        assert!(subnet("172.31.0.0/24").overlaps(&subnet("172.31.0.128/25")));
        assert!(!subnet("172.31.0.0/24").overlaps(&subnet("172.30.0.0/16")));
    }
}
