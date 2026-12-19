//! The Garage stacks arsonist ships in `stacks/garage`, read with the
//! parser and checks of the arsonist that runs them.

use std::path::{Path, PathBuf};

use super::file::{Stack, UnitKind};

/// Ports by link target, each as `PORT/PROTO`.
type Links = Vec<(String, Vec<String>)>;

/// What one shipped stack and its Garage configuration say.
#[derive(Debug)]
struct Facts {
    name: String,
    units: Vec<(String, UnitKind)>,
    images: Vec<String>,
    garage_command: Vec<String>,
    /// The member name, the ports it serves and its links.
    member: Option<(String, Vec<String>, Links)>,
    publishes: usize,
    ready_tcp: Option<u16>,
    setup_command: Vec<String>,
    setup_links: Links,
    setup_networks: usize,
    setup_after: Vec<String>,
    /// The units given the admin token, and as whom.
    token_holders: Vec<(String, u32)>,
    serves_admin: bool,
    node_key_guest: Option<String>,
    replication: Option<i64>,
    consistency: Option<String>,
    rpc_public_addr: Option<String>,
    rpc_public_addr_subnet: Option<String>,
}

fn shipped(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("stacks/garage")
        .join(file)
}

fn facts(file: &str) -> Result<Facts, String> {
    let stack = Stack::load(&shipped(file)).map_err(|e| format!("{e:#}"))?;
    let (_, garage) = stack.unit("object-store").ok_or("no object-store")?;
    let (_, setup) = stack.unit("setup").ok_or("no setup")?;
    let config = garage
        .files
        .iter()
        .find(|f| f.guest == "/etc/garage.toml")
        .ok_or("no /etc/garage.toml")?;
    let config: toml::Table = std::fs::read_to_string(&config.host)
        .map_err(|e| e.to_string())
        .and_then(|text| text.parse().map_err(|e: toml::de::Error| e.to_string()))?;
    let text = |key: &str| config.get(key).and_then(|v| v.as_str()).map(String::from);
    let ports = |ports: &[super::port::PortProto]| ports.iter().map(|p| p.to_string()).collect();
    let member = garage.networks.get("garage").map(|m| {
        let links = m
            .links
            .iter()
            .map(|(target, p)| (target.to_string(), ports(p)))
            .collect();
        (m.member("object-store").to_string(), ports(&m.serve), links)
    });
    let token_holders = stack
        .units()
        .flat_map(|(name, _, unit)| {
            unit.files
                .iter()
                .filter(|f| f.host.ends_with("secrets/garage-admin-token"))
                .map(move |f| (name.to_string(), f.owner.uid))
        })
        .collect();
    let serves_admin = stack.units().any(|(_, _, unit)| {
        unit.networks
            .values()
            .any(|m| m.serve.iter().any(|p| p.port == 3903))
    });
    Ok(Facts {
        name: stack.name.clone(),
        units: stack
            .units()
            .map(|(name, kind, _)| (name.to_string(), kind))
            .collect(),
        images: stack.units().map(|(_, _, u)| u.image.clone()).collect(),
        garage_command: garage.command.clone().unwrap_or_default(),
        member,
        publishes: stack.units().map(|(_, _, u)| u.publish().len()).sum(),
        ready_tcp: garage.ready.as_ref().and_then(|r| r.tcp),
        setup_command: setup.command.clone().unwrap_or_default(),
        setup_links: setup
            .links
            .iter()
            .map(|(target, link)| (target.clone(), ports(&link.ports)))
            .collect(),
        setup_networks: setup.networks.len(),
        setup_after: setup.after.clone(),
        token_holders,
        serves_admin,
        node_key_guest: garage
            .files
            .iter()
            .find(|f| f.host.ends_with("secrets/garage-node-key"))
            .map(|f| f.guest.clone()),
        replication: config
            .get("replication_factor")
            .and_then(|v| v.as_integer()),
        consistency: text("consistency_mode"),
        rpc_public_addr: text("rpc_public_addr"),
        rpc_public_addr_subnet: text("rpc_public_addr_subnet"),
    })
}

/// `Ok` when `holds`, or `what` as the failure.
fn holds(holds: bool, what: impl std::fmt::Display) -> Result<(), String> {
    if holds { Ok(()) } else { Err(what.to_string()) }
}

/// Both stacks run Garage as `object-store` on the network `garage` with no
/// published port, and `setup` after it with a link to its admin port
/// alone; only those two hold the admin token, and no network serves the
/// admin port. The single node lays itself out with replication factor 1;
/// a cluster node runs with factor 3 in consistent mode, advertises no RPC
/// address, links to the three nodes' names and keeps a host secret as its
/// node key.
// [spec:ars:req:garage.stacks/test]
#[test]
fn the_shipped_garage_stacks_keep_admin_to_setup() -> Result<(), String> {
    struct Shipped {
        single: Result<Facts, String>,
        cluster: Result<Facts, String>,
    }
    fn read_shipped() -> Shipped {
        Shipped {
            single: facts("garage.stack.toml"),
            cluster: facts("garage-cluster.stack.toml"),
        }
    }
    fn admin_stays_with_setup(Shipped { single, cluster }: Shipped) -> Result<(), String> {
        for (label, facts, alone) in [("single", single?, true), ("cluster", cluster?, false)] {
            let Facts {
                name,
                units,
                images,
                garage_command,
                member,
                publishes,
                ready_tcp,
                setup_command,
                setup_links,
                setup_networks,
                setup_after,
                token_holders,
                serves_admin,
                node_key_guest,
                replication,
                consistency,
                rpc_public_addr,
                rpc_public_addr_subnet,
            } = facts;
            holds(name == "garage", format!("{label}: named {name}"))?;
            holds(
                units
                    == [
                        ("object-store".to_string(), UnitKind::Service),
                        ("setup".to_string(), UnitKind::Job),
                    ],
                format!("{label}: units {units:?}"),
            )?;
            holds(
                images.iter().all(|i| i.contains("@sha256:"))
                    && images[1].starts_with("ghcr.io/necessary-nu/arsonist-garage-setup@"),
                format!("{label}: images {images:?}"),
            )?;
            let mut server = vec!["/garage", "-c", "/etc/garage.toml", "server"];
            if alone {
                server.push("--single-node");
            }
            holds(
                garage_command == server,
                format!("{label}: {garage_command:?}"),
            )?;
            let serve = vec!["3900/tcp".to_string(), "3901/tcp".to_string()];
            let links: Links = if alone {
                Vec::new()
            } else {
                (1..=3)
                    .map(|n| (format!("garage-{n}"), vec!["3901/tcp".to_string()]))
                    .collect()
            };
            holds(
                member == Some(("garage".to_string(), serve, links)),
                format!("{label}: membership {member:?}"),
            )?;
            holds(
                publishes == 0 && ready_tcp == Some(3900),
                format!("{label}: {publishes} publishes, ready {ready_tcp:?}"),
            )?;
            holds(
                setup_command.first().map(String::as_str) == Some("/garage-setup")
                    && setup_command.get(1).map(String::as_str) == Some("setup")
                    && setup_command.contains(&"--admin-url=http://object-store:3903".to_string()),
                format!("{label}: setup runs {setup_command:?}"),
            )?;
            holds(
                setup_links == [("object-store".to_string(), vec!["3903/tcp".to_string()])]
                    && setup_networks == 0
                    && setup_after == ["object-store"],
                format!(
                    "{label}: setup links {setup_links:?}, {setup_networks} networks, after {setup_after:?}"
                ),
            )?;
            holds(
                token_holders
                    == [
                        ("object-store".to_string(), 0),
                        ("setup".to_string(), 65532),
                    ]
                    && !serves_admin,
                format!(
                    "{label}: the token goes to {token_holders:?}, admin served: {serves_admin}"
                ),
            )?;
            let laid_out = if alone {
                node_key_guest.is_none() && replication == Some(1) && consistency.is_none()
            } else {
                node_key_guest.as_deref() == Some("/var/lib/garage/meta/node_key")
                    && replication == Some(3)
                    && consistency.as_deref() == Some("consistent")
                    && rpc_public_addr.is_none()
                    && rpc_public_addr_subnet.as_deref() == Some("0.0.0.0/32")
            };
            holds(
                laid_out,
                format!(
                    "{label}: node key {node_key_guest:?}, factor {replication:?}, {consistency:?}, \
                     advertises {rpc_public_addr:?} / {rpc_public_addr_subnet:?}"
                ),
            )?;
        }
        Ok(())
    }
    admin_stays_with_setup(read_shipped())
}
