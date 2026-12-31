//! Structured mesh and TLS publish route inspection for `GET /v1/mesh`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use arsonist_client::remote::{
    BalancedNameInfo, MeshCarriage, MeshNetworkInfo, MeshPeerInfo, MeshSnapshot, TlsPublishRoute,
};
use serde::Deserialize;
use serde_json::Value;

use crate::config::Config;
use crate::stack::address::{ADDRESSES_FILE, Assignments};
use crate::stack::tls_routes::{Routes, routes_dir};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StatusFileView {
    id: String,
    peers: Vec<PeerStatusView>,
    names: Vec<BalancedNameView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PeerStatusView {
    name: String,
    id: String,
    state: String,
    path: Option<String>,
    rtt_ms: Option<f64>,
    link: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BalancedNameView {
    network: String,
    name: String,
    address: Option<String>,
    members: Vec<BalancedMemberView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BalancedMemberView {
    live: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PeerDirectoryView {
    networks: BTreeMap<String, ReceivedNetworkView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ReceivedNetworkView {
    members: BTreeMap<String, Value>,
}

fn classify_carriage(state: &str, link: Option<&Value>, path: Option<&str>) -> MeshCarriage {
    if state != "connected" {
        return MeshCarriage::Down;
    }
    let link_kind = link.and_then(|value| match value {
        Value::String(kind) => Some(kind.as_str()),
        Value::Object(map) => map.get("kind").and_then(Value::as_str),
        _ => None,
    });
    if link_kind == Some("wireguard") {
        return MeshCarriage::WireGuard;
    }
    match path {
        Some("direct") => MeshCarriage::IrohDirect,
        Some("relay") => MeshCarriage::IrohRelay,
        _ => MeshCarriage::Down,
    }
}

fn split_unit(unit: &str) -> (String, String) {
    match unit.split_once(':') {
        Some((stack, service)) => (stack.to_owned(), service.to_owned()),
        None => (String::new(), unit.to_owned()),
    }
}

fn load_status_file(state_dir: &Path) -> Option<StatusFileView> {
    let path = state_dir.join("mesh").join("status.json");
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn load_remote_member_counts(state_dir: &Path) -> BTreeMap<String, usize> {
    let path = state_dir.join("mesh").join("directory.json");
    let Ok(bytes) = fs::read(path) else {
        return BTreeMap::new();
    };
    let Ok(saved) = serde_json::from_slice::<BTreeMap<String, PeerDirectoryView>>(&bytes) else {
        return BTreeMap::new();
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for peer in saved.values() {
        for (network, received) in &peer.networks {
            *counts.entry(network.clone()).or_default() += received.members.len();
        }
    }
    counts
}

fn load_local_assignments(state_dir: &Path) -> Assignments {
    let path = crate::stack::stacks_dir(state_dir).join(ADDRESSES_FILE);
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Assignments>(&bytes).ok())
        .unwrap_or_default()
}

fn fallback_endpoint_id(config: &Config) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let mesh = config.mesh.as_ref()?;
        arsonist_mesh::key::load(&mesh.key_file)
            .ok()
            .map(|key| arsonist_mesh::key::endpoint_id(&key).to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        None
    }
}

/// Builds the read-only `GET /v1/mesh` snapshot from host configuration,
/// mesh runtime status/directory files, and `arsonist-publish` TLS routes.
// [spec:ars:req:remote.mesh]
pub fn build_mesh_snapshot(config: &Config) -> MeshSnapshot {
    let status = load_status_file(&config.state_dir);
    let remote_counts = load_remote_member_counts(&config.state_dir);
    let assignments = load_local_assignments(&config.state_dir);

    let endpoint_id = status
        .as_ref()
        .and_then(|view| (!view.id.is_empty()).then(|| view.id.clone()))
        .or_else(|| fallback_endpoint_id(config));

    let networks = config
        .networks
        .iter()
        .map(|(name, def)| {
            let local = assignments.members().network(name).map_or(0, BTreeMap::len);
            let remote = remote_counts.get(name).copied().unwrap_or(0);
            MeshNetworkInfo {
                name: name.clone(),
                cidr: def.subnet.to_string(),
                member_count: local + remote,
            }
        })
        .collect();

    let peers = if let Some(view) = &status {
        view.peers
            .iter()
            .map(|peer| {
                let alive = peer.state == "connected";
                let carriage =
                    classify_carriage(&peer.state, peer.link.as_ref(), peer.path.as_deref());
                let rtt_ms = peer
                    .rtt_ms
                    .filter(|rtt| rtt.is_finite() && *rtt >= 0.0)
                    .map(|rtt| rtt.round() as u32);
                MeshPeerInfo {
                    name: peer.name.clone(),
                    endpoint_id: peer.id.clone(),
                    carriage,
                    rtt_ms,
                    alive,
                }
            })
            .collect()
    } else if let Some(mesh) = &config.mesh {
        mesh.hosts
            .iter()
            .map(|(name, id)| MeshPeerInfo {
                name: name.clone(),
                endpoint_id: id.to_string(),
                carriage: MeshCarriage::Down,
                rtt_ms: None,
                alive: false,
            })
            .collect()
    } else {
        Vec::new()
    };

    let balanced_names = if let Some(view) = status.as_ref().filter(|v| !v.names.is_empty()) {
        view.names
            .iter()
            .map(|entry| {
                let healthy_members = entry.members.iter().filter(|m| m.live).count();
                BalancedNameInfo {
                    network: entry.network.clone(),
                    name: entry.name.clone(),
                    address: entry.address.clone().unwrap_or_default(),
                    healthy_members,
                    total_members: entry.members.len(),
                }
            })
            .collect()
    } else {
        let mut names = Vec::new();
        for (network, def) in &config.networks {
            for (name, members) in def.balanced() {
                let address = assignments
                    .names()
                    .get(network, name)
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
                names.push(BalancedNameInfo {
                    network: network.clone(),
                    name: name.to_owned(),
                    address,
                    healthy_members: 0,
                    total_members: members.len(),
                });
            }
        }
        names
    };

    let routes = Routes::load(&routes_dir(&config.state_dir)).unwrap_or_default();
    let mut tls_routes = Vec::new();
    for (port, port_routes) in routes.ports {
        for (server_name, target) in port_routes.names {
            let (stack, unit) = split_unit(&target.unit);
            tls_routes.push(TlsPublishRoute {
                port,
                server_name,
                stack,
                unit,
                default: false,
            });
        }
        if let Some(target) = port_routes.default {
            let (stack, unit) = split_unit(&target.unit);
            tls_routes.push(TlsPublishRoute {
                port,
                server_name: String::new(),
                stack,
                unit,
                default: true,
            });
        }
    }

    MeshSnapshot {
        endpoint_id,
        networks,
        peers,
        balanced_names,
        tls_routes,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use serde_json::json;

    use super::*;
    use crate::stack::tls_routes::{PortRoutes, Target};

    // [spec:ars:req:remote.mesh/test]
    #[test]
    fn mesh_snapshot_reports_peers_balanced_and_routes() -> Result<(), String> {
        struct Facts {
            live: MeshSnapshot,
            offline: MeshSnapshot,
        }
        fn produce() -> Facts {
            let base =
                std::env::temp_dir().join(format!("arsonist-remote-mesh-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let live_state = base.join("live");
            let offline_state = base.join("offline");
            fs::create_dir_all(live_state.join("mesh")).unwrap();
            fs::create_dir_all(&offline_state).unwrap();

            let peer_a = "a".repeat(64);
            let peer_b = "b".repeat(64);
            let peer_c = "c".repeat(64);
            let self_id = "1".repeat(64);

            let toml_body = |state: &Path| {
                format!(
                    r#"state_dir = '{state}'
[sandbox]
[mesh]
name = "alpha"
key_file = "/etc/arsonist/mesh.key"
[mesh.hosts]
beta = "{peer_a}"
gamma = "{peer_b}"
delta = "{peer_c}"
[networks.app]
subnet = "10.42.0.0/16"
transport = "any"
[networks.app.hosts]
alpha = "10.42.1.0/24"
beta = "10.42.2.0/24"
gamma = "10.42.3.0/24"
[networks.app.names]
api = ["api.beta", "api.gamma"]
"#,
                    state = state.display(),
                )
            };

            let live_cfg = Config::parse(&toml_body(&live_state), Path::new("live.toml"), 8)
                .expect("live config parses");
            let offline_cfg =
                Config::parse(&toml_body(&offline_state), Path::new("offline.toml"), 8)
                    .expect("offline config parses");

            let status_json = json!({
                "host": "alpha", "id": self_id, "device_mtu": 1420, "uso": false, "wireguard": {},
                "peers": [
                    { "name": "beta", "id": peer_a, "state": "connected", "path": "direct", "link": "wireguard", "rtt_ms": 1.6 },
                    { "name": "gamma", "id": peer_b, "state": "connected", "path": "relay", "link": "carriage", "rtt_ms": 42.2 },
                    { "name": "delta", "id": peer_c, "state": "disconnected", "path": null, "link": null, "rtt_ms": null }
                ],
                "names": [{
                    "network": "app", "name": "api", "address": "10.42.255.1",
                    "members": [{ "name": "api.beta", "live": true }, { "name": "api.gamma", "live": false }]
                }],
                "dropped": []
            });
            fs::write(
                live_state.join("mesh").join("status.json"),
                serde_json::to_vec(&status_json).unwrap(),
            )
            .unwrap();

            let directory_json = json!({
                "beta": { "id": peer_a, "networks": { "app": { "digest": "00", "members": { "api": "10.42.2.2" } } } },
                "gamma": { "id": peer_b, "networks": { "app": { "digest": "00", "members": { "api": "10.42.3.2" } } } }
            });
            fs::write(
                live_state.join("mesh").join("directory.json"),
                serde_json::to_vec(&directory_json).unwrap(),
            )
            .unwrap();

            let mut routes = Routes::default();
            let mut port443 = PortRoutes::default();
            port443.names.insert(
                "app.example.com".into(),
                Target {
                    unit: "web:frontend".into(),
                    address: SocketAddrV4::new(Ipv4Addr::new(172, 31, 0, 2), 443),
                },
            );
            port443.default = Some(Target {
                unit: "web:fallback".into(),
                address: SocketAddrV4::new(Ipv4Addr::new(172, 31, 0, 6), 443),
            });
            routes.ports.insert(443, port443);
            routes.save(&routes_dir(&live_state)).unwrap();

            let live = build_mesh_snapshot(&live_cfg);
            let offline = build_mesh_snapshot(&offline_cfg);
            let _ = fs::remove_dir_all(&base);
            Facts { live, offline }
        }
        fn check(Facts { live, offline }: Facts) -> Result<(), String> {
            if live.endpoint_id.as_deref() != Some("1".repeat(64).as_str()) {
                return Err(format!("unexpected endpoint_id: {:?}", live.endpoint_id));
            }
            if live.networks.len() != 1
                || live.networks[0].name != "app"
                || live.networks[0].cidr != "10.42.0.0/16"
                || live.networks[0].member_count != 2
            {
                return Err(format!("unexpected networks: {:?}", live.networks));
            }
            if live.peers.len() != 3 {
                return Err(format!("expected 3 peers, got {:?}", live.peers));
            }
            if live.peers[0].carriage != MeshCarriage::WireGuard
                || !live.peers[0].alive
                || live.peers[0].rtt_ms != Some(2)
            {
                return Err(format!("unexpected wireguard peer: {:?}", live.peers[0]));
            }
            if live.peers[1].carriage != MeshCarriage::IrohRelay
                || !live.peers[1].alive
                || live.peers[1].rtt_ms != Some(42)
            {
                return Err(format!("unexpected relay peer: {:?}", live.peers[1]));
            }
            if live.peers[2].carriage != MeshCarriage::Down || live.peers[2].alive {
                return Err(format!("unexpected down peer: {:?}", live.peers[2]));
            }
            if live.balanced_names.len() != 1
                || live.balanced_names[0].healthy_members != 1
                || live.balanced_names[0].total_members != 2
                || live.balanced_names[0].address != "10.42.255.1"
            {
                return Err(format!(
                    "unexpected balanced names: {:?}",
                    live.balanced_names
                ));
            }
            if live.tls_routes.len() != 2
                || live.tls_routes[0].server_name != "app.example.com"
                || live.tls_routes[0].stack != "web"
                || live.tls_routes[0].unit != "frontend"
                || live.tls_routes[0].default
                || !live.tls_routes[1].default
                || live.tls_routes[1].unit != "fallback"
            {
                return Err(format!("unexpected tls routes: {:?}", live.tls_routes));
            }
            if offline.peers.len() != 3
                || !offline
                    .peers
                    .iter()
                    .all(|p| p.carriage == MeshCarriage::Down && !p.alive)
                || offline.balanced_names.len() != 1
                || offline.balanced_names[0].total_members != 2
                || offline.balanced_names[0].healthy_members != 0
            {
                return Err(format!("unexpected offline snapshot: {offline:?}"));
            }
            Ok(())
        }
        check(produce())
    }
}
