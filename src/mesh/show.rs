//! `arsonist mesh status`: what the running mesh last wrote to its status
//! file, which it replaces every second and removes when it stops, with
//! how many members the directory holds of each peer. Both files are
//! root's alone, as the peers' addresses, the networks and the directory
//! are, so only root reads the status.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;

use super::directory::{self, Saved, directory_file};
use super::status::status_file;
use crate::stack::host::MESH_DEVICE;

/// A status older than this was written by a mesh that has stopped
/// rewriting it.
const STALE: Duration = Duration::from_secs(5);

/// The status file as `mesh status` reads it: every field the mesh writes
/// may be missing, and any it does not know of is passed over.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct View {
    host: String,
    id: String,
    device_mtu: u32,
    uso: bool,
    /// What the mesh finds wrong with the host.
    warnings: Vec<String>,
    peers: Vec<PeerView>,
    names: Vec<NameView>,
    dropped: Vec<(String, u64)>,
}

/// A balanced name, as [`super::balance::NameReport`] writes it.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NameView {
    network: String,
    name: String,
    address: Option<String>,
    members: Vec<MemberView>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct MemberView {
    name: String,
    live: bool,
    why: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PeerView {
    name: String,
    id: String,
    state: String,
    path: Option<String>,
    remote: Option<String>,
    rtt_ms: Option<f64>,
    max_packet: Option<usize>,
    mtu_drops: u64,
    mtu_low: Option<usize>,
    carried: Vec<String>,
    refused: Vec<(String, String)>,
    sent: u64,
    received: u64,
    shrunk: u64,
    dropped: Vec<(String, u64)>,
    /// What carries the peer's packets, where the mesh reports it: the
    /// iroh carriage or kernel WireGuard.
    link: Option<Value>,
}

/// What a drop reason the status file names means.
fn reason(name: &str) -> &str {
    match name {
        "not_ipv4" => "from the device: not IPv4",
        "outside_networks" => "from the device: in no network",
        "own_block" => "from the device: to this host's own block",
        "foreign_source" => "from the device: source outside this host's block",
        "malformed" => "from the device: malformed",
        "unreachable_uncovered" => "no host's block holds it (answered unreachable)",
        "unreachable_no_connection" => "no path to the host (answered unreachable)",
        "unreachable_not_carried" => "network not carried (answered unreachable)",
        "unreachable_relay_on_direct" => "relay path on a direct network (answered unreachable)",
        "fragmentation_needed" => "oversize with DF (answered fragmentation-needed)",
        "received_not_ipv4" => "received: not IPv4",
        "received_source_outside_block" => "received: source outside the peer's block",
        "received_destination_outside_block" => "received: destination outside this block",
        "received_network_not_carried" => "received: network not carried",
        "device_write" => "received: the device would not take it",
        "send_buffer_full" => "send buffer full",
        "path_switch" => "queued as the path switched",
        other => other,
    }
}

/// Reads the status file and how long ago it was written, and the
/// directory, under `state_dir`.
// [spec:ars:req:mesh.status]
pub fn load(state_dir: &Path) -> Result<(Value, Duration, Saved)> {
    let path = status_file(state_dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => bail!(
            "the mesh is not running: it writes {} while it runs \
             (`systemctl status arsonist-mesh`)",
            path.display()
        ),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            bail!(
                "{}: permission denied; the mesh's status is root's alone",
                path.display()
            )
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let status = serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display()))?;
    let written = std::fs::metadata(&path)?.modified()?;
    let age = SystemTime::now()
        .duration_since(written)
        .unwrap_or_default();
    let directory = directory::load(&directory_file(state_dir))?;
    Ok((status, age, directory))
}

/// How many members the directory holds of `peer`, by network.
fn members(directory: &Saved, peer: &str) -> BTreeMap<String, usize> {
    directory.get(peer).map_or_else(BTreeMap::new, |d| {
        d.networks
            .iter()
            .map(|(n, received)| (n.clone(), received.members.len()))
            .collect()
    })
}

/// The status as `mesh status --json` prints it: the status file, with
/// its age and each peer's directory counts.
// [spec:ars:req:mesh.status]
pub fn json(mut status: Value, age: Duration, directory: &Saved) -> Value {
    if let Some(peers) = status.get_mut("peers").and_then(Value::as_array_mut) {
        for peer in peers.iter_mut().filter_map(Value::as_object_mut) {
            let name = peer.get("name").and_then(Value::as_str).unwrap_or("");
            let counts = serde_json::to_value(members(directory, name)).unwrap_or_default();
            peer.insert("directory".into(), counts);
        }
    }
    if let Some(top) = status.as_object_mut() {
        top.insert("age_secs".into(), age.as_secs_f64().into());
    }
    status
}

fn short(id: &str) -> &str {
    id.get(..10).unwrap_or(id)
}

/// The peer's connection on one line: state, path, round-trip time and
/// the largest packet the path carries.
fn connection(p: &PeerView) -> String {
    let mut line = match p.state.as_str() {
        "unused" => "unused: no network lists both hosts".to_string(),
        state => state.to_string(),
    };
    if let (Some(path), Some(remote)) = (&p.path, &p.remote) {
        write!(line, ", {path} {remote}").unwrap();
    }
    if let Some(rtt) = p.rtt_ms {
        write!(line, ", rtt {rtt:.2} ms").unwrap();
    }
    if let Some(mtu) = p.max_packet {
        write!(line, ", path mtu {mtu}").unwrap();
    }
    if p.mtu_drops > 0 {
        let low = p.mtu_low.map_or(String::new(), |l| format!(", lowest {l}"));
        write!(line, " (fell {} time(s){low})", p.mtu_drops).unwrap();
    }
    line
}

fn link_kind(link: &Value) -> String {
    match link {
        Value::String(kind) => kind.clone(),
        Value::Object(fields) => match fields.get("kind") {
            Some(Value::String(kind)) => kind.clone(),
            _ => link.to_string(),
        },
        other => other.to_string(),
    }
}

fn networks(p: &PeerView) -> String {
    let mut parts = vec![];
    if !p.carried.is_empty() {
        parts.push(format!("carries {}", p.carried.join(", ")));
    }
    for (network, why) in &p.refused {
        parts.push(format!("refuses {network}: {why}"));
    }
    if parts.is_empty() {
        "none agreed".into()
    } else {
        parts.join("; ")
    }
}

fn drops(text: &mut String, dropped: &[(String, u64)]) {
    if dropped.is_empty() {
        text.push_str("  dropped    none\n");
    }
    for (i, (name, n)) in dropped.iter().enumerate() {
        let label = if i == 0 { "dropped" } else { "" };
        writeln!(text, "  {label:<9}  {n:>8}  {}", reason(name)).unwrap();
    }
}

fn peer(text: &mut String, p: &PeerView, directory: &Saved) {
    writeln!(text, "\n{} {}: {}", p.name, short(&p.id), connection(p)).unwrap();
    if let Some(link) = &p.link {
        writeln!(text, "  link       {}", link_kind(link)).unwrap();
    }
    writeln!(text, "  networks   {}", networks(p)).unwrap();
    let counts = members(directory, &p.name);
    let held: Vec<String> = counts.iter().map(|(n, c)| format!("{n} {c}")).collect();
    let held = if held.is_empty() {
        "none".to_string()
    } else {
        held.join(", ")
    };
    writeln!(text, "  directory  {held}").unwrap();
    writeln!(
        text,
        "  packets    sent {}, received {}, re-segmented {}",
        p.sent, p.received, p.shrunk
    )
    .unwrap();
    drops(text, &p.dropped);
}

/// A balanced name: where this host has it, and how each member is.
// [spec:ars:req:network.balanced.status]
fn balanced(text: &mut String, name: &NameView) {
    let address = match &name.address {
        Some(address) => format!("at {address} here"),
        None => "no unit here links to it".into(),
    };
    writeln!(
        text,
        "\n{} on network {}: {address}",
        name.name, name.network
    )
    .unwrap();
    for member in &name.members {
        let how = match (&member.why, member.live) {
            (_, true) => "live".to_string(),
            (Some(why), false) => format!("not live: {why}"),
            (None, false) => "not live".to_string(),
        };
        writeln!(text, "  {:<24} {how}", member.name).unwrap();
    }
}

/// The status as `mesh status` prints it.
// [spec:ars:req:mesh.status]
pub fn render(status: &Value, age: Duration, directory: &Saved) -> Result<String> {
    let view = View::deserialize(status).context("the mesh's status")?;
    let mut text = format!(
        "{} {}: {MESH_DEVICE} mtu {}{}, as of {:.1} s ago\n",
        view.host,
        short(&view.id),
        view.device_mtu,
        if view.uso { " with USO" } else { "" },
        age.as_secs_f64()
    );
    if age > STALE {
        text.push_str("the mesh has not rewritten its status since: it may be stuck\n");
    }
    for warning in &view.warnings {
        writeln!(text, "warning: {warning}").unwrap();
    }
    for p in &view.peers {
        peer(&mut text, p, directory);
    }
    for name in &view.names {
        balanced(&mut text, name);
    }
    text.push_str("\nfor no peer\n");
    drops(&mut text, &view.dropped);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::{Arc, Mutex};

    use anyhow::ensure;

    use super::*;
    use crate::mesh::announce::Entry;
    use crate::mesh::balance::{MemberReport, NameReport};
    use crate::mesh::directory::{PeerDirectory, Received};
    use crate::mesh::hello::{Agreement, Disagreement};
    use crate::mesh::status::{Connection, PeerStatus, Reason, Status};
    use crate::mesh::table::Refused;
    use crate::stack::testing::temp_dir;

    fn peer(name: &str, id: &str) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            id: id.repeat(32),
            tally: Arc::default(),
            connection: Mutex::new(Connection::default()),
        }
    }

    /// What a mesh with a peer on a direct path and one it lost writes.
    fn written() -> Value {
        let status = Status {
            host: "arson-1".into(),
            id: "a1".repeat(32),
            device_mtu: 1414,
            uso: true,
            wireguard: Default::default(),
            warnings: Mutex::default(),
            tally: Arc::default(),
            peers: vec![peer("arson-2", "b2"), peer("arson-4", "d4")],
            names: Arc::default(),
        };
        {
            let mut c = status.peers[0].connection.lock().unwrap();
            c.state = "connected";
            c.path = Some("direct");
            c.remote = Some("192.0.2.2:7843".into());
            c.rtt_ms = Some(0.314);
            c.max_packet = Some(1414);
            c.agreed(&Agreement {
                carried: vec!["fdb".into()],
                refused: vec![("spare".into(), Disagreement::Differs)],
            });
        }
        status.peers[1].connection.lock().unwrap().state = "disconnected";
        let rogue = &status.peers[1].tally;
        rogue.add(Reason::Received(Refused::SourceOutsideBlock), 2);
        rogue.add(Reason::SendBuffer, 5);
        status.tally.add(Reason::Uncovered, 1);
        status.peers[0].tally.sent.store(10, Relaxed);
        serde_json::from_str(&status.json()).unwrap()
    }

    fn directory() -> Saved {
        let mut members = BTreeMap::new();
        for (name, address) in [("u4.arson-4", "10.77.0.50"), ("v4.arson-4", "10.77.0.51")] {
            let entry = Entry {
                address: address.parse().unwrap(),
                serve: vec![],
            };
            members.insert(name.parse().unwrap(), entry);
        }
        let received = Received {
            digest: "00".repeat(32),
            members,
        };
        let networks = BTreeMap::from([("fdb".to_string(), received)]);
        let id = "d4".repeat(32);
        Saved::from([("arson-4".to_string(), PeerDirectory { id, networks })])
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn status_shows_each_peers_path_rtt_and_drops() {
        let text = render(&written(), Duration::from_millis(400), &directory()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "arson-1 a1a1a1a1a1: arsmesh0 mtu 1414 with USO, as of 0.4 s ago"
        );
        let at = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).unwrap();
        let two = at("arson-2 ");
        assert_eq!(
            lines[two],
            "arson-2 b2b2b2b2b2: connected, direct 192.0.2.2:7843, rtt 0.31 ms, path mtu 1414"
        );
        assert!(
            lines[two + 1].starts_with("  networks   carries fdb; refuses spare: the two hosts")
        );
        assert_eq!(lines[two + 2], "  directory  none");
        assert_eq!(
            lines[two + 3],
            "  packets    sent 10, received 0, re-segmented 0"
        );
        assert_eq!(lines[two + 4], "  dropped    none");
        let four = at("arson-4 ");
        assert_eq!(lines[four], "arson-4 d4d4d4d4d4: disconnected");
        assert_eq!(lines[four + 2], "  directory  fdb 2");
        assert_eq!(
            lines[four + 4],
            "  dropped           2  received: source outside the peer's block"
        );
        assert_eq!(lines[four + 5], "                    5  send buffer full");
        let none = at("for no peer");
        assert!(lines[none + 1].ends_with("1  no host's block holds it (answered unreachable)"));
        assert!(!text.contains("stuck"));
        let stale = render(&written(), Duration::from_secs(9), &directory()).unwrap();
        assert!(stale.contains("it may be stuck"));
    }

    // [spec:ars:req:network.balanced.status/test]
    #[test]
    fn status_shows_balanced_names_and_reasons() -> Result<()> {
        struct Shown {
            text: String,
            without_names: String,
        }
        fn show() -> Shown {
            let show = || -> Result<Shown> {
                let member = |name: &str, why: Option<&str>| MemberReport {
                    name: name.into(),
                    live: why.is_none(),
                    why: why.map(String::from),
                };
                let name = |name: &str, address: Option<Ipv4Addr>| NameReport {
                    network: "s3".into(),
                    name: name.into(),
                    address,
                    members: vec![
                        member("garage.arson-1", None),
                        member("garage.arson-2", Some("no path to arson-2")),
                    ],
                };
                let mut status = written();
                let without_names = render(&status, Duration::ZERO, &Saved::new())?;
                status["names"] = serde_json::to_value([
                    name("s3", Some("10.78.0.14".parse()?)),
                    name("spare", None),
                ])?;
                Ok(Shown {
                    text: render(&status, Duration::ZERO, &Saved::new())?,
                    without_names,
                })
            };
            show().expect("the set-up")
        }
        fn check(
            Shown {
                text,
                without_names,
            }: Shown,
        ) -> Result<()> {
            let members = "  garage.arson-1           live\n  garage.arson-2           not live: no path to arson-2\n";
            let used = format!("\ns3 on network s3: at 10.78.0.14 here\n{members}");
            let unused = format!("\nspare on network s3: no unit here links to it\n{members}");
            ensure!(text.contains(&used), "{text}");
            ensure!(text.contains(&unused), "{text}");
            ensure!(!without_names.contains("on network"), "{without_names}");
            Ok(())
        }
        check(show())
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn status_takes_what_it_does_not_know() {
        let mut status = written();
        let peers = status["peers"].as_array_mut().unwrap();
        peers[0]["link"] = "wireguard".into();
        peers[1]["link"] = serde_json::json!({ "kind": "carriage", "since": 3 });
        peers[1]["new_counter"] = 4.into();
        peers[1]["dropped"] = serde_json::json!([["a_new_reason", 3]]);
        let text = render(&status, Duration::ZERO, &Saved::new()).unwrap();
        assert!(text.contains("arson-2 b2b2b2b2b2: connected, direct"));
        assert!(text.contains("\n  link       wireguard\n"));
        assert!(text.contains("\n  link       carriage\n"));
        assert!(text.contains("3  a_new_reason"));
        let bare = render(&serde_json::json!({}), Duration::ZERO, &Saved::new()).unwrap();
        assert!(bare.contains("for no peer"));
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn status_shows_the_hosts_warnings() {
        let mut status = written();
        assert!(status.get("warnings").is_none(), "none written while none");
        let text = render(&status, Duration::ZERO, &Saved::new()).unwrap();
        assert!(!text.contains("warning:"));
        status["warnings"] = serde_json::json!(["net.ipv4.conf.all.rp_filter is 1, so"]);
        let text = render(&status, Duration::ZERO, &Saved::new()).unwrap();
        assert_eq!(
            text.lines().nth(1),
            Some("warning: net.ipv4.conf.all.rp_filter is 1, so")
        );
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn status_json_adds_age_and_directory_counts() {
        let shown = json(written(), Duration::from_millis(1500), &directory());
        assert_eq!(shown["age_secs"], 1.5);
        assert_eq!(shown["peers"][1]["directory"]["fdb"], 2);
        assert_eq!(shown["peers"][0]["directory"], serde_json::json!({}));
        assert_eq!(shown["peers"][0]["remote"], "192.0.2.2:7843");
        assert_eq!(
            shown["peers"][1]["dropped"][1],
            serde_json::json!(["send_buffer_full", 5])
        );
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn status_needs_a_running_mesh() {
        let dir = temp_dir("mesh-show");
        let e = load(&dir).unwrap_err();
        assert!(
            format!("{e:#}").contains("the mesh is not running"),
            "{e:#}"
        );
        let path = status_file(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&written()).unwrap()).unwrap();
        let (status, age, directory) = load(&dir).unwrap();
        assert_eq!(status["host"], "arson-1");
        assert!(age < Duration::from_secs(5));
        assert!(directory.is_empty());
    }
}
