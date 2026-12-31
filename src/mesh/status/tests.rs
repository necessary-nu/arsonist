use super::*;
use crate::mesh::hello::Disagreement;
use arsonist_base::testing::temp_dir;

fn status() -> Status {
    Status {
        host: "arson-1".into(),
        id: "ab".repeat(32),
        device_mtu: 1414,
        uso: true,
        wireguard: WireGuardStatus {
            device: Some("arswg0"),
            port: Some(7844),
            mtu: Some(8920),
            unavailable: None,
        },
        warnings: Mutex::default(),
        tally: Arc::default(),
        peers: vec![PeerStatus {
            name: "arson-2".into(),
            id: "cd".repeat(32),
            tally: Arc::default(),
            connection: Mutex::new(Connection::default()),
        }],
        names: Reports::default(),
    }
}

#[test]
fn every_reason_has_its_own_count_and_name() {
    let tally = Tally::default();
    for (i, r) in REASONS.iter().enumerate() {
        tally.add(*r, i as u64 + 1);
    }
    let report = tally.report();
    assert_eq!(report.len(), REASONS.len());
    let mut names: Vec<&String> = report.iter().map(|(n, _)| n).collect();
    names.dedup();
    assert_eq!(names.len(), REASONS.len());
    assert_eq!(tally.get(Reason::Received(Refused::SourceOutsideBlock)), 14);
    assert!(Tally::default().report().is_empty());
}

// [spec:ars:req:network.agreement+1/test]
#[test]
fn the_status_file_reports_refused_networks() {
    let s = status();
    {
        let mut c = s.peers[0].connection.lock().unwrap();
        c.state = "connected";
        c.path = Some("direct");
        c.link = Some("wireguard");
        c.agreed(&Agreement {
            carried: vec!["fdb".into()],
            refused: vec![("spare".into(), Disagreement::Differs)],
        });
    }
    s.peers[0].tally.add(Reason::Received(Refused::NotIpv4), 2);
    s.tally.add(Reason::Uncovered, 1);
    let dir = temp_dir("mesh-status");
    let path = status_file(&dir);
    s.write(&path).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let peer = &v["peers"][0];
    assert_eq!(peer["name"], "arson-2");
    assert_eq!(peer["state"], "connected");
    assert_eq!(peer["carried"][0], "fdb");
    assert_eq!(peer["refused"][0][0], "spare");
    assert!(
        peer["refused"][0][1]
            .as_str()
            .unwrap()
            .contains("differently")
    );
    assert_eq!(
        peer["dropped"][0],
        serde_json::json!(["received_not_ipv4", 2])
    );
    assert_eq!(
        v["dropped"][0],
        serde_json::json!(["unreachable_uncovered", 1])
    );
    assert_eq!(v["device_mtu"], 1414);
}

// [spec:ars:req:mesh.status/test]
#[test]
fn status_file_is_root_only_with_plain_paths() {
    use std::os::unix::fs::MetadataExt;
    let dir = temp_dir("mesh-status-mode");
    let path = status_file(&dir);
    status().write(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let direct: std::net::SocketAddr = "192.0.2.2:7843".parse().unwrap();
    assert_eq!(describe(&TransportAddr::Ip(direct)), "192.0.2.2:7843");
    let relay: iroh::RelayUrl = "https://relay.example.org".parse().unwrap();
    assert_eq!(
        describe(&TransportAddr::Relay(relay)),
        "https://relay.example.org/"
    );
}

// [spec:ars:req:network.wireguard/test]
#[test]
fn the_status_file_names_each_peers_link() {
    let mut s = status();
    s.peers[0].connection.lock().unwrap().link = Some("wireguard");
    let v: serde_json::Value = serde_json::from_str(&s.json()).unwrap();
    assert_eq!(v["peers"][0]["link"], "wireguard");
    assert_eq!(
        v["wireguard"],
        serde_json::json!({"device": "arswg0", "port": 7844, "mtu": 8920})
    );
    s.wireguard = WireGuardStatus {
        unavailable: Some("the wireguard kernel module is not loaded".into()),
        ..Default::default()
    };
    *s.peers[0].connection.lock().unwrap() = Connection::default();
    let v: serde_json::Value = serde_json::from_str(&s.json()).unwrap();
    assert_eq!(v["peers"][0]["link"], serde_json::Value::Null);
    assert_eq!(
        v["wireguard"],
        serde_json::json!({"unavailable": "the wireguard kernel module is not loaded"})
    );
}

// [spec:ars:req:mesh.status/test]
#[test]
fn the_status_file_carries_the_hosts_warnings() {
    let s = status();
    let v: serde_json::Value = serde_json::from_str(&s.json()).unwrap();
    assert!(v.get("warnings").is_none(), "{v}");
    s.warnings.lock().unwrap().push("all is 1".into());
    let v: serde_json::Value = serde_json::from_str(&s.json()).unwrap();
    assert_eq!(v["warnings"], serde_json::json!(["all is 1"]));
}
