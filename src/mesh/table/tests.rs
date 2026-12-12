use std::path::Path;

use super::*;
use crate::mesh::packet::testing::{tcp_between, udp_between};
use crate::stack::testing::DIGEST;

pub(crate) const ARSON_2: &str = "b21a4c9e0f6d3a7b8c1e2d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d69d";
pub(crate) const ARSON_3: &str = "c4e1d2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90a1b202";

/// arson-1 in the design's network fdb, a network "spare" it shares with
/// arson-3 only, and a network "other" that does not list it.
pub(crate) fn design() -> Table {
    let text = format!(
        r#"[stacks]
kernel = "k@{DIGEST}"
[mesh]
name = "arson-1"
[mesh.hosts]
arson-2 = "{ARSON_2}"
arson-3 = "{ARSON_3}"
[mesh.addresses]
arson-3 = ["192.0.2.3:7843"]
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = {{ arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28" }}
[networks.spare]
subnet = "10.79.0.0/24"
transport = "any"
hosts = {{ arson-3 = "10.79.0.8/29", arson-1 = "10.79.0.0/29" }}
[networks.other]
subnet = "10.80.0.0/24"
transport = "any"
hosts = {{ arson-2 = "10.80.0.0/29" }}
"#
    );
    Table::new(&Config::parse(&text, Path::new("c.toml"), 16).unwrap()).unwrap()
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().unwrap()
}

#[test]
fn the_table_follows_the_configuration() {
    let t = design();
    assert_eq!(t.host, "arson-1");
    let names: Vec<&str> = t.peers.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["arson-2", "arson-3"]);
    assert_eq!(t.peers[1].addresses, ["192.0.2.3:7843".parse().unwrap()]);
    assert!(t.peers[0].addresses.is_empty());
    let names: Vec<&str> = t.networks.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["fdb", "spare"], "other does not list arson-1");
    assert_eq!(t.networks[1].blocks, [(1, "10.79.0.8/29".parse().unwrap())]);
    assert!(t.connects_to(0) && t.connects_to(1));
    let lonely = Table {
        networks: vec![],
        ..t.clone()
    };
    assert!(
        !lonely.connects_to(0),
        "a network with one member host opens nothing"
    );
}

// [spec:ars:req:network.carriage+1/test]
#[test]
fn packets_route_to_the_host_owning_the_destination() {
    let t = design();
    let cases = [
        (
            "10.77.0.17",
            Route::Peer {
                network: 0,
                peer: 0,
            },
        ),
        (
            "10.77.0.47",
            Route::Peer {
                network: 0,
                peer: 1,
            },
        ),
        (
            "10.79.0.9",
            Route::Peer {
                network: 1,
                peer: 1,
            },
        ),
        ("10.77.0.2", Route::Own { network: 0 }),
        ("10.79.0.7", Route::Own { network: 1 }),
        ("10.77.0.200", Route::Uncovered { network: 0 }),
        ("10.79.0.16", Route::Uncovered { network: 1 }),
        ("10.80.0.1", Route::Outside),
        ("192.0.2.1", Route::Outside),
    ];
    for (dst, route) in cases {
        assert_eq!(t.route(ip(dst)), route, "{dst}");
    }
}

// [spec:ars:req:network.failure/test]
#[test]
fn answers_come_from_a_remote_block() {
    let t = design();
    assert_eq!(t.icmp_source(0, ip("10.77.0.17")), Some(ip("10.77.0.16")));
    assert_eq!(t.icmp_source(0, ip("10.77.0.40")), Some(ip("10.77.0.32")));
    assert_eq!(t.icmp_source(0, ip("10.77.0.200")), Some(ip("10.77.0.16")));
    assert_eq!(t.icmp_source(1, ip("10.79.0.100")), Some(ip("10.79.0.8")));
    for (n, network) in t.networks.iter().enumerate() {
        let source = t.icmp_source(n, network.subnet.base()).unwrap();
        assert!(network.subnet.contains(source) && !network.own.contains(source));
        assert!(matches!(t.route(source), Route::Peer { .. }));
    }
}

// [spec:ars:req:network.agreement+1/test]
#[test]
fn hosts_offer_the_networks_they_share() {
    let t = design();
    let names =
        |offer: Vec<(String, [u8; 32])>| offer.into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(names(t.offer(0)), ["fdb"]);
    assert_eq!(names(t.offer(1)), ["fdb", "spare"]);
    assert_eq!(t.offer(1)[0].1, t.networks[0].digest);
    assert_eq!(t.carried(&["spare".into()]), [false, true]);
}

// [spec:ars:req:network.carriage+1/test]
#[test]
fn receipt_admits_only_the_senders_block_to_ours() {
    let t = design();
    let both = [true, true];
    let udp = |src: &str, dst: &str| udp_between(ip(src), ip(dst), 100, true);
    assert_eq!(t.admit(1, &both, &udp("10.77.0.33", "10.77.0.2")), Ok(()));
    assert_eq!(t.admit(0, &both, &udp("10.77.0.17", "10.77.0.2")), Ok(()));
    let tcp = tcp_between(ip("10.79.0.9"), ip("10.79.0.2"), 1000, 1, 0x10, false);
    assert_eq!(t.admit(1, &both, &tcp), Ok(()));
    let cases = [
        (
            1,
            both,
            udp("10.77.0.17", "10.77.0.2"),
            Refused::SourceOutsideBlock,
        ),
        (
            1,
            both,
            udp("10.77.0.200", "10.77.0.2"),
            Refused::SourceOutsideBlock,
        ),
        (
            1,
            both,
            udp("10.77.0.33", "10.77.0.17"),
            Refused::DestinationOutsideBlock,
        ),
        (
            1,
            both,
            udp("10.77.0.33", "10.79.0.2"),
            Refused::SourceOutsideBlock,
        ),
        (
            1,
            both,
            udp("10.80.0.1", "10.80.0.2"),
            Refused::DestinationOutsideBlock,
        ),
        (
            1,
            [true, false],
            udp("10.79.0.9", "10.79.0.2"),
            Refused::NetworkNotCarried,
        ),
        (
            0,
            both,
            udp("10.79.0.9", "10.79.0.2"),
            Refused::NetworkNotCarried,
        ),
    ];
    for (peer, carried, p, refused) in cases {
        assert_eq!(
            t.admit(peer, &carried, &p),
            Err(refused),
            "{peer} {carried:?}"
        );
    }
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    assert_eq!(t.admit(1, &both, &v6), Err(Refused::NotIpv4));
    let mut short = udp("10.77.0.33", "10.77.0.2");
    short.pop();
    assert_eq!(t.admit(1, &both, &short), Err(Refused::NotIpv4));
    assert_eq!(Refused::SourceOutsideBlock.name(), "source_outside_block");
}

#[test]
fn local_sources_are_this_hosts_block() {
    let t = design();
    assert!(t.local_source(0, ip("10.77.0.2")));
    assert!(!t.local_source(0, ip("10.77.0.17")));
    assert!(!t.local_source(1, ip("10.77.0.2")));
}
