use std::os::unix::fs::PermissionsExt;

use anyhow::ensure;
use arsonist_base::testing::temp_dir;

use super::*;
use crate::mesh::announce::Entry;
use crate::mesh::config::testing::parse;
use crate::mesh::member::MemberState;

/// arson-1, whose peers are arson-2 (0) and arson-3 (1), carrying fdb (0)
/// with both and spare (1) with arson-3.
fn table() -> Arc<Table> {
    let tables = parse(&format!(
        r#"[mesh]
name = "arson-1"
[mesh.hosts]
arson-2 = "{}"
arson-3 = "{}"
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = {{ arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28" }}
[networks.spare]
subnet = "10.79.0.0/24"
transport = "any"
hosts = {{ arson-1 = "10.79.0.0/29", arson-3 = "10.79.0.8/29" }}
"#,
        "b2".repeat(32),
        "c4".repeat(32)
    ))
    .unwrap();
    Arc::new(Table::new(&tables.mesh, &tables.networks))
}

fn members(entries: &[(&str, &str)]) -> Members {
    entries
        .iter()
        .map(|(name, address)| {
            let entry = Entry {
                address: address.parse().unwrap(),
                serve: vec!["4500/tcp".parse().unwrap()],
            };
            (name.parse().unwrap(), entry)
        })
        .collect()
}

fn announced(networks: &[(&str, &[(&str, &str)])]) -> Announcement {
    networks
        .iter()
        .map(|(network, entries)| (network.to_string(), members(entries)))
        .collect()
}

fn received(table: &Table, network: usize, entries: &[(&str, &str)]) -> Received {
    Received {
        digest: hex(&table.networks[network].digest),
        members: members(entries),
    }
}

/// What the firewall would resolve, as `network member address` lines.
fn resolved(saved: &Saved) -> Vec<String> {
    remote_members(saved)
        .iter()
        .flat_map(|(n, m)| m.iter().map(move |(k, a)| format!("{n} {k} {a}")))
        .collect()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// [spec:ars:req:network.directory/test]
#[test]
fn the_directory_is_kept_privately_on_disk() {
    let state = temp_dir("mesh-directory");
    let path = directory_file(&state);
    assert_eq!(load(&path).unwrap(), Saved::new(), "nothing kept yet");
    let t = table();
    let mut saved = Saved::new();
    saved.insert(
        "arson-2".into(),
        PeerDirectory {
            id: t.peers[0].id.to_string(),
            networks: [(
                "fdb".into(),
                received(&t, 0, &[("fdb.arson-2", "10.77.0.17")]),
            )]
            .into(),
        },
    );
    save(&path, &saved).unwrap();
    assert_eq!(load(&path).unwrap(), saved);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    let left: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["directory.json"], "replaced whole, through a rename");
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"serve\": [\n"), "{text}");

    save(&path, &Saved::new()).unwrap();
    assert_eq!(load(&path).unwrap(), Saved::new());
    fs::write(&path, "{").unwrap();
    assert!(load(&path).is_err());
    fs::remove_dir_all(&state).unwrap();
}

// [spec:ars:req:network.directory/test]
#[test]
fn announcements_replace_what_came_before() {
    let t = table();
    let directory = Directory::new(t.clone(), Saved::new());
    let both = [true, true];
    let first = directory.connected(0, &both);
    let fdb = [
        ("fdb.arson-2", "10.77.0.17"),
        ("garage.arson-2", "10.77.0.18"),
    ];
    assert!(directory.received(0, first, announced(&[("fdb", &fdb)])));
    assert!(!directory.received(0, first, announced(&[("fdb", &fdb)])));
    assert_eq!(
        resolved(&directory.snapshot()),
        [
            "fdb fdb.arson-2 10.77.0.17",
            "fdb garage.arson-2 10.77.0.18"
        ]
    );
    assert_eq!(
        directory.snapshot()["arson-2"].id,
        t.peers[0].id.to_string()
    );

    // Each announcement is the whole set, so one left out is removed.
    let fewer = announced(&[("fdb", &[("fdb.arson-2", "10.77.0.17")])]);
    assert!(directory.received(0, first, fewer));
    assert_eq!(
        resolved(&directory.snapshot()),
        ["fdb fdb.arson-2 10.77.0.17"]
    );

    // A connection that another replaced is not listened to.
    let second = directory.connected(0, &both);
    assert!(!directory.received(0, first, announced(&[("fdb", &fdb)])));
    let three = announced(&[("fdb", &[("fdb-3.arson-3", "10.77.0.33")])]);
    let to_three = directory.connected(1, &both);
    assert!(directory.received(1, to_three, three));
    assert_eq!(resolved(&directory.snapshot()).len(), 2);

    // Reconnected without carrying fdb: what it announced on fdb goes.
    directory.connected(1, &[false, true]);
    assert_eq!(
        resolved(&directory.snapshot()),
        ["fdb fdb.arson-2 10.77.0.17"]
    );
    assert!(directory.received(0, second, Announcement::new()));
    assert_eq!(directory.snapshot(), Saved::new());
}

// [spec:ars:req:network.directory/test]
#[test]
fn what_the_configuration_forbids_is_pruned() {
    let t = table();
    let peer = |i: usize, networks: Vec<(&str, Received)>| PeerDirectory {
        id: t.peers[i].id.to_string(),
        networks: networks
            .into_iter()
            .map(|(n, r)| (n.to_string(), r))
            .collect(),
    };
    let mut stale = received(&t, 0, &[("fdb-3.arson-3", "10.77.0.33")]);
    stale.digest = "00".repeat(32);
    let mut saved = Saved::new();
    saved.insert(
        "arson-2".into(),
        peer(
            0,
            vec![
                (
                    "fdb",
                    received(
                        &t,
                        0,
                        &[("fdb.arson-2", "10.77.0.17"), ("odd.arson-2", "10.77.0.40")],
                    ),
                ),
                ("spare", received(&t, 1, &[("s.arson-2", "10.79.0.2")])),
            ],
        ),
    );
    saved.insert("arson-3".into(), peer(1, vec![("fdb", stale)]));
    let mut rebound = peer(
        0,
        vec![("fdb", received(&t, 0, &[("x.arson-4", "10.77.0.49")]))],
    );
    saved.insert("arson-4".into(), rebound.clone());
    rebound.id = "ab".repeat(32);
    saved.insert("arson-5".into(), rebound);
    let (kept, dropped) = prune(&t, saved);
    assert_eq!(resolved(&kept), ["fdb fdb.arson-2 10.77.0.17"]);
    let dropped = dropped.join("\n");
    for why in [
        "odd.arson-2 at 10.77.0.40 on network fdb: not a member address of arson-2's block",
        "arson-2's members on network spare: the network is no longer defined as it was",
        "arson-3's members on network fdb: the network is no longer defined as it was",
        "arson-4: no longer in [mesh.hosts]",
        "arson-5: no longer in [mesh.hosts]",
    ] {
        assert!(dropped.contains(why), "{why} in {dropped}");
    }

    let mut moved = Saved::new();
    let mut other = peer(
        1,
        vec![("fdb", received(&t, 0, &[("fdb-3.arson-3", "10.77.0.33")]))],
    );
    assert_eq!(
        prune(&t, [("arson-3".to_string(), other.clone())].into())
            .0
            .len(),
        1
    );
    other.id = t.peers[0].id.to_string();
    moved.insert("arson-3".into(), other);
    let (kept, dropped) = prune(&t, moved);
    assert!(kept.is_empty());
    assert_eq!(dropped, ["arson-3: [mesh.hosts] lists another key for it"]);
}

#[test]
fn stopping_writes_out_what_changed_first() {
    let t = table();
    let directory = Directory::new(t, Saved::new());
    let wait = Duration::from_millis(10);
    assert_eq!(
        directory.next(wait),
        Some(Saved::new()),
        "the first is written"
    );
    assert_eq!(
        directory.next(wait),
        Some(Saved::new()),
        "a retry after the wait"
    );
    let connection = directory.connected(0, &[true, true]);
    let fdb = announced(&[("fdb", &[("fdb.arson-2", "10.77.0.17")])]);
    directory.received(0, connection, fdb);
    directory.stop();
    assert!(directory.stopped_within(Duration::ZERO));
    assert_eq!(directory.next(wait).map(|s| s.len()), Some(1));
    assert_eq!(directory.next(wait), None);
}

#[test]
fn blocks_follow_what_the_two_carry() {
    let t = table();
    let names = |peer, carried: &[bool]| -> Vec<String> {
        blocks(&t, peer, carried)
            .iter()
            .map(|(n, b)| format!("{n} {b}"))
            .collect()
    };
    assert_eq!(names(0, &[true, true]), ["fdb 10.77.0.16/28"]);
    assert_eq!(
        names(1, &[true, true]),
        ["fdb 10.77.0.32/28", "spare 10.79.0.8/29"]
    );
    assert_eq!(names(1, &[false, true]), ["spare 10.79.0.8/29"]);
    assert!(names(1, &[false, false]).is_empty());
}

// [spec:ars:req:network.balanced.live/test]
#[test]
fn what_a_lost_peer_said_is_forgotten() -> Result<()> {
    struct Known {
        before: usize,
        heard: usize,
        replacing: usize,
        from_replaced: usize,
        lost: usize,
        other_peer: usize,
        saved: bool,
    }
    fn follow() -> Known {
        let follow = || -> Result<Known> {
            let directory = Directory::new(table(), Saved::new());
            let states = |members: &[&str]| -> Result<States> {
                let live = |m: &&str| Ok((m.parse()?, MemberState::Live));
                let members = members.iter().map(live).collect::<Result<_>>()?;
                Ok(States::from([("fdb".to_string(), members)]))
            };
            let count = |peer: usize| directory.states()[peer].values().map(|m| m.len()).sum();
            let before = count(0);
            let first = directory.connected(0, &[true, false]);
            directory.heard(0, first, states(&["a.arson-2", "b.arson-2"])?);
            let other = directory.connected(1, &[true, true]);
            directory.heard(1, other, states(&["c.arson-3"])?);
            let heard = count(0);
            let second = directory.connected(0, &[true, false]);
            let replacing = count(0);
            directory.heard(0, second, states(&["a.arson-2"])?);
            directory.heard(0, first, states(&["a.arson-2", "b.arson-2"])?);
            let from_replaced = count(0);
            directory.lost(0);
            Ok(Known {
                before,
                heard,
                replacing,
                from_replaced,
                lost: count(0),
                other_peer: count(1),
                saved: !directory.snapshot().is_empty(),
            })
        };
        follow().expect("the set-up")
    }
    fn check(
        Known {
            before,
            heard,
            replacing,
            from_replaced,
            lost,
            other_peer,
            saved,
        }: Known,
    ) -> Result<()> {
        ensure!(before == 0, "nothing is live before the peer says so");
        ensure!(heard == 2, "{heard}");
        ensure!(replacing == 2, "a connection in place of another forgot");
        ensure!(from_replaced == 1, "the replaced connection was heard");
        ensure!(lost == 0 && other_peer == 1, "{lost}, {other_peer}");
        ensure!(!saved, "states are never kept on disk");
        Ok(())
    }
    check(follow())
}
