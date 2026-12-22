use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::ensure;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

use super::*;
use crate::config::Config;
use crate::mesh::announce::{Entry, MAX_MESSAGE};
use crate::mesh::directory::{Saved, remote_members};
use crate::mesh::endpoint::{self, ALPN, Membership, Options};
use crate::mesh::transport;
use crate::stack::live::MemberState;
use crate::stack::testing::DIGEST;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Host `name` of a mesh with `other`: both are in fdb and spare.
fn config(name: &str, other: &str, other_key: &SecretKey) -> Config {
    let text = format!(
        r#"[stacks]
kernel = "k@{DIGEST}"
[mesh]
name = "{name}"
[mesh.hosts]
{other} = "{}"
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = {{ arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28" }}
[networks.spare]
subnet = "10.79.0.0/24"
transport = "any"
hosts = {{ arson-1 = "10.79.0.0/28", arson-2 = "10.79.0.16/28" }}
"#,
        hex(other_key.public().as_bytes())
    );
    Config::parse(&text, Path::new("c.toml"), 16).unwrap()
}

struct Host {
    endpoint: Endpoint,
    directory: Arc<Directory>,
    local: watch::Sender<Option<Arc<Announcement>>>,
    states: watch::Sender<Arc<States>>,
    exchange: Exchange,
}

async fn host(name: &str, key: &SecretKey, other: &str, other_key: &SecretKey) -> Host {
    let table = Arc::new(Table::new(&config(name, other, other_key)).unwrap());
    let endpoint = endpoint::bind(Options {
        key: key.clone(),
        bind: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        relays: RelayMode::Disabled,
        relay_tls: None,
        members: Membership::new(vec![other_key.public()]),
        transport: transport::config(1500, true),
        max_udp_payload: transport::max_udp_payload(1500, &[]),
    })
    .await
    .unwrap();
    let directory = Arc::new(Directory::new(table.clone(), Saved::new()));
    let (local, announced) = watch::channel(None);
    let (states, told) = watch::channel(Arc::new(States::new()));
    let exchange = Exchange {
        table,
        directory: directory.clone(),
        local: announced,
        states: told,
    };
    Host {
        endpoint,
        directory,
        local,
        states,
        exchange,
    }
}

async fn pair() -> (Host, Host) {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    (
        host("arson-1", &a, "arson-2", &b).await,
        host("arson-2", &b, "arson-1", &a).await,
    )
}

/// A connection from `a` to `b`, as each end has it.
async fn connect(a: &Host, b: &Host) -> (Connection, Connection) {
    let at = EndpointAddr::new(b.endpoint.id()).with_ip_addr(b.endpoint.bound_sockets()[0]);
    let (out, incoming) = tokio::join!(a.endpoint.connect(at, ALPN), async {
        b.endpoint.accept().await.unwrap().await
    });
    (out.unwrap(), incoming.unwrap())
}

/// Attaches `host`'s end of `conn`, carrying fdb alone.
fn attach_fdb(host: &Host, conn: &Connection) {
    let carried = host.exchange.table.carried(&["fdb".to_string()]);
    host.exchange.attach(0, conn, &carried);
}

fn announced(entries: &[(&str, &str, &str)]) -> Announcement {
    let mut announcement = Announcement::new();
    for (network, name, address) in entries {
        let entry = Entry {
            address: address.parse().unwrap(),
            serve: vec!["4500/tcp".parse().unwrap()],
        };
        announcement
            .entry(network.to_string())
            .or_default()
            .insert(name.parse().unwrap(), entry);
    }
    announcement
}

fn resolved(directory: &Directory) -> Vec<String> {
    remote_members(&directory.snapshot())
        .iter()
        .flat_map(|(n, m)| m.iter().map(move |(k, a)| format!("{n} {k} {a}")))
        .collect()
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    let wait = async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .is_ok(),
        "{what}"
    );
}

// [spec:ars:req:network.directory/test]
#[tokio::test]
async fn members_reach_peers_and_follow_changes() {
    let (a, b) = pair().await;
    let u1 = ("fdb", "u1.arson-1", "10.77.0.2");
    a.local
        .send(Some(Arc::new(announced(&[
            u1,
            ("spare", "s1.arson-1", "10.79.0.2"),
        ]))))
        .unwrap();
    let (out, incoming) = connect(&a, &b).await;
    attach_fdb(&a, &out);
    attach_fdb(&b, &incoming);
    let only_fdb = || resolved(&b.directory) == ["fdb u1.arson-1 10.77.0.2"];
    eventually("arson-2 has arson-1's member of fdb", only_fdb).await;
    let entry = &b.directory.snapshot()["arson-1"].networks["fdb"].members;
    assert_eq!(
        entry.values().next().unwrap().serve[0].to_string(),
        "4500/tcp"
    );
    assert!(
        resolved(&a.directory).is_empty(),
        "arson-2 knows no members yet"
    );

    let u2 = ("fdb", "u2.arson-2", "10.77.0.18");
    b.local.send(Some(Arc::new(announced(&[u2])))).unwrap();
    let back = || resolved(&a.directory) == ["fdb u2.arson-2 10.77.0.18"];
    eventually("arson-1 has arson-2's", back).await;

    let u4 = ("fdb", "u4.arson-1", "10.77.0.4");
    a.local.send(Some(Arc::new(announced(&[u1, u4])))).unwrap();
    eventually("a new member follows", || resolved(&b.directory).len() == 2).await;
    a.local.send(Some(Arc::new(Announcement::new()))).unwrap();
    eventually("removals follow", || resolved(&b.directory).is_empty()).await;
    a.endpoint.close().await;
    b.endpoint.close().await;
}

// [spec:ars:req:network.directory/test]
#[tokio::test]
async fn forged_and_oversized_announcements_are_refused() {
    let (rogue, b) = pair().await;
    let (out, incoming) = connect(&rogue, &b).await;
    attach_fdb(&b, &incoming);
    let mut stream = out.open_uni().await.unwrap();
    let forged = announced(&[
        ("fdb", "ok.arson-1", "10.77.0.3"),
        ("fdb", "forged.arson-2", "10.77.0.18"),
        ("fdb", "outside.arson-1", "10.77.0.20"),
        ("spare", "spare.arson-1", "10.79.0.2"),
    ]);
    let (message, _) = announce::encode(&forged, &States::new());
    announce::write_message(&mut stream, &message)
        .await
        .unwrap();
    let kept = || resolved(&b.directory) == ["fdb ok.arson-1 10.77.0.3"];
    eventually("only the entry arson-1 may make is kept", kept).await;

    let too_long = (MAX_MESSAGE as u32 + 1).to_be_bytes();
    stream.write_all(&too_long).await.unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(10), stream.stopped()).await;
    assert_eq!(
        stopped.unwrap().unwrap(),
        Some(VarInt::from_u32(STOP_UNREADABLE))
    );
    assert!(kept(), "the last directory stays");
    rogue.endpoint.close().await;
    b.endpoint.close().await;
}

#[test]
fn only_carried_networks_are_announced() {
    let all = announced(&[
        ("fdb", "u1.arson-1", "10.77.0.2"),
        ("fdb", "u4.arson-1", "10.77.0.4"),
        ("spare", "s1.arson-1", "10.79.0.2"),
    ]);
    let fdb = for_peer(&all, &["fdb".to_string()]);
    assert_eq!(fdb.keys().collect::<Vec<_>>(), ["fdb"]);
    assert_eq!(fdb["fdb"].len(), 2);
    assert!(for_peer(&all, &[]).is_empty());
    assert_eq!(summary(&all), "3 member(s) on fdb, spare");
    assert_eq!(summary(&Announcement::new()), "no members");
}

// [spec:ars:req:network.directory/test]
#[tokio::test]
async fn messages_follow_one_another_on_one_stream() {
    let (a, b) = pair().await;
    let (out, incoming) = connect(&a, &b).await;
    let mut stream = out.open_uni().await.unwrap();
    for message in [&b"first"[..], b"", b"third"] {
        announce::write_message(&mut stream, message).await.unwrap();
    }
    stream.finish().unwrap();
    let mut theirs = incoming.accept_uni().await.unwrap();
    let mut read = vec![];
    while let Some(message) = announce::read_message(&mut theirs).await.unwrap() {
        read.push(String::from_utf8(message).unwrap());
    }
    assert_eq!(read, ["first", "", "third"]);
    a.endpoint.close().await;
    b.endpoint.close().await;
}

// [spec:ars:req:network.directory/test]
#[tokio::test]
async fn a_stream_of_another_kind_is_stopped() {
    let (rogue, b) = pair().await;
    let (out, incoming) = connect(&rogue, &b).await;
    attach_fdb(&b, &incoming);
    let mut stream = out.open_uni().await.unwrap();
    let hello = b"arsonist-mesh 1\nboot 0000000000000004\n";
    announce::write_message(&mut stream, hello).await.unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(10), stream.stopped()).await;
    assert_eq!(
        stopped.unwrap().unwrap(),
        Some(VarInt::from_u32(STOP_UNREADABLE))
    );
    assert!(b.directory.snapshot().is_empty());
    rogue.endpoint.close().await;
    b.endpoint.close().await;
}

// [spec:ars:req:network.balanced.live/test]
#[tokio::test]
async fn a_peer_hears_how_members_are() -> Result<()> {
    struct Heard {
        with_members: Vec<String>,
        after_a_change: Vec<String>,
    }
    fn lines(directory: &Directory) -> Vec<String> {
        directory.states()[0]
            .iter()
            .flat_map(|(n, m)| m.iter().map(move |(k, s)| format!("{n} {k} {s}")))
            .collect()
    }
    fn say(host: &Host, state: MemberState) -> Result<()> {
        let mut states = States::new();
        for network in ["fdb", "spare"] {
            let members = states.entry(network.into()).or_default();
            members.insert("fdb.arson-1".parse()?, state);
        }
        host.states.send_replace(Arc::new(states));
        Ok(())
    }
    async fn hear() -> Heard {
        let hear = async {
            let (one, two) = pair().await;
            say(&one, MemberState::Live)?;
            let (out, incoming) = connect(&one, &two).await;
            attach_fdb(&one, &out);
            attach_fdb(&two, &incoming);
            let member = announced(&[("fdb", "fdb.arson-1", "10.77.0.1")]);
            one.local.send_replace(Some(Arc::new(member)));
            eventually("the first states", || !lines(&two.directory).is_empty()).await;
            let with_members = lines(&two.directory);
            say(&one, MemberState::Stopping)?;
            eventually("the change", || lines(&two.directory) != with_members).await;
            Ok(Heard {
                after_a_change: lines(&two.directory),
                with_members,
            })
        };
        let hear: Result<Heard> = hear.await;
        hear.expect("the set-up")
    }
    fn check(
        Heard {
            with_members,
            after_a_change,
        }: Heard,
    ) -> Result<()> {
        // The connection carries fdb alone, so it hears nothing of spare.
        ensure!(with_members == ["fdb fdb.arson-1 live"], "{with_members:?}");
        ensure!(
            after_a_change == ["fdb fdb.arson-1 stopping"],
            "{after_a_change:?}"
        );
        Ok(())
    }
    check(hear().await)
}
