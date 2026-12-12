use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

use iroh::{EndpointId, RelayMode, SecretKey};
use tokio::sync::mpsc;

use super::*;
use crate::mesh::endpoint::{self, Membership, Options};
use crate::mesh::transport;

fn loopback() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

async fn bind(key: SecretKey, members: Vec<EndpointId>) -> Endpoint {
    endpoint::bind(Options {
        key,
        bind: vec![loopback()],
        relays: RelayMode::Disabled,
        relay_tls: None,
        members: Membership::new(members),
        transport: transport::config(1500, true),
        max_udp_payload: transport::max_udp_payload(1500, &[loopback()]),
    })
    .await
    .unwrap()
}

fn hello(networks: &[(&str, u8)]) -> Hello {
    Hello {
        boot: 7,
        wireguard: None,
        networks: networks
            .iter()
            .map(|(n, d)| (n.to_string(), [*d; 32]))
            .collect(),
    }
}

/// Answers every probe on `ep` with `ours`, as a peer's mesh does; each
/// answer's outcome comes on the returned channel.
fn answering(ep: &Endpoint, ours: Hello) -> mpsc::UnboundedReceiver<Result<()>> {
    let (answered, answers) = mpsc::unbounded_channel();
    let ep = ep.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (ours, answered) = (ours.clone(), answered.clone());
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = answered.send(answer(conn, ours).await);
                }
            });
        }
    });
    answers
}

/// A UDP relay to `to`, at the address it returns, that drops the QUIC
/// packets with a short header from its client for `hold` after the first:
/// what the client sends once its handshake is done, its hello among them,
/// while the handshake itself goes through.
async fn lossy(to: SocketAddr, hold: Duration) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut buf, mut client, mut first) = (vec![0; 65_536], None, None);
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let short = buf[0] & 0x80 == 0;
            let dest = if from == to {
                client
            } else if short && first.get_or_insert_with(Instant::now).elapsed() < hold {
                None
            } else {
                client = Some(from);
                Some(to)
            };
            if let Some(dest) = dest {
                let _ = socket.send_to(&buf[..n], dest).await;
            }
        }
    });
    at
}

fn at(ep: &Endpoint) -> EndpointAddr {
    EndpointAddr::new(ep.id()).with_ip_addr(ep.bound_sockets()[0])
}

const QUICK: Limits = Limits {
    connect: Duration::from_secs(2),
    hello: Duration::from_secs(2),
    direct: Duration::from_secs(1),
};

// [spec:ars:req:mesh.check/test]
#[tokio::test]
async fn a_reachable_peer_gives_a_direct_path() {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let (ea, eb) = (
        bind(a.clone(), vec![b.public()]).await,
        bind(b, vec![a.public()]).await,
    );
    answering(&eb, hello(&[("fdb", 1)]));
    let probed = probe(&ea, at(&eb), &hello(&[("fdb", 1)]), "fdb", &QUICK).await;
    assert_eq!(probed.1, None);
    let path = probed.0.as_ref().unwrap();
    assert_eq!(path.kind, "direct");
    assert_eq!(path.remote, eb.bound_sockets()[0].to_string());
    assert!(path.rtt_ms >= 0.0);
    assert_eq!(result(&probed), "direct");
    for e in [ea, eb] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.check/test]
#[tokio::test]
async fn the_peer_reads_the_hello_before_the_close() {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let (ea, eb) = (
        bind(a.clone(), vec![b.public()]).await,
        bind(b, vec![a.public()]).await,
    );
    let mut answers = answering(&eb, hello(&[("fdb", 1)]));
    // The prober's hello is lost until the relay lets it through, while the
    // peer's arrives at once.
    let relay = lossy(eb.bound_sockets()[0], Duration::from_millis(300)).await;
    let addr = EndpointAddr::new(eb.id()).with_ip_addr(relay);
    let probed = probe(&ea, addr, &hello(&[("fdb", 1)]), "fdb", &QUICK).await;
    assert_eq!((result(&probed), &probed.1), ("direct", &None));
    let answered = tokio::time::timeout(Duration::from_secs(10), answers.recv()).await;
    let answered = answered.expect("the peer answered").unwrap();
    assert!(
        answered.is_ok(),
        "the peer's side of the probe: {answered:?}"
    );
    for e in [ea, eb] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.check/test]
// [spec:ars:req:network.agreement+1/test]
#[tokio::test]
async fn a_network_defined_differently_is_a_mismatch() {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let (ea, eb) = (
        bind(a.clone(), vec![b.public()]).await,
        bind(b, vec![a.public()]).await,
    );
    answering(&eb, hello(&[("fdb", 1), ("spare", 3)]));
    let ours = hello(&[("fdb", 1), ("spare", 2)]);
    let (path, failure) = probe(&ea, at(&eb), &ours, "spare", &QUICK).await;
    let Some(Failure::Mismatch(why)) = &failure else {
        panic!("{failure:?}");
    };
    assert!(why.contains("differently"), "{why}");
    assert_eq!(
        path.unwrap().kind,
        "direct",
        "the pair connected all the same"
    );
    let (_, failure) = probe(&ea, at(&eb), &ours, "logs", &QUICK).await;
    assert!(matches!(failure, Some(Failure::Mismatch(w)) if w.contains("neither")));
    for e in [ea, eb] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.check/test]
// [spec:ars:req:mesh.membership/test]
#[tokio::test]
async fn a_peer_that_lists_another_key_refuses() {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let ea = bind(a, vec![b.public()]).await;
    let eb = bind(b, vec![SecretKey::generate().public()]).await;
    answering(&eb, hello(&[("fdb", 1)]));
    let probed = probe(&ea, at(&eb), &hello(&[("fdb", 1)]), "fdb", &QUICK).await;
    assert!(
        matches!(&probed.1, Some(Failure::NotAMember(why)) if why.contains("not a member")),
        "{probed:?}"
    );
    assert_eq!((probed.0, result(&(None, probed.1))), (None, "none"));
    for e in [ea, eb] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.check/test]
#[tokio::test]
async fn another_key_at_the_address_fails_tls() {
    let (a, b, c) = (
        SecretKey::generate(),
        SecretKey::generate(),
        SecretKey::generate(),
    );
    let ea = bind(a.clone(), vec![c.public()]).await;
    let eb = bind(b, vec![a.public()]).await;
    answering(&eb, hello(&[("fdb", 1)]));
    // [mesh.hosts] says c, but b answers at the address.
    let wrong = EndpointAddr::new(c.public()).with_ip_addr(eb.bound_sockets()[0]);
    let (path, failure) = probe(&ea, wrong, &hello(&[("fdb", 1)]), "fdb", &QUICK).await;
    assert!(matches!(&failure, Some(Failure::Tls(_))), "{failure:?}");
    assert_eq!(path, None);
    for e in [ea, eb] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.check/test]
#[tokio::test]
async fn silence_unlisted_hosts_and_no_address_differ() {
    let (a, b, d) = (
        SecretKey::generate(),
        SecretKey::generate(),
        SecretKey::generate(),
    );
    let ea = bind(a, vec![b.public(), d.public()]).await;
    let ours = hello(&[("fdb", 1)]);
    // Nothing answers on a socket that only takes datagrams in.
    let silent = UdpSocket::bind(loopback()).unwrap();
    let addr = EndpointAddr::new(b.public()).with_ip_addr(silent.local_addr().unwrap());
    let (path, failure) = probe(&ea, addr, &ours, "fdb", &QUICK).await;
    assert_eq!((path, failure), (None, Some(Failure::Timeout)));
    let stranger = SecretKey::generate().public();
    let unlisted = EndpointAddr::new(stranger).with_ip_addr(silent.local_addr().unwrap());
    let (_, failure) = probe(&ea, unlisted, &ours, "fdb", &QUICK).await;
    assert_eq!(failure, Some(Failure::NotListed));
    let (_, failure) = probe(&ea, EndpointAddr::new(d.public()), &ours, "fdb", &QUICK).await;
    assert_eq!(failure, Some(Failure::NoAddress));
    ea.close().await;
}

fn pair(host: &str, path: Option<(&str, &str)>, failure: Option<Failure>) -> Pair {
    let path = path.map(|(kind, remote)| Path {
        kind: kind.into(),
        remote: remote.into(),
        rtt_ms: 0.42,
    });
    let probed = (path, failure);
    Pair {
        host: host.into(),
        id: Some("ab".repeat(32)),
        result: result(&probed).into(),
        path: probed.0,
        failure: probed.1,
        inbound_only: false,
        ms: 12,
    }
}

// [spec:ars:req:mesh.check/test]
#[test]
fn each_pair_reads_direct_relay_or_why_not() {
    let mut opened = pair("arson-5", Some(("direct", "192.0.2.5:7843")), None);
    opened.inbound_only = true;
    let report = Report {
        host: "arson-1".into(),
        network: "fdb".into(),
        pairs: vec![
            pair("arson-2", Some(("direct", "192.0.2.2:7843")), None),
            pair("arson-3", Some(("relay", "https://relay.test/")), None),
            pair("arson-4", None, Some(Failure::NoAddress)),
            pair(
                "arson-6",
                Some(("direct", "192.0.2.6:7843")),
                Some(Failure::Mismatch(
                    "the two hosts define it differently".into(),
                )),
            ),
            opened,
        ],
    };
    let (text, unusable) = render(&report, Transport::Direct);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "network fdb (direct), from arson-1:");
    assert_eq!(lines[1], "  arson-2  direct 192.0.2.2:7843, rtt 0.42 ms");
    assert!(lines[2].starts_with("  arson-3  only a relay https://relay.test/, rtt 0.42 ms; "));
    assert!(lines[2].contains("fdb is direct-only"));
    assert!(lines[3].contains("neither: this host has no address for it"));
    assert!(lines[4].contains("neither: fdb is not carried between them: the two hosts define"));
    assert!(lines[4].ends_with("connected direct 192.0.2.6:7843, rtt 0.42 ms"));
    assert!(lines[5].ends_with("(the path it opened: this host has no address or relay for it)"));
    assert!(lines[6].contains("run `arsonist mesh check fdb` on each member host"));
    assert_eq!(unusable, 3);
    assert_eq!(render(&report, Transport::Any).1, 2, "any takes the relay");
    let json = serde_json::to_value(&report.pairs[2]).unwrap();
    assert_eq!(json["result"], "none");
    assert_eq!(json["failure"]["reason"], "no_address");
    assert_eq!(report.pairs[1].result, "relay");
}

// [spec:ars:req:mesh.check/test]
#[test]
fn every_failure_says_what_to_look_at() {
    let failures = [
        (Failure::NotListed, "[mesh.hosts] does not list it"),
        (Failure::Timeout, "no answer in time"),
        (
            Failure::NotAMember("x".into()),
            "does not list this host's key",
        ),
        (Failure::Tls("bad".into()), "TLS handshake failed (bad)"),
        (Failure::Relay("r: e".into()), "relay_ca"),
        (Failure::Other("odd".into()), "odd"),
    ];
    for (failure, says) in failures {
        assert!(failure.describe("fdb").contains(says), "{failure:?}");
    }
}
