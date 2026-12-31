//! `arsonist mesh check <network>`: the running mesh tries a connection to
//! each other member host of a network, with its own key and endpoint, and
//! reports for each pair whether a direct path was established, only a
//! relay path, or why neither was.
//!
//! A probe is a connection of its own under [`CHECK_ALPN`], beside the
//! hosts' own connection: the peer exchanges hellos on it, so that the
//! network's agreement is compared afresh, and holds it until the checker
//! closes it, never carrying packets on it or letting it replace their
//! connection. The checker closes it only once the peer has acknowledged
//! the whole of the checker's hello, so that the peer reads it too. The
//! probe shares the running endpoint, and with it iroh's knowledge of the
//! peer's paths. A second endpoint with the host's key would not: the peer
//! would hold paths for one key at two addresses, and a second run's hello
//! on the mesh's protocol replaces the hosts' connection.
//!
//! A host tests only its own pairs. Run on each member host, the checks
//! cover every pair of the network.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use arsonist_base::{info, warn};
use iroh::endpoint::{
    ConnectError, ConnectWithOptsError, ConnectingError, Connection, ConnectionError,
    TransportErrorCode, VarInt,
};
use iroh::{Endpoint, EndpointAddr, Watcher};
use serde::{Deserialize, Serialize};

use super::endpoint::{CHECK_ALPN, CLOSE_CHECKED, CLOSE_NOT_A_MEMBER};
use super::hello::{Hello, agree};
use super::link::PathKind;
use super::peers::{Peers, exchange, selected};
use crate::mesh::config::Transport;

/// How long a probe waits to connect, for the peer's hello and for the
/// peer to acknowledge this host's, and for a direct path once connected
/// over a relay.
pub struct Limits {
    pub connect: Duration,
    pub hello: Duration,
    pub direct: Duration,
}

pub const LIMITS: Limits = Limits {
    connect: Duration::from_secs(10),
    hello: Duration::from_secs(5),
    direct: Duration::from_secs(5),
};

/// How long a host holds another's probe open for it.
const HOLD: Duration = Duration::from_secs(30);

/// The path a probe was established on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Path {
    /// "direct" or "relay".
    pub kind: String,
    /// The peer's address, or the relay's URL.
    pub remote: String,
    pub rtt_ms: f64,
}

/// Why a pair has no path for the network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum Failure {
    /// The running mesh's `[mesh.hosts]` does not list the host.
    NotListed,
    /// This host has no address for it and no relay, and it has not
    /// connected to this host.
    NoAddress,
    /// No answer in time at its addresses or relays.
    Timeout,
    /// It refused this host, whose key its `[mesh.hosts]` does not list.
    NotAMember(String),
    /// It answered, but the two do not both carry the network alike.
    Mismatch(String),
    /// The TLS handshake failed: another key answered at its address, or it
    /// does not take probes.
    Tls(String),
    /// No relay this host lists is connected.
    Relay(String),
    Other(String),
}

impl Failure {
    pub fn describe(&self, network: &str) -> String {
        match self {
            Failure::NotListed => "the running mesh's [mesh.hosts] does not list it; \
                restart arsonist-mesh.service to apply the configuration"
                .into(),
            Failure::NoAddress => "this host has no address for it in [mesh.addresses] and no \
                relay, and it has not connected to this host: only it can open their connection"
                .into(),
            Failure::Timeout => "no answer in time at its addresses or relays: \
                it is down, or unreachable from this host"
                .into(),
            Failure::NotAMember(why) => format!(
                "it refused this host: its [mesh.hosts] does not list this host's key ({why})"
            ),
            Failure::Mismatch(why) => format!("{network} is not carried between them: {why}"),
            Failure::Tls(why) => format!(
                "the TLS handshake failed ({why}): is the key [mesh.hosts] lists for it \
                 the one at its address?"
            ),
            Failure::Relay(why) => format!(
                "no relay path ({why}): are the relays reachable, and do their \
                 certificates chain to relay_ca?"
            ),
            Failure::Other(why) => why.clone(),
        }
    }
}

/// One pair: this host and `host`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pair {
    pub host: String,
    pub id: Option<String>,
    /// "direct", "relay" or "none": the path the network could use.
    pub result: String,
    pub path: Option<Path>,
    /// Why the network has no path between the two, if it has none.
    pub failure: Option<Failure>,
    /// Whether this host has neither an address nor a relay for the host,
    /// so that any path is one the host opened.
    pub inbound_only: bool,
    pub ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub host: String,
    pub network: String,
    pub pairs: Vec<Pair>,
}

/// What a probe found: the path it was established on, if any, and why
/// the network has no path, if it has none.
pub type Probed = (Option<Path>, Option<Failure>);

fn is_tls(code: TransportErrorCode) -> bool {
    (0x100..0x200).contains(&u64::from(code))
}

/// Why a connection ended, as a probe reports it.
fn closed(e: &ConnectionError) -> Failure {
    match e {
        ConnectionError::TimedOut => Failure::Timeout,
        ConnectionError::ApplicationClosed(close)
            if close.error_code == VarInt::from_u32(CLOSE_NOT_A_MEMBER) =>
        {
            Failure::NotAMember(String::from_utf8_lossy(&close.reason).into_owned())
        }
        ConnectionError::ConnectionClosed(close) if is_tls(close.error_code) => {
            Failure::Tls(close.to_string())
        }
        ConnectionError::TransportError(e) if is_tls(e.code) => Failure::Tls(e.to_string()),
        other => Failure::Other(other.to_string()),
    }
}

fn not_connected(e: &ConnectError) -> Failure {
    match e {
        ConnectError::Connect { source, .. } => match source {
            ConnectWithOptsError::LocallyRejected { .. } => Failure::NotListed,
            ConnectWithOptsError::NoAddress { .. } => Failure::NoAddress,
            other => Failure::Other(other.to_string()),
        },
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | ConnectError::Connection { source, .. } => closed(source),
        ConnectError::Connecting {
            source: ConnectingError::HandshakeFailure { source, .. },
            ..
        } => Failure::Tls(source.to_string()),
        other => Failure::Other(other.to_string()),
    }
}

/// Whether the two hosts carry `network`, from their hellos.
// [spec:ars:req:network.agreement+1]
fn agreement(ours: &Hello, theirs: &Hello, network: &str) -> Option<Failure> {
    let agreement = agree(&ours.networks, &theirs.networks);
    if agreement.carried.iter().any(|n| n == network) {
        return None;
    }
    let why = match agreement.refused.iter().find(|(n, _)| n == network) {
        Some((_, why)) => why.to_string(),
        None => "neither host's running mesh defines it with both hosts".into(),
    };
    Some(Failure::Mismatch(why))
}

/// The selected path once it is direct, or as it is after `wait`.
async fn settle(conn: &Connection, wait: Duration) -> Option<Path> {
    let deadline = Instant::now() + wait;
    loop {
        let (kind, remote, rtt) = selected(conn);
        let over = Instant::now() >= deadline || conn.close_reason().is_some();
        if kind == Some(PathKind::Direct) || over {
            return Some(Path {
                kind: kind?.name().into(),
                remote: remote?,
                rtt_ms: rtt?.as_secs_f64() * 1000.0,
            });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Tries a probe connection from `ep` to `addr`, exchanges hellos,
/// offering `ours`, and waits up to `limits.direct` for a direct path.
// [spec:ars:req:mesh.check]
pub async fn probe(
    ep: &Endpoint,
    addr: EndpointAddr,
    ours: &Hello,
    network: &str,
    limits: &Limits,
) -> Probed {
    let conn = match tokio::time::timeout(limits.connect, ep.connect(addr, CHECK_ALPN)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return (None, Some(not_connected(&e))),
        Err(_) => return (None, Some(Failure::Timeout)),
    };
    let exchanged = tokio::time::timeout(limits.hello, exchange(&conn, ours)).await;
    let (failure, sent) = match exchanged {
        Ok(Ok((theirs, sent))) => (agreement(ours, &theirs, network), Some(sent)),
        Ok(Err(e)) => (
            Some(match conn.close_reason() {
                Some(why) => closed(&why),
                None => Failure::Other(format!("its hello: {e:#}")),
            }),
            None,
        ),
        Err(_) => (
            Some(Failure::Other(format!(
                "no hello within {} s",
                limits.hello.as_secs()
            ))),
            None,
        ),
    };
    let path = match conn.close_reason() {
        Some(_) => None,
        None => settle(&conn, limits.direct).await,
    };
    // The peer's hello having arrived says nothing of this host's: a packet
    // of it lost, or not sent before the close, fails the peer's read when
    // the connection closes, while what the peer has acknowledged stays
    // readable after. The wait is bounded as the one for the peer's hello.
    if let Some(sent) = sent {
        let _ = tokio::time::timeout(limits.hello, sent.stopped()).await;
    }
    conn.close(VarInt::from_u32(CLOSE_CHECKED), b"checked");
    (path, failure)
}

/// What the network could use: "direct", "relay", or "none".
pub fn result(probed: &Probed) -> &'static str {
    match probed {
        (Some(path), None) if path.kind == PathKind::Direct.name() => "direct",
        (Some(_), None) => "relay",
        _ => "none",
    }
}

/// Why no listed relay is connected, when none is.
// [spec:ars:req:mesh.relays+2]
fn relay_trouble(ep: &Endpoint) -> Option<Failure> {
    let relays = ep.home_relay_status().get();
    if relays.iter().any(|r| r.is_connected()) {
        return None;
    }
    let errors: Vec<String> = relays
        .iter()
        .filter_map(|r| Some(format!("{}: {:#}", r.url(), r.last_error()?)))
        .collect();
    Some(Failure::Relay(if errors.is_empty() {
        "no listed relay is connected".into()
    } else {
        errors.join("; ")
    }))
}

/// Probes the pair of this host and `host` for `network`.
// [spec:ars:req:mesh.check]
async fn check_pair(peers: &Peers, host: String, network: &str) -> Pair {
    let started = Instant::now();
    let Some(peer) = peers.table.peers.iter().position(|p| p.name == host) else {
        let probed = (None, Some(Failure::NotListed));
        return pair(host, None, probed, false, started);
    };
    let addr = peers.dial_addr(peer);
    let inbound_only = addr.is_none();
    let addr = addr.unwrap_or_else(|| EndpointAddr::new(peers.ids[peer]));
    let ours = Hello {
        boot: peers.boot,
        wireguard: peers.wireguard,
        networks: peers.table.offer(peer),
    };
    let (path, mut failure) = probe(&peers.endpoint, addr, &ours, network, &LIMITS).await;
    if failure == Some(Failure::Timeout) {
        if inbound_only {
            failure = Some(Failure::NoAddress);
        } else if !peers.relays.is_empty() {
            failure = relay_trouble(&peers.endpoint).or(failure);
        }
    }
    let id = Some(peers.ids[peer].to_string());
    pair(host, id, (path, failure), inbound_only, started)
}

fn pair(
    host: String,
    id: Option<String>,
    probed: Probed,
    inbound_only: bool,
    started: Instant,
) -> Pair {
    Pair {
        host,
        id,
        result: result(&probed).into(),
        path: probed.0,
        failure: probed.1,
        inbound_only,
        ms: started.elapsed().as_millis() as u64,
    }
}

/// Probes, at once, the pairs of this host and each of `hosts` for
/// `network`, in the order `hosts` lists them.
// [spec:ars:req:mesh.check]
pub async fn run(peers: Arc<Peers>, network: String, hosts: Vec<String>) -> Report {
    let mut probes = tokio::task::JoinSet::new();
    let others = hosts.into_iter().filter(|h| *h != peers.table.host);
    for (i, host) in others.enumerate() {
        let (peers, network) = (peers.clone(), network.clone());
        probes.spawn(async move { (i, check_pair(&peers, host, &network).await) });
    }
    let mut pairs = probes.join_all().await;
    pairs.sort_by_key(|(i, _)| *i);
    info!(
        "mesh: checked network {network} with {} host(s)",
        pairs.len()
    );
    Report {
        host: peers.table.host.clone(),
        network,
        pairs: pairs.into_iter().map(|(_, p)| p).collect(),
    }
}

/// Answers another host's probe: exchanges hellos on it, offering `ours`,
/// and holds it until the checker closes it.
// [spec:ars:req:mesh.check]
pub async fn answer(conn: Connection, ours: Hello) -> Result<()> {
    let hello = tokio::time::timeout(LIMITS.hello, exchange(&conn, &ours)).await;
    let _ = tokio::time::timeout(HOLD, conn.closed()).await;
    conn.close(VarInt::from_u32(CLOSE_CHECKED), b"checked");
    match hello {
        Ok(theirs) => theirs.map(drop),
        Err(_) => bail!("no hello within {} s", LIMITS.hello.as_secs()),
    }
}

/// [`answer`]s a probe from the peer `conn` comes from, as the mesh's
/// [`Peers`] would greet it.
pub async fn answer_peer(peers: &Peers, conn: Connection) {
    let id = conn.remote_id();
    // The membership hook admitted only the hosts [mesh.hosts] lists.
    let Some(peer) = peers.ids.iter().position(|i| *i == id) else {
        return;
    };
    let ours = Hello {
        boot: peers.boot,
        wireguard: peers.wireguard,
        networks: peers.table.offer(peer),
    };
    let name = &peers.table.peers[peer].name;
    match answer(conn, ours).await {
        Ok(()) => info!("mesh: {name} checked its path to this host"),
        Err(e) => warn!("mesh: {name}'s check: {e:#}"),
    }
}

/// How `pair` reads in `mesh check`, and whether `network`, with
/// `transport`, has a path it may use between the two.
pub fn verdict(pair: &Pair, network: &str, transport: Transport) -> (String, bool) {
    let path = pair
        .path
        .as_ref()
        .map(|p| format!("{} {}, rtt {:.2} ms", p.kind, p.remote, p.rtt_ms));
    let opened = if pair.inbound_only {
        " (the path it opened: this host has no address or relay for it)"
    } else {
        ""
    };
    match (&pair.failure, path) {
        (Some(failure), Some(path)) => (
            format!("neither: {}; connected {path}", failure.describe(network)),
            false,
        ),
        (Some(failure), None) => (format!("neither: {}", failure.describe(network)), false),
        (None, Some(path)) if pair.result == "direct" => (format!("{path}{opened}"), true),
        (None, Some(path)) if transport == Transport::Direct => (
            format!(
                "only a {path}{opened}; {network} is direct-only, \
                 so its units get host unreachable"
            ),
            false,
        ),
        (None, Some(path)) => (format!("only a {path}{opened}"), true),
        (None, None) => ("neither: no path".into(), false),
    }
}

/// `report` as `mesh check` prints it, and how many of its pairs have no
/// path the network may use.
// [spec:ars:req:mesh.check]
pub fn render(report: &Report, transport: Transport) -> (String, usize) {
    let mut text = format!(
        "network {} ({transport}), from {}:\n",
        report.network, report.host
    );
    let width = report.pairs.iter().map(|p| p.host.len()).max().unwrap_or(0);
    let mut unusable = 0;
    for pair in &report.pairs {
        let (verdict, usable) = verdict(pair, &report.network, transport);
        unusable += usize::from(!usable);
        text += &format!("  {:<width$}  {verdict}\n", pair.host);
    }
    text += &format!(
        "These are {}'s pairs only: run `arsonist mesh check {}` on each member host \
         to cover the network.\n",
        report.host, report.network
    );
    (text, unusable)
}

#[cfg(test)]
mod tests;
