//! What the mesh counts and reports: packets carried and dropped, by peer
//! and reason, and each peer's connection, in a status file under the
//! state directory that `arsonist mesh status` reads.

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use iroh::TransportAddr;
use serde::Serialize;

use super::hello::Agreement;
use super::table::Refused;

/// Why a packet was not carried, or was answered instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Read from the device: not IPv4.
    NotIpv4,
    /// Read from the device: in no network this host carries.
    OutsideNetworks,
    /// Read from the device: to this host's own block.
    OwnBlock,
    /// Read from the device: from outside this host's block.
    ForeignSource,
    Malformed,
    /// Answered with host unreachable: no host's block holds it.
    Uncovered,
    /// Answered with host unreachable: no connection to the owning host.
    NoConnection,
    /// Answered with host unreachable: the two hosts do not carry its
    /// network.
    NotCarried,
    /// Answered with host unreachable: a direct network, a relay path.
    RelayOnDirect,
    /// Answered with fragmentation-needed: DF set, larger than the path.
    TooBig,
    /// Received from a peer and refused.
    Received(Refused),
    /// Received and admitted, but the device would not take it.
    DeviceWrite,
    /// Queued for a peer, then dropped from the connection's send buffer
    /// to make room, rather than waiting for it.
    SendBuffer,
    /// Queued for a peer, then dropped when the connection's datagrams
    /// started leaving on another path.
    PathSwitch,
}

const REASONS: [Reason; 17] = [
    Reason::NotIpv4,
    Reason::OutsideNetworks,
    Reason::OwnBlock,
    Reason::ForeignSource,
    Reason::Malformed,
    Reason::Uncovered,
    Reason::NoConnection,
    Reason::NotCarried,
    Reason::RelayOnDirect,
    Reason::TooBig,
    Reason::Received(Refused::NotIpv4),
    Reason::Received(Refused::DestinationOutsideBlock),
    Reason::Received(Refused::NetworkNotCarried),
    Reason::Received(Refused::SourceOutsideBlock),
    Reason::DeviceWrite,
    Reason::SendBuffer,
    Reason::PathSwitch,
];

impl Reason {
    fn index(self) -> usize {
        REASONS
            .iter()
            .position(|r| *r == self)
            .expect("every reason is listed")
    }

    pub fn name(self) -> String {
        match self {
            Reason::NotIpv4 => "not_ipv4".into(),
            Reason::OutsideNetworks => "outside_networks".into(),
            Reason::OwnBlock => "own_block".into(),
            Reason::ForeignSource => "foreign_source".into(),
            Reason::Malformed => "malformed".into(),
            Reason::Uncovered => "unreachable_uncovered".into(),
            Reason::NoConnection => "unreachable_no_connection".into(),
            Reason::NotCarried => "unreachable_not_carried".into(),
            Reason::RelayOnDirect => "unreachable_relay_on_direct".into(),
            Reason::TooBig => "fragmentation_needed".into(),
            Reason::Received(r) => format!("received_{}", r.name()),
            Reason::DeviceWrite => "device_write".into(),
            Reason::SendBuffer => "send_buffer_full".into(),
            Reason::PathSwitch => "path_switch".into(),
        }
    }
}

/// Counts by [`Reason`], and packets carried each way.
#[derive(Debug, Default)]
pub struct Tally {
    drops: [AtomicU64; REASONS.len()],
    pub sent: AtomicU64,
    pub received: AtomicU64,
    /// TCP re-segmented to fit a narrower path, whose sender was told.
    pub shrunk: AtomicU64,
}

impl Tally {
    pub fn add(&self, reason: Reason, n: u64) {
        self.drops[reason.index()].fetch_add(n, Relaxed);
    }

    pub fn get(&self, reason: Reason) -> u64 {
        self.drops[reason.index()].load(Relaxed)
    }

    /// The non-zero counts, by name.
    pub fn report(&self) -> Vec<(String, u64)> {
        REASONS
            .iter()
            .map(|r| (r.name(), self.get(*r)))
            .filter(|(_, n)| *n > 0)
            .collect()
    }
}

/// Where a path leads: the peer's address on a direct path, the relay's
/// URL on a relay path.
pub fn describe(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Ip(addr) => addr.to_string(),
        TransportAddr::Relay(url) => url.to_string(),
        other => format!("{other:?}"),
    }
}

/// What the status file says of one peer's connection.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Connection {
    pub state: &'static str,
    /// "direct" or "relay".
    pub path: Option<&'static str>,
    /// What carries the pair's packets: "carriage" or "wireguard".
    // [spec:ars:req:network.wireguard]
    pub link: Option<&'static str>,
    /// The peer's address, or the relay's URL.
    pub remote: Option<String>,
    pub rtt_ms: Option<f64>,
    /// The largest packet the path carries whole at the last look.
    pub max_packet: Option<usize>,
    /// How often the path's MTU fell, and the smallest it fell to.
    pub mtu_drops: u64,
    pub mtu_low: Option<usize>,
    pub carried: Vec<String>,
    pub refused: Vec<(String, String)>,
}

impl Connection {
    pub fn agreed(&mut self, agreement: &Agreement) {
        self.carried = agreement.carried.clone();
        self.refused = agreement
            .refused
            .iter()
            .map(|(n, why)| (n.clone(), why.to_string()))
            .collect();
    }
}

/// One peer, for the status file.
pub struct PeerStatus {
    pub name: String,
    pub id: String,
    pub tally: Arc<Tally>,
    pub connection: Mutex<Connection>,
}

#[derive(Serialize)]
struct PeerReport {
    name: String,
    id: String,
    #[serde(flatten)]
    connection: Connection,
    sent: u64,
    received: u64,
    shrunk: u64,
    dropped: Vec<(String, u64)>,
}

/// The host's kernel WireGuard: its device's port and MTU, or why it has
/// none.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WireGuardStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

/// One balanced name, for the status file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NameReport {
    pub network: String,
    pub name: String,
    /// The address this host gives it; none if no unit here links to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    pub members: Vec<MemberReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberReport {
    pub name: String,
    pub live: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

pub type Reports = Arc<Mutex<Vec<NameReport>>>;

#[derive(Serialize)]
struct Report<'a> {
    host: &'a str,
    id: &'a str,
    device_mtu: u32,
    uso: bool,
    wireguard: &'a WireGuardStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    peers: Vec<PeerReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    names: Vec<NameReport>,
    dropped: Vec<(String, u64)>,
}

/// Everything the status file reports.
pub struct Status {
    pub host: String,
    pub id: String,
    pub device_mtu: u32,
    pub uso: bool,
    pub wireguard: WireGuardStatus,
    /// What is wrong with the host for the mesh, as of the last look.
    pub warnings: Mutex<Vec<String>>,
    /// Drops that belong to no peer.
    pub tally: Arc<Tally>,
    pub peers: Vec<PeerStatus>,
    /// The balanced names of the networks this host is on.
    // [spec:ars:req:network.balanced.status]
    pub names: Reports,
}

pub fn status_file(state_dir: &Path) -> PathBuf {
    state_dir.join("mesh").join("status.json")
}

impl Status {
    pub fn json(&self) -> String {
        let peers = self
            .peers
            .iter()
            .map(|p| PeerReport {
                name: p.name.clone(),
                id: p.id.clone(),
                connection: p.connection.lock().expect("status lock").clone(),
                sent: p.tally.sent.load(Relaxed),
                received: p.tally.received.load(Relaxed),
                shrunk: p.tally.shrunk.load(Relaxed),
                dropped: p.tally.report(),
            })
            .collect();
        let report = Report {
            host: &self.host,
            id: &self.id,
            device_mtu: self.device_mtu,
            uso: self.uso,
            wireguard: &self.wireguard,
            warnings: self.warnings.lock().expect("status lock").clone(),
            peers,
            names: self.names.lock().expect("reports lock").clone(),
            dropped: self.tally.report(),
        };
        serde_json::to_string_pretty(&report).expect("the status serializes")
    }

    /// Replaces the status file at `path` whole, readable only by root.
    // [spec:ars:req:mesh.status]
    pub fn write(&self, path: &Path) -> Result<()> {
        let dir = path.parent().context("the status file has a directory")?;
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let tmp = path.with_extension("json.tmp");
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        out.set_permissions(Permissions::from_mode(0o600))?;
        out.write_all((self.json() + "\n").as_bytes())?;
        fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests;
