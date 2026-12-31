//! The seam between the carriage and whatever carries packets to one
//! peer host: the carriage asks a [`PeerLink`] which path it has and hands
//! it packets; how they travel, and how received ones reach
//! [`super::carriage::Carriage::deliver`], is the link's business. An iroh
//! connection is one kind of link; kernel WireGuard on a jumbo-frame
//! direct path is the other.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use iroh::TransportAddr;
use iroh::endpoint::{Connection, SendDatagramError};

use super::liveness::Inbox;
use super::status::{Reason, Tally};
use super::transport::SEND_BUFFER;
use crate::mesh::config::Transport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Direct,
    Relay,
}

impl PathKind {
    pub fn name(self) -> &'static str {
        match self {
            PathKind::Direct => "direct",
            PathKind::Relay => "relay",
        }
    }
}

/// What the carriage needs of the path to one peer host.
pub trait PeerLink: Send + Sync {
    /// The kind of path packets leave on at this moment, if any.
    fn path(&self) -> Option<PathKind>;
    /// The largest packet the path carries whole at this moment.
    fn max_packet(&self) -> Option<usize>;
    /// Whether the two hosts agreed to carry the network at `network` in
    /// this host's table.
    fn carries(&self, network: usize) -> bool;
    /// Sends `packets`, none larger than [`Self::max_packet`], never
    /// waiting for room; returns how many it could not send.
    fn send(&self, packets: &[Bytes]) -> usize;
    /// What carries the pair's packets, as the status file names it.
    fn name(&self) -> &'static str {
        "carriage"
    }
}

/// Why a packet's owning host has no usable path for it.
// [spec:ars:req:network.failure]
pub fn usable(
    path: Option<PathKind>,
    max_packet: Option<usize>,
    carries: bool,
    transport: Transport,
) -> Result<usize, Reason> {
    let (Some(path), Some(max)) = (path, max_packet) else {
        return Err(Reason::NoConnection);
    };
    if !carries {
        return Err(Reason::NotCarried);
    }
    // [spec:ars:req:network.transport]
    if transport == Transport::Direct && path != PathKind::Direct {
        return Err(Reason::RelayOnDirect);
    }
    Ok(max)
}

/// The current link to each peer, by index into the table's peers, and a
/// generation that changes whenever one does, so that the carriage looks
/// again only then.
pub struct Links {
    slots: RwLock<Vec<Option<Arc<dyn PeerLink>>>>,
    generation: AtomicU64,
}

pub type View = (u64, Vec<Option<Arc<dyn PeerLink>>>);

impl Links {
    pub fn new(peers: usize) -> Self {
        Self {
            slots: RwLock::new(vec![None; peers]),
            generation: AtomicU64::new(1),
        }
    }

    pub fn set(&self, peer: usize, link: Option<Arc<dyn PeerLink>>) {
        self.slots.write().expect("links lock")[peer] = link;
        self.generation.fetch_add(1, Relaxed);
    }

    pub fn get(&self, peer: usize) -> Option<Arc<dyn PeerLink>> {
        self.slots.read().expect("links lock")[peer].clone()
    }

    /// Brings `view` up to date if any link changed since it was taken.
    pub fn refresh(&self, view: &mut View) {
        let generation = self.generation.load(Relaxed);
        if view.0 != generation {
            *view = (generation, self.slots.read().expect("links lock").clone());
        }
    }
}

const PATH_NONE: u8 = 0;
const PATH_DIRECT: u8 = 1;
const PATH_RELAY: u8 = 2;

/// An iroh connection to a peer host, carrying one IPv4 packet per QUIC
/// datagram.
pub struct IrohLink {
    pub conn: Connection,
    carried: Vec<bool>,
    path: AtomicU8,
    /// The peer's counts, which outlive any one connection.
    tally: Arc<Tally>,
    /// The datagrams noq took to send on this connection.
    queued: AtomicU64,
    /// What [`Self::count_dropped`] has counted into `tally` so far: those
    /// dropped on a switch of path, and from the full send buffer.
    counted: [AtomicU64; 2],
    /// What the peer said of kernel WireGuard on this connection.
    pub signals: Inbox,
}

impl IrohLink {
    pub fn new(conn: Connection, carried: Vec<bool>, tally: Arc<Tally>) -> Self {
        Self {
            conn,
            carried,
            path: AtomicU8::new(PATH_NONE),
            tally,
            queued: AtomicU64::new(0),
            counted: Default::default(),
            signals: Inbox::default(),
        }
    }

    /// Counts into the peer's tally what noq dropped of the datagrams it
    /// took: those dropped when they started leaving on another path, which
    /// noq counts, and those dropped from the full send buffer, which it
    /// does not. Those are what it took less what it sent or dropped on a
    /// switch, which holds only while nothing waits in the buffer, so they
    /// are counted only then. noq reports a buffer's space less one
    /// datagram's own size, a `Bytes`.
    // [spec:ars:req:mesh.status]
    pub fn count_dropped(&self) {
        let queued = self.queued.load(Relaxed);
        let space = self.conn.datagram_send_buffer_space();
        let stats = self.conn.stats();
        let switched = stats.datagrams_dropped_on_path_switch;
        self.settle(0, Reason::PathSwitch, switched);
        if space + size_of::<Bytes>() >= SEND_BUFFER {
            let full = queued.saturating_sub(stats.frame_tx.datagram + switched);
            self.settle(1, Reason::SendBuffer, full);
        }
    }

    /// Adds to the tally what `total` counts beyond what `counted[slot]`
    /// already did.
    fn settle(&self, slot: usize, reason: Reason, total: u64) {
        let before = self.counted[slot].fetch_max(total, Relaxed);
        if total > before {
            self.tally.add(reason, total - before);
        }
    }

    pub fn set_path(&self, path: Option<PathKind>) {
        let v = match path {
            None => PATH_NONE,
            Some(PathKind::Direct) => PATH_DIRECT,
            Some(PathKind::Relay) => PATH_RELAY,
        };
        self.path.store(v, Relaxed);
    }

    /// Which networks, by index into the table, the two hosts carry.
    pub fn carried(&self) -> &[bool] {
        &self.carried
    }

    /// The peer's address on the connection's selected path, and the
    /// largest UDP payload that path carries, if it is a direct path.
    // [spec:ars:req:network.wireguard]
    pub fn direct_path(&self) -> Option<(SocketAddr, u16)> {
        let paths = self.conn.paths();
        let path = paths.iter().find(|p| p.is_selected())?;
        let TransportAddr::Ip(addr) = path.remote_addr() else {
            return None;
        };
        // An IPv4 peer on a dual-stack socket shows as IPv4-mapped; a
        // link-local IPv6 one keeps its scope.
        let addr = match addr {
            SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => {
                SocketAddr::new(v6.ip().to_canonical(), v6.port())
            }
            addr => *addr,
        };
        Some((addr, path.stats().current_mtu))
    }
}

// [spec:ars:req:network.carriage+1]
impl PeerLink for IrohLink {
    fn path(&self) -> Option<PathKind> {
        match self.path.load(Relaxed) {
            PATH_DIRECT => Some(PathKind::Direct),
            PATH_RELAY => Some(PathKind::Relay),
            _ => None,
        }
    }

    fn max_packet(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    fn carries(&self, network: usize) -> bool {
        self.carried.get(network).copied().unwrap_or(false)
    }

    // [spec:ars:req:network.throughput]
    fn send(&self, packets: &[Bytes]) -> usize {
        let failed = match self.conn.send_many_datagrams(packets) {
            Ok(_) => 0,
            // The path narrowed since the carriage asked: send what still fits.
            Err(SendDatagramError::TooLarge) => {
                let failed = packets
                    .iter()
                    .filter(|p| self.conn.send_datagram((*p).clone()).is_err())
                    .count();
                self.tally.add(Reason::TooBig, failed as u64);
                failed
            }
            Err(_) => {
                self.tally.add(Reason::NoConnection, packets.len() as u64);
                packets.len()
            }
        };
        let sent = (packets.len() - failed) as u64;
        self.queued.fetch_add(sent, Relaxed);
        self.tally.sent.fetch_add(sent, Relaxed);
        failed
    }
}

/// A peer host whose pair kernel WireGuard carries. Routing takes the
/// packets for its blocks to `arswg0`, past the carriage; any that reach
/// the carriage all the same, read from `arsmesh0` before the routes
/// moved, still leave over the iroh connection.
// [spec:ars:req:network.carriage+1]
// [spec:ars:req:network.wireguard]
pub struct WireGuardLink(pub Arc<IrohLink>);

impl PeerLink for WireGuardLink {
    fn path(&self) -> Option<PathKind> {
        self.0.path()
    }

    fn max_packet(&self) -> Option<usize> {
        self.0.max_packet()
    }

    fn carries(&self, network: usize) -> bool {
        self.0.carries(network)
    }

    fn send(&self, packets: &[Bytes]) -> usize {
        self.0.send(packets)
    }

    fn name(&self) -> &'static str {
        "wireguard"
    }
}

#[cfg(test)]
mod tests;
