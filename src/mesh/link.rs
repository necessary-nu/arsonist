//! The seam between the carriage and whatever carries packets to one
//! peer host: the carriage asks a [`PeerLink`] which path it has and hands
//! it packets; how they travel, and how received ones reach
//! [`super::carriage::Carriage::deliver`], is the link's business. An iroh
//! connection is one kind of link; kernel WireGuard on a direct path
//! could be another.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use iroh::endpoint::{Connection, SendDatagramError};

use super::status::{Reason, Tally};
use crate::config::Transport;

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
}

impl IrohLink {
    pub fn new(conn: Connection, carried: Vec<bool>, tally: Arc<Tally>) -> Self {
        Self {
            conn,
            carried,
            path: AtomicU8::new(PATH_NONE),
            tally,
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
}

// [spec:ars:req:network.carriage]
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
        self.tally
            .sent
            .fetch_add((packets.len() - failed) as u64, Relaxed);
        failed
    }
}

#[cfg(test)]
mod tests;
