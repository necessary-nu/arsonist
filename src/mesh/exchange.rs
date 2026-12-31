//! The directory's part of each connection. Each host opens one stream to
//! the other once their hellos agree on the networks they carry, and sends
//! on it its members of those networks, whole, at once and again whenever
//! they change. What arrives on the peer's stream is checked and replaces
//! what the peer announced before.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use arsonist_base::net::Subnet;
use arsonist_base::{info, warn};
use iroh::endpoint::{Connection, VarInt};
use tokio::sync::watch;

use super::announce::{self, Accepted, Announcement, Announcer, States};
use super::directory::{Directory, blocks};
use super::table::Table;

/// What a stream is stopped with when what arrives on it is not a
/// directory this host reads.
const STOP_UNREADABLE: u32 = 1;

pub struct Exchange {
    pub table: Arc<Table>,
    pub directory: Arc<Directory>,
    /// What this host announces, once known.
    pub local: watch::Receiver<Option<Arc<Announcement>>>,
    /// How those that a balanced name lists are.
    pub states: watch::Receiver<Arc<States>>,
}

/// This host's members of `networks` alone.
pub fn for_peer(announcement: &Announcement, networks: &[String]) -> Announcement {
    announcement
        .iter()
        .filter(|(network, _)| networks.contains(network))
        .map(|(network, members)| (network.clone(), members.clone()))
        .collect()
}

/// How this host's listed members of `networks` alone are.
fn states_for_peer(states: &States, networks: &[String]) -> States {
    let mut states = states.clone();
    states.retain(|network, _| networks.contains(network));
    states
}

/// `members` in a few words, for the log.
fn summary(members: &Announcement) -> String {
    let count: usize = members.values().map(|m| m.len()).sum();
    let networks: Vec<&str> = members.keys().map(String::as_str).collect();
    match count {
        0 => "no members".to_string(),
        _ => format!("{count} member(s) on {}", networks.join(", ")),
    }
}

impl Exchange {
    /// Announces this host's members to `peer` on `conn`, which carries
    /// the networks `carried` lists by index into the table, and takes in
    /// what the peer announces, until the connection closes.
    // [spec:ars:req:network.directory]
    pub fn attach(&self, peer: usize, conn: &Connection, carried: &[bool]) {
        let connection = self.directory.connected(peer, carried);
        let host = self.table.peers[peer].name.clone();
        let networks: Vec<String> = self
            .table
            .networks
            .iter()
            .zip(carried)
            .filter(|(_, carried)| **carried)
            .map(|(n, _)| n.name.clone())
            .collect();
        let (local, states) = (self.local.clone(), self.states.clone());
        let (out, name) = (conn.clone(), host.clone());
        tokio::spawn(async move {
            if let Err(e) = announce_to(&out, &networks, local, states).await
                && out.close_reason().is_none()
            {
                warn!("mesh: announcing this host's members to {name}: {e:#}");
            }
        });
        let incoming = Incoming {
            host,
            blocks: blocks(&self.table, peer, carried),
            directory: self.directory.clone(),
            peer,
            connection,
        };
        let conn = conn.clone();
        tokio::spawn(async move {
            if let Err(e) = incoming.take_in(&conn).await
                && conn.close_reason().is_none()
            {
                warn!("mesh: {}'s directory: {e:#}", incoming.host);
            }
        });
    }
}

/// Sends this host's members of `networks`, and how the listed ones are,
/// whenever either changes, the first time as soon as the members are
/// known.
// [spec:ars:req:network.directory]
// [spec:ars:req:network.balanced.live]
async fn announce_to(
    conn: &Connection,
    networks: &[String],
    mut local: watch::Receiver<Option<Arc<Announcement>>>,
    mut states: watch::Receiver<Arc<States>>,
) -> Result<()> {
    let mut stream = conn.open_uni().await?;
    let mut sent = None;
    loop {
        let current = local.borrow_and_update().clone();
        let known = states.borrow_and_update().clone();
        if let Some(current) = current {
            let ours = (
                for_peer(&current, networks),
                states_for_peer(&known, networks),
            );
            if sent.as_ref() != Some(&ours) {
                let (message, omitted) = announce::encode(&ours.0, &ours.1);
                if omitted > 0 {
                    warn!("mesh: {omitted} of this host's members do not fit one announcement");
                }
                announce::write_message(&mut stream, &message).await?;
                sent = Some(ours);
            }
        }
        tokio::select! {
            changed = local.changed() => if changed.is_err() { return Ok(()) },
            changed = states.changed() => if changed.is_err() { return Ok(()) },
            _ = conn.closed() => return Ok(()),
        }
    }
}

/// What a peer's announcements are checked against and go to.
struct Incoming {
    host: String,
    /// The peer's block in each network the two carry.
    blocks: BTreeMap<String, Subnet>,
    directory: Arc<Directory>,
    peer: usize,
    connection: u64,
}

impl Incoming {
    /// Takes in each announcement on the peer's stream until it ends. A
    /// stream that carries anything but announcements is stopped.
    // [spec:ars:req:network.directory]
    async fn take_in(&self, conn: &Connection) -> Result<()> {
        let mut stream = conn.accept_uni().await?;
        let from = Announcer {
            host: &self.host,
            blocks: &self.blocks,
        };
        let mut last_refused = vec![];
        loop {
            let accepted = match announce::read_message(&mut stream).await {
                Ok(None) => return Ok(()),
                Ok(Some(message)) => announce::accept(&message, &from),
                Err(e) => Err(e),
            };
            let accepted = match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    let _ = stream.stop(VarInt::from_u32(STOP_UNREADABLE));
                    return Err(e);
                }
            };
            if accepted.refused != last_refused {
                self.report(&accepted);
                last_refused = accepted.refused.clone();
            }
            self.directory
                .heard(self.peer, self.connection, accepted.states);
            let summary = summary(&accepted.members);
            if self
                .directory
                .received(self.peer, self.connection, accepted.members)
            {
                info!("mesh: {} announces {summary}", self.host);
            }
        }
    }

    fn report(&self, accepted: &Accepted) {
        for why in &accepted.refused {
            warn!("mesh: refused an entry {} announced: {why}", self.host);
        }
        let more = accepted.refused_count - accepted.refused.len();
        if more > 0 {
            warn!("mesh: and {more} more from {}", self.host);
        }
    }
}

#[cfg(test)]
mod tests;
