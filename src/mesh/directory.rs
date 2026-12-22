//! The directory: what each peer host last announced of its members, as
//! this host accepted it. The mesh keeps it in
//! `state_dir/mesh/directory.json` across restarts, so that a unit can
//! boot while a peer is unreachable, and hands it to the stack firewall
//! and the links gate as [`RemoteMembers`] in the stacks' own
//! `directory.json`, reloading the firewall whenever that changes.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::announce::{Announcement, Announcer, Members, States};
use super::table::Table;
use crate::config::Config;
use crate::net::Subnet;
use crate::stack::networks::{self, RemoteMembers};
use crate::stack::{StacksLock, network, write_private_file};
use crate::{info, warn};

/// How long a failed write or firewall reload waits to be tried again.
const RETRY: Duration = Duration::from_secs(10);

/// The least time between two reloads of the firewall, however often
/// peers announce.
const SETTLE: Duration = Duration::from_millis(500);

pub fn directory_file(state_dir: &Path) -> PathBuf {
    state_dir.join("mesh").join("directory.json")
}

/// What a peer announced on one network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Received {
    /// The network's digest when the two hosts carried it. The entries
    /// stand only while this host still defines the network alike.
    pub digest: String,
    pub members: Members,
}

/// What a peer last announced, on each network the two carried.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerDirectory {
    /// The EndpointId it announced under.
    pub id: String,
    pub networks: BTreeMap<String, Received>,
}

/// Each peer's directory, by the peer's mesh name.
pub type Saved = BTreeMap<String, PeerDirectory>;

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What `path` holds; nothing if there is no such file.
// [spec:ars:req:network.directory]
pub fn load(path: &Path) -> Result<Saved> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Saved::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replaces `path` whole, readable only by root, in a directory only root
/// may enter.
// [spec:ars:req:network.directory]
pub fn save(path: &Path, saved: &Saved) -> Result<()> {
    let dir = path
        .parent()
        .context("the directory file has a directory")?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    write_private_file(path, &serde_json::to_vec_pretty(saved)?)
}

/// `peer`'s block in each network `carried` lists, by index into the
/// table's networks.
pub fn blocks(table: &Table, peer: usize, carried: &[bool]) -> BTreeMap<String, Subnet> {
    table
        .networks
        .iter()
        .zip(carried)
        .filter(|(_, carried)| **carried)
        .filter_map(|(n, _)| {
            let (_, block) = n.blocks.iter().find(|(p, _)| *p == peer)?;
            Some((n.name.clone(), *block))
        })
        .collect()
}

/// What of `saved` still stands under `table`: the entries of peers it
/// still lists under the same EndpointId, on networks that still list both
/// hosts as they did, that the peer may still make. Also says why the
/// rest went.
// [spec:ars:req:network.directory]
pub fn prune(table: &Table, saved: Saved) -> (Saved, Vec<String>) {
    let mut kept = Saved::new();
    let mut dropped = vec![];
    for (host, directory) in saved {
        let Some(peer) = table.peers.iter().position(|p| p.name == host) else {
            dropped.push(format!("{host}: no longer in [mesh.hosts]"));
            continue;
        };
        if table.peers[peer].id.to_string() != directory.id {
            dropped.push(format!("{host}: [mesh.hosts] lists another key for it"));
            continue;
        }
        let blocks = blocks(table, peer, &vec![true; table.networks.len()]);
        let from = Announcer {
            host: &host,
            blocks: &blocks,
        };
        let mut networks = BTreeMap::new();
        for (network, received) in directory.networks {
            let alike = table
                .networks
                .iter()
                .any(|n| n.name == network && hex(&n.digest) == received.digest);
            if !alike || !blocks.contains_key(&network) {
                dropped.push(format!(
                    "{host}'s members on network {network}: the network is no longer defined as it was"
                ));
                continue;
            }
            let mut members = Members::new();
            for (name, entry) in received.members {
                match from.check(&network, &name, &entry) {
                    Ok(()) => {
                        members.insert(name, entry);
                    }
                    Err(why) => dropped.push(why),
                }
            }
            if !members.is_empty() {
                let digest = received.digest;
                networks.insert(network, Received { digest, members });
            }
        }
        if !networks.is_empty() {
            let id = directory.id;
            kept.insert(host, PeerDirectory { id, networks });
        }
    }
    (kept, dropped)
}

/// The members of `saved` by network, as the firewall and the links gate
/// resolve link targets on other hosts.
pub fn remote_members(saved: &Saved) -> RemoteMembers {
    let mut remote = RemoteMembers::new();
    for directory in saved.values() {
        for (network, received) in &directory.networks {
            let members = remote.entry(network.clone()).or_default();
            for (name, entry) in &received.members {
                members.insert(name.clone(), entry.address);
            }
        }
    }
    remote
}

struct State {
    saved: Saved,
    /// The connection each peer's announcements are taken from, by index
    /// into the table's peers.
    connection: Vec<u64>,
    connections: u64,
    /// How each peer last said its listed members are, by index into the
    /// table's peers; nothing once its connection is lost.
    // [spec:ars:req:network.balanced.live]
    states: Vec<States>,
    /// Changed since [`publish`] last looked.
    dirty: bool,
    stopping: bool,
}

/// The directory as the mesh runs: what peers announce replaces what they
/// announced before, and [`publish`] writes it out.
pub struct Directory {
    table: Arc<Table>,
    state: Mutex<State>,
    changed: Condvar,
}

impl Directory {
    /// Starts from `saved`, which [`prune`] has checked against `table`.
    pub fn new(table: Arc<Table>, saved: Saved) -> Directory {
        let peers = table.peers.len();
        Directory {
            table,
            state: Mutex::new(State {
                saved,
                connection: vec![0; peers],
                connections: 0,
                states: vec![States::new(); peers],
                dirty: true,
                stopping: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("directory lock")
    }

    fn mark(&self, mut state: MutexGuard<'_, State>) {
        state.dirty = true;
        drop(state);
        self.changed.notify_all();
    }

    /// Takes `peer`'s announcements from a new connection alone, which
    /// carries the networks `carried` lists by index into the table, and
    /// forgets what the peer announced on any other network. Returns the
    /// connection's number for [`Self::received`].
    // [spec:ars:req:network.directory]
    pub fn connected(&self, peer: usize, carried: &[bool]) -> u64 {
        let keep = blocks(&self.table, peer, carried);
        let host = &self.table.peers[peer].name;
        let mut state = self.lock();
        state.connections += 1;
        let connection = state.connections;
        state.connection[peer] = connection;
        let Some(directory) = state.saved.get_mut(host) else {
            return connection;
        };
        let before = directory.networks.len();
        directory.networks.retain(|n, _| keep.contains_key(n));
        if directory.networks.len() != before {
            if directory.networks.is_empty() {
                state.saved.remove(host);
            }
            self.mark(state);
        }
        connection
    }

    /// Replaces what `peer` announced with `members`, which
    /// [`super::announce::accept`] took from connection `connection`,
    /// unless a newer connection to the peer has replaced it. Returns
    /// whether the directory changed.
    // [spec:ars:req:network.directory]
    pub fn received(&self, peer: usize, connection: u64, members: Announcement) -> bool {
        let networks: BTreeMap<String, Received> = members
            .into_iter()
            .filter(|(_, members)| !members.is_empty())
            .filter_map(|(network, members)| {
                let n = self.table.networks.iter().find(|n| n.name == network)?;
                let digest = hex(&n.digest);
                Some((network, Received { digest, members }))
            })
            .collect();
        let host = &self.table.peers[peer].name;
        let mut state = self.lock();
        if state.connection[peer] != connection {
            return false;
        }
        let changed = if networks.is_empty() {
            state.saved.remove(host).is_some()
        } else {
            let id = self.table.peers[peer].id.to_string();
            let new = PeerDirectory { id, networks };
            state.saved.insert(host.clone(), new.clone()) != Some(new)
        };
        if changed {
            self.mark(state);
        }
        changed
    }

    /// Replaces what `peer` said of its listed members, as
    /// [`Self::received`] replaces its members.
    // [spec:ars:req:network.balanced.live]
    pub fn heard(&self, peer: usize, connection: u64, states: States) {
        let mut state = self.lock();
        if state.connection[peer] == connection {
            state.states[peer] = states;
        }
    }

    /// Forgets how `peer`'s members are, its connection being lost: until
    /// it says so again, none is live. A connection that replaces another
    /// forgets nothing, since the peer has been there all along.
    // [spec:ars:req:network.balanced.live]
    pub fn lost(&self, peer: usize) {
        self.lock().states[peer] = States::new();
    }

    /// How each peer last said its listed members are, by index into the
    /// table's peers.
    pub fn states(&self) -> Vec<States> {
        self.lock().states.clone()
    }

    pub fn snapshot(&self) -> Saved {
        self.lock().saved.clone()
    }

    /// Ends [`publish`], once it has written out what changed,
    /// [`super::registered::follow`] and [`super::balance::Balance::follow`].
    pub fn stop(&self) {
        self.lock().stopping = true;
        self.changed.notify_all();
    }

    /// Whether [`Self::stop`] was called, waiting up to `wait` for it.
    pub fn stopped_within(&self, wait: Duration) -> bool {
        let state = self.lock();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, wait, |s| !s.stopping)
            .expect("directory lock");
        state.stopping
    }

    /// The directory once it changes, or after `wait` in any case; none
    /// once stopping with nothing left to write out.
    fn next(&self, wait: Duration) -> Option<Saved> {
        let state = self.lock();
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, wait, |s| !s.dirty && !s.stopping)
            .expect("directory lock");
        if state.stopping && !state.dirty {
            return None;
        }
        state.dirty = false;
        Some(state.saved.clone())
    }
}

/// Writes `remote` where the firewall and the links gate read it, and
/// reloads the firewall, which makes its rules from it.
fn hand_over(config: &Config, remote: &RemoteMembers) -> Result<()> {
    let lock = StacksLock::acquire(&config.state_dir)?;
    networks::save_remote_members(&lock, remote)?;
    let count: usize = remote.values().map(|m| m.len()).sum();
    info!("mesh: the directory resolves {count} member(s) of other hosts");
    network::apply(&lock, config)
}

/// Keeps the directory's file, and what the stack firewall and the links
/// gate read, up to date with `directory` until it is stopped.
// [spec:ars:req:network.directory]
pub fn publish(config: &Config, directory: &Directory) {
    let path = directory_file(&config.state_dir);
    let mut written: Option<Saved> = None;
    let mut handed: Option<RemoteMembers> = None;
    let mut failed = String::new();
    while let Some(saved) = directory.next(RETRY) {
        let mut errors = vec![];
        if written.as_ref() != Some(&saved) {
            match save(&path, &saved) {
                Ok(()) => written = Some(saved.clone()),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        let remote = remote_members(&saved);
        if handed.as_ref() != Some(&remote) {
            match hand_over(config, &remote) {
                Ok(()) => handed = Some(remote),
                Err(e) => errors.push(format!("handing it to the stack firewall: {e:#}")),
            }
        }
        // A retry that fails the same way is not logged again.
        let error = errors.join("; ");
        if !error.is_empty() && error != failed {
            warn!("mesh: the directory: {error}");
        }
        failed = error;
        directory.stopped_within(SETTLE);
    }
}

#[cfg(test)]
mod tests;
