//! Hands the directory to the stack firewall and the links gate, as
//! [`RemoteMembers`] in the stacks' own `directory.json`, reloading the
//! firewall whenever that changes.

use std::time::Duration;

use anyhow::Result;
use arsonist_mesh::directory::{Directory, Saved, directory_file, remote_members, save};

use crate::config::Config;
use crate::stack::networks::{self, RemoteMembers};
use crate::stack::{StacksLock, network};
use crate::{info, warn};

/// How long a failed write or firewall reload waits to be tried again.
const RETRY: Duration = Duration::from_secs(10);

/// The least time between two reloads of the firewall, however often
/// peers announce.
const SETTLE: Duration = Duration::from_millis(500);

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
