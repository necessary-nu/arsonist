//! Balanced names: which members of each are live, and so where this
//! host's firewall sends the connections its units open to one.
//!
//! One thread looks every [`LOOK`] at how this host's own listed members
//! are, tells the peers through [`super::exchange`], and puts that together
//! with what the peers say of theirs and which peers the mesh has a usable
//! path to. When the outcome changes it replaces the `ip arsonist_balance`
//! table and ends the open connections to members that have gone.
//!
//! It never takes the stacks lock, which a booting unit or a stack command
//! may hold for minutes. It reads the files that lock guards without it:
//! each is replaced whole when it changes, and one that is a moment out of
//! date costs a moment.

mod files;
mod keeper;
mod report;
mod rules;
mod sight;
mod stray;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use self::files::{Files, Follow};
use self::keeper::{Held, Keeper};
pub use self::report::{MemberReport, NameReport, Reports};
use self::rules::NameRules;
use self::sight::{Sight, reach};
use super::announce::States;
use super::directory::Directory;
use super::link::Links;
use super::status::Reason;
use super::table::Table;
use crate::config::Config;
use crate::stack::members::MemberName;
use crate::stack::stacks_dir;
use crate::warn;

const LOOK: Duration = Duration::from_millis(100);

/// A balanced name of a network this host is on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    /// Its network's index in the table.
    network: usize,
    name: String,
    members: Vec<MemberName>,
}

pub struct Balance {
    table: Arc<Table>,
    names: Vec<Name>,
    stacks: PathBuf,
    pub links: Arc<Links>,
    pub reports: Reports,
}

impl Balance {
    pub fn new(config: &Config, table: Arc<Table>) -> Balance {
        let mut names = vec![];
        for (network, definition) in table.networks.iter().enumerate() {
            let Some(definition) = config.networks.get(&definition.name) else {
                continue;
            };
            names.extend(definition.balanced().map(|(name, members)| Name {
                network,
                name: name.to_string(),
                members: members.to_vec(),
            }));
        }
        let peers = table.peers.len();
        Balance {
            table,
            names,
            stacks: stacks_dir(&config.state_dir),
            links: Arc::new(Links::new(peers)),
            reports: Reports::default(),
        }
    }

    /// What the table needs of each name that has an address here.
    // [spec:ars:req:network.balanced.choice+1]
    // [spec:ars:req:network.balanced.lost]
    fn rules(
        &self,
        files: &Files,
        sights: &[Vec<Sight>],
        held: &mut Held,
        now: Instant,
    ) -> Vec<NameRules> {
        let mut rules = vec![];
        for (name, sights) in self.names.iter().zip(sights) {
            let network = self.network(name);
            let Some(address) = files.assignments.names().get(network, &name.name) else {
                continue;
            };
            let live = |here: bool| {
                let live = sights.iter().filter(|s| s.here == here && s.live.is_ok());
                live.filter_map(|s| s.address).collect()
            };
            rules.push(NameRules {
                address,
                here: live(true),
                elsewhere: live(false),
                kept: name
                    .members
                    .iter()
                    .zip(sights)
                    .filter_map(|(member, sight)| held.keep(network, member, sight, now))
                    .collect(),
                own: sights
                    .iter()
                    .filter(|s| s.here)
                    .filter_map(|s| s.address)
                    .collect(),
            });
        }
        rules
    }

    /// Balances until `directory` stops, telling the peers through `states`
    /// how this host's own members are. The mesh's own end loses every
    /// peer: then the table keeps to this host's members.
    // [spec:ars:req:network.balanced.failover]
    // [spec:ars:req:network.balanced.lost]
    pub fn follow(&self, directory: &Directory, states: &watch::Sender<Arc<States>>) {
        let mut keeper = Keeper::default();
        if self.names.is_empty() {
            // One that a configuration with balanced names left behind.
            return keeper.load(vec![], Instant::now());
        }
        let mut files = Follow::default();
        let mut held = Held::starting(Instant::now());
        loop {
            let stopping = directory.stopped_within(Duration::ZERO);
            files.look(&self.stacks);
            let own = self.own_states(&files.read);
            states.send_if_modified(|told| {
                let changed = **told != own;
                if changed {
                    *told = Arc::new(own.clone());
                }
                changed
            });
            let sights = self.see(&files.read, &own, &directory.states(), &|network, peer| {
                if stopping {
                    return Err(Reason::NoConnection);
                }
                reach(&self.table, &self.links, network, peer)
            });
            self.publish(self.report(&files.read, &sights));
            if stopping {
                held = Held::default();
            }
            let now = Instant::now();
            keeper.load(self.rules(&files.read, &sights, &mut held, now), now);
            let mut more = keeper.end_lost(now);
            if stopping {
                while more {
                    std::thread::sleep(LOOK);
                    more = keeper.end_lost(Instant::now());
                }
                return;
            }
            directory.stopped_within(LOOK);
        }
    }
}

/// Logs `e` unless it is what failed the last time.
fn warn_once(failed: &mut String, e: &anyhow::Error) {
    let error = format!("{e:#}");
    if *failed != error {
        warn!("mesh: balanced names: {error}");
        *failed = error;
    }
}

#[cfg(test)]
mod tests;
