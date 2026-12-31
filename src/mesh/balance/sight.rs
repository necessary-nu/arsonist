//! How each member a balanced name lists is, as this host sees it: its own
//! by their supervisors, the peers' by what the peers say and whether the
//! mesh has a usable path to them.

use std::net::Ipv4Addr;

use super::files::Files;
use super::{Balance, Name};
use crate::net::Subnet;
use crate::stack::live::{MemberState, observe};
use crate::stack::member_address::check_member_address;
use crate::stack::members::MemberName;
use arsonist_mesh::announce::States;
use arsonist_mesh::link::{Links, usable};
use arsonist_mesh::status::Reason;
use arsonist_mesh::table::Table;

/// What becomes of the connections open to a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Open {
    Keep(Ipv4Addr),
    /// Its host cannot be reached, or has not said how it is.
    Unknown,
    /// Its host says that its VM has gone.
    End,
}

/// A listed member as this host sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sight {
    pub(super) here: bool,
    pub(super) address: Option<Ipv4Addr>,
    /// Why it is not live, if it is not.
    pub(super) live: Result<(), String>,
    pub(super) open: Open,
}

/// Whether this host has a usable path to a peer on a network, both by
/// index into the table.
pub(super) type Reach<'a> = &'a dyn Fn(usize, usize) -> Result<(), Reason>;

/// How a member that is not live is, for the log and `mesh status`.
// [spec:ars:req:network.balanced.status]
fn why(state: MemberState) -> Result<(), String> {
    Err(match state {
        MemberState::Live => return Ok(()),
        MemberState::Stopped => "not running",
        MemberState::Unfollowed => {
            "running since before a balanced name listed it; restart it to have it checked"
        }
        MemberState::Starting => "not ready yet",
        MemberState::Failing => "its ready check fails",
        MemberState::Stopping => "stopping",
    }
    .to_string())
}

// [spec:ars:req:network.balanced.status]
fn no_path(host: &str, reason: Reason) -> String {
    match reason {
        Reason::NotCarried => format!("the network is not carried between this host and {host}"),
        Reason::RelayOnDirect => format!("only a relay path to {host}, on a direct network"),
        _ => format!("no path to {host}"),
    }
}

/// The peers' usable paths, as the carriage has them.
// [spec:ars:def:network.balanced.live-member]
pub(super) fn reach(
    table: &Table,
    links: &Links,
    network: usize,
    peer: usize,
) -> Result<(), Reason> {
    let link = links.get(peer).ok_or(Reason::NoConnection)?;
    usable(
        link.path(),
        link.max_packet(),
        link.carries(network),
        table.networks[network].transport,
    )
    .map(drop)
}

impl Balance {
    pub(super) fn network(&self, name: &Name) -> &str {
        &self.table.networks[name.network].name
    }

    fn own_block(&self, name: &Name) -> Subnet {
        self.table.networks[name.network].own
    }

    /// The address one of this host's own members holds in its block, and
    /// the stack and unit that hold it.
    fn own_member<'a>(
        &self,
        name: &Name,
        member: &MemberName,
        files: &'a Files,
    ) -> Option<(Ipv4Addr, &'a str, &'a str)> {
        let members = files.assignments.members();
        let held = members.get(self.network(name), &member.member)?;
        check_member_address(self.own_block(name), held.address).ok()?;
        Some((held.address, &held.stack, &held.unit))
    }

    // [spec:ars:req:network.balanced.live]
    pub(super) fn own_states(&self, files: &Files) -> States {
        let mut states = States::new();
        for name in &self.names {
            let own = name.members.iter().filter(|m| m.host == self.table.host);
            for member in own {
                if let Some((_, stack, unit)) = self.own_member(name, member, files) {
                    let network = states.entry(self.network(name).to_string()).or_default();
                    network.insert(member.clone(), observe(&self.stacks, stack, unit));
                }
            }
        }
        states
    }

    // [spec:ars:def:network.balanced.live-member]
    fn see_own(&self, name: &Name, member: &MemberName, files: &Files, own: &States) -> Sight {
        let address = self.own_member(name, member, files).map(|(a, _, _)| a);
        let state = own.get(self.network(name)).and_then(|s| s.get(member));
        let (live, open) = match (address, state) {
            (Some(address), Some(state)) if state.keeps_connections() => {
                (why(*state), Open::Keep(address))
            }
            (Some(_), Some(state)) => (why(*state), Open::End),
            _ => (Err("no registered stack has this member".into()), Open::End),
        };
        Sight {
            here: true,
            address,
            live,
            open,
        }
    }

    // [spec:ars:def:network.balanced.live-member]
    // [spec:ars:req:network.balanced.live]
    fn see_remote(
        &self,
        name: &Name,
        member: &MemberName,
        files: &Files,
        states: &[States],
        reach: Reach,
    ) -> Sight {
        let (network, host) = (self.network(name), &member.host);
        let address = files.remote.get(network).and_then(|m| m.get(member));
        let peer = self.table.peers.iter().position(|p| p.name == *host);
        let unreachable = match peer {
            Some(peer) => reach(name.network, peer).err(),
            None => Some(Reason::NoConnection),
        };
        let state = peer
            .and_then(|peer| states.get(peer)?.get(network)?.get(member))
            .copied();
        let (live, open) = match (unreachable, state, address) {
            (Some(reason), ..) => (Err(no_path(host, reason)), Open::Unknown),
            (None, Some(state), Some(address)) if state.keeps_connections() => {
                (why(state), Open::Keep(*address))
            }
            (None, Some(state), Some(_)) => (why(state), Open::End),
            (None, _, None) => (Err(format!("{host} announces no such member")), Open::End),
            (None, None, _) => (Err(format!("{host} has not said how it is")), Open::Unknown),
        };
        Sight {
            here: false,
            address: address.copied(),
            live,
            open,
        }
    }

    pub(super) fn see(
        &self,
        files: &Files,
        own: &States,
        peers: &[States],
        reach: Reach,
    ) -> Vec<Vec<Sight>> {
        let sight = |name: &Name, member: &MemberName| match member.host == self.table.host {
            true => self.see_own(name, member, files, own),
            false => self.see_remote(name, member, files, peers, reach),
        };
        let names = self.names.iter();
        names
            .map(|name| name.members.iter().map(|m| sight(name, m)).collect())
            .collect()
    }
}
