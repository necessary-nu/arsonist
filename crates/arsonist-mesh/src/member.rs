//! Members of networks: what they are named, which addresses of a host's
//! block they may hold, and how their own host says they are.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Result, bail};
use arsonist_base::names::{MAX_POOL_NAME, valid_pool_name};
use arsonist_base::net::Subnet;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// A member's name on a network, `<member>.<host>`: the member part is
/// unique on its host for that network, and the host part is the host's
/// mesh name, so no host can name another's members.
// [spec:ars:def:network.names]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberName {
    pub member: String,
    pub host: String,
}

// [spec:ars:def:network.names]
impl FromStr for MemberName {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<MemberName> {
        let parts = text.split_once('.');
        match parts {
            Some((member, host)) if valid_pool_name(member) && valid_pool_name(host) => {
                Ok(MemberName {
                    member: member.to_string(),
                    host: host.to_string(),
                })
            }
            _ => bail!(
                "{text:?} is not a member name like fdb.arson-1: a member and a host, each up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            ),
        }
    }
}

impl fmt::Display for MemberName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}", self.member, self.host)
    }
}

impl Serialize for MemberName {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MemberName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
    }
}

/// Other hosts' members, by network and member name, with the address
/// each was announced at: what the directory resolves. The firewall
/// checks every entry against the host's configuration again before using
/// it.
pub type RemoteMembers = BTreeMap<String, BTreeMap<MemberName, Ipv4Addr>>;

/// The first and last addresses of `block`, which no member holds, so
/// that a block reads as a subnet and neither the network's own first nor
/// its last address is ever a member's.
fn bounds(block: Subnet) -> (u32, u32) {
    let first = u32::from(block.base());
    (first, first + ((1u32 << (32 - block.prefix())) - 1))
}

/// The addresses a member may hold in `block`, lowest first.
// [spec:ars:req:network.addressing]
pub fn member_addresses(block: Subnet) -> impl DoubleEndedIterator<Item = Ipv4Addr> {
    let (first, last) = bounds(block);
    (first + 1..last).map(Ipv4Addr::from)
}

// [spec:ars:req:network.addressing]
pub fn check_member_address(block: Subnet, address: Ipv4Addr) -> Result<()> {
    if !block.contains(address) {
        bail!("{address} is not in this host's block {block}");
    }
    let (first, last) = bounds(block);
    if u32::from(address) == first || u32::from(address) == last {
        bail!("{address} is the first or last address of the block {block}, which no member holds");
    }
    Ok(())
}

/// What a member's own host knows of it.
// [spec:ars:def:network.balanced.live-member]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    /// It has no VM.
    Stopped,
    /// Its VM booted when no balanced name listed it, so nothing follows
    /// its ready check.
    Unfollowed,
    /// Its VM runs, and it has not become ready.
    Starting,
    Live,
    /// Its ready check has failed three times in a row since it last
    /// passed.
    Failing,
    /// It has been asked to stop, and its VM still runs.
    Stopping,
}

pub const STATES: [(MemberState, &str); 6] = [
    (MemberState::Stopped, "stopped"),
    (MemberState::Unfollowed, "unfollowed"),
    (MemberState::Starting, "starting"),
    (MemberState::Live, "live"),
    (MemberState::Failing, "failing"),
    (MemberState::Stopping, "stopping"),
];

impl MemberState {
    /// Whether the VM that a member's open connections lead to still runs.
    /// One that is starting has a new VM, which knows none of them.
    // [spec:ars:req:network.balanced.lost]
    pub fn keeps_connections(self) -> bool {
        !matches!(self, MemberState::Stopped | MemberState::Starting)
    }
}

impl fmt::Display for MemberState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let word = STATES.iter().find(|(state, _)| state == self);
        f.write_str(word.map_or("", |(_, word)| word))
    }
}

impl FromStr for MemberState {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<MemberState> {
        match STATES.iter().find(|(_, word)| *word == text) {
            Some((state, _)) => Ok(*state),
            None => bail!("{text:?} is not a member's state"),
        }
    }
}
