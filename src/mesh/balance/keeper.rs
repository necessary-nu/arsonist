//! Keeping the table and the open connections in step with the members.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::rules::{self, NameRules};
use super::sight::{Open, Sight};
use super::{stray, warn_once};
use crate::stack::members::MemberName;

/// How long the connections to a peer's members outlast its usable path,
/// or what it said of them: a connection to a peer that is replaced, or a
/// path that moves, must not end them. A member the peer says has stopped
/// gets no such time.
const GRACE: Duration = Duration::from_secs(1);
/// How often, and for how long after a member goes, units that only wait
/// to receive from it are sent something to answer. A kernel answers one
/// connection's stray segments at most twice a second.
const STRAY_EVERY: Duration = Duration::from_millis(550);
const STRAY_FOR: Duration = Duration::from_secs(4);
/// How long a table that did not load waits to be tried again.
const RETRY: Duration = Duration::from_secs(1);

/// Which members' connections go on, a while past the last word of them.
#[derive(Debug, Default)]
pub(super) struct Held {
    /// When the mesh started: no peer has connected yet, so every member of
    /// another host counts as last heard of then.
    start: Option<Instant>,
    members: HashMap<(String, MemberName), (Instant, Ipv4Addr)>,
}

impl Held {
    pub(super) fn starting(now: Instant) -> Held {
        Held {
            start: Some(now),
            members: HashMap::new(),
        }
    }

    /// The address of `member` on `network` if its connections go on.
    // [spec:ars:req:network.balanced.lost]
    pub(super) fn keep(
        &mut self,
        network: &str,
        member: &MemberName,
        sight: &Sight,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        let key = (network.to_string(), member.clone());
        match sight.open {
            Open::Keep(address) => {
                self.members.insert(key, (now, address));
                Some(address)
            }
            Open::End => {
                self.members.remove(&key);
                None
            }
            Open::Unknown => {
                let heard = self.members.get(&key).copied();
                let (last, address) = heard.or(self.start.zip(sight.address))?;
                (now.saturating_duration_since(last) < GRACE).then_some(address)
            }
        }
    }
}

/// The table as last loaded, and the connections it left without a member.
#[derive(Default)]
pub(super) struct Keeper {
    loaded: Option<Vec<NameRules>>,
    retry: Option<Instant>,
    failed: String,
    /// When to look for units waiting to receive from a lost member next,
    /// and when to give up.
    stray: Option<(Instant, Instant)>,
    stray_failed: String,
}

/// Whether a member whose connections `before` kept has lost them in
/// `after`.
pub(super) fn loses(before: &[NameRules], after: &[NameRules]) -> bool {
    before.iter().any(|old| {
        let new = after.iter().find(|new| new.address == old.address);
        new.is_some_and(|new| old.kept.iter().any(|a| !new.kept.contains(a)))
    })
}

impl Keeper {
    // [spec:ars:req:network.balanced.failover]
    pub(super) fn load(&mut self, names: Vec<NameRules>, now: Instant) {
        if self.loaded.as_ref() == Some(&names) || self.retry.is_some_and(|at| now < at) {
            return;
        }
        if let Err(e) = rules::load(&names) {
            self.retry = Some(now + RETRY);
            return warn_once(&mut self.failed, &e);
        }
        self.failed.clear();
        self.retry = None;
        // What an earlier run of the mesh left open is not known.
        let lost = self.loaded.as_ref().is_none_or(|old| loses(old, &names));
        if lost && !names.is_empty() {
            self.stray = Some((now, now + STRAY_FOR));
        }
        self.loaded = Some(names);
    }

    /// Ends the connections of units that only wait to receive from a
    /// member that has gone. Returns whether there may be more to do.
    // [spec:ars:req:network.balanced.lost]
    pub(super) fn end_lost(&mut self, now: Instant) -> bool {
        let (Some((next, until)), Some(names)) = (self.stray, &self.loaded) else {
            return false;
        };
        if now < next {
            return true;
        }
        self.stray = (now < until).then_some((now + STRAY_EVERY, until));
        match stray::provoke(names) {
            Ok(0) => self.stray = None,
            Ok(_) => self.stray_failed.clear(),
            Err(e) => warn_once(&mut self.stray_failed, &e),
        }
        self.stray.is_some()
    }
}
