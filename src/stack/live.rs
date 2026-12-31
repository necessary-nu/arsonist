//! Whether a service that a balanced name lists is live on this host. Its
//! supervisor alone can tell, and leaves the answer for the mesh in
//! `units/<unit>/live` while the unit's VM runs. The file counts only while
//! the unit's run lock is held, so nothing a killed supervisor left behind
//! keeps a member live.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result};

use super::address::{Slot, slot_unit_key};
use super::boots::{RUN_LOCK, unit_dir};
use super::supervisor::RUNNING_FILE;
pub use arsonist_mesh::member::MemberState;

pub const LIVE_FILE: &str = "live";

/// Replaces the file at `path` with `state`. It is not synced: it says
/// nothing once the host has gone down, and a slow disk must not hold a
/// stop back.
// [spec:ars:req:network.balanced.live]
pub(super) fn write(state: MemberState, path: &Path) -> Result<()> {
    let tmp = path.with_extension("new");
    let mut file = OpenOptions::new();
    file.write(true).create(true).truncate(true).mode(0o600);
    file.open(&tmp)
        .and_then(|mut file| writeln!(file, "{state}"))
        .and_then(|()| fs::rename(&tmp, path))
        .with_context(|| format!("writing {}", path.display()))
}

fn observe_key(stacks_dir: &Path, stack: &str, key: &str) -> MemberState {
    let dir = unit_dir(stacks_dir, stack, key);
    let Ok(lock) = File::open(dir.join(RUN_LOCK)) else {
        return MemberState::Stopped;
    };
    if lock.try_lock_shared().is_ok() {
        // Before the descriptor closes, in case a child forked meanwhile
        // holds a copy of it.
        let _ = lock.unlock();
        return MemberState::Stopped;
    }
    let left = fs::read_to_string(dir.join(LIVE_FILE)).ok();
    match left.and_then(|text| text.trim_end().parse().ok()) {
        Some(state) => state,
        // A supervisor that waits to boot its unit has recorded no VM.
        None if dir.join(RUNNING_FILE).exists() => MemberState::Unfollowed,
        None => MemberState::Stopped,
    }
}

fn state_rank(state: MemberState) -> u8 {
    match state {
        MemberState::Live => 5,
        MemberState::Stopping => 4,
        MemberState::Failing => 3,
        MemberState::Starting => 2,
        MemberState::Unfollowed => 1,
        MemberState::Stopped => 0,
    }
}

/// Reads without the stacks lock, so that no boot or stack command holds
/// it back. The run lock is tried first: a supervisor clears the file as
/// soon as it takes the lock. Overlap services report the healthiest state
/// across their `:a` and `:b` slots so balanced names stay live across cutover.
// [spec:ars:def:network.balanced.live-member]
// [spec:ars:req:network.balanced.failover]
// [spec:ars:req:stack.deploy.cutover]
pub fn observe(stacks_dir: &Path, stack: &str, unit: &str) -> MemberState {
    let direct = observe_key(stacks_dir, stack, unit);
    if direct != MemberState::Stopped {
        return direct;
    }
    let a = observe_key(stacks_dir, stack, &slot_unit_key(unit, Some(Slot::A)));
    let b = observe_key(stacks_dir, stack, &slot_unit_key(unit, Some(Slot::B)));
    if state_rank(b) > state_rank(a) { b } else { a }
}

/// Removes what an earlier boot left at `path`.
pub(super) fn clear(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;
    use arsonist_mesh::member::STATES;

    use super::*;
    use crate::stack::testing::temp_dir;

    // [spec:ars:def:network.balanced.live-member/test]
    #[test]
    fn a_state_counts_only_while_the_unit_runs() -> Result<()> {
        struct Seen {
            never_ran: MemberState,
            waiting_to_boot: MemberState,
            unlisted: MemberState,
            written: Vec<(MemberState, MemberState)>,
            garbage: MemberState,
            supervisor_died: MemberState,
        }
        fn look() -> Seen {
            let look = || -> Result<Seen> {
                let stacks = temp_dir("live-state");
                let dir = unit_dir(&stacks, "s3", "garage");
                let see = || observe(&stacks, "s3", "garage");
                let never_ran = see();
                fs::create_dir_all(&dir)?;
                let lock = File::create(dir.join(RUN_LOCK))?;
                lock.lock()?;
                let waiting_to_boot = see();
                fs::write(dir.join(RUNNING_FILE), "{}")?;
                let unlisted = see();
                let mut written = vec![];
                for (state, _) in STATES {
                    write(state, &dir.join(LIVE_FILE))?;
                    written.push((state, see()));
                }
                fs::write(dir.join(LIVE_FILE), "lively\n")?;
                let garbage = see();
                write(MemberState::Live, &dir.join(LIVE_FILE))?;
                lock.unlock()?;
                Ok(Seen {
                    never_ran,
                    waiting_to_boot,
                    unlisted,
                    written,
                    garbage,
                    supervisor_died: see(),
                })
            };
            look().expect("the set-up")
        }
        fn check(
            Seen {
                never_ran,
                waiting_to_boot,
                unlisted,
                written,
                garbage,
                supervisor_died,
            }: Seen,
        ) -> Result<()> {
            ensure!(never_ran == MemberState::Stopped, "{never_ran}");
            ensure!(waiting_to_boot == MemberState::Stopped, "{waiting_to_boot}");
            ensure!(unlisted == MemberState::Unfollowed, "{unlisted}");
            ensure!(written.iter().all(|(put, got)| put == got), "{written:?}");
            ensure!(garbage == MemberState::Unfollowed, "{garbage}");
            ensure!(supervisor_died == MemberState::Stopped, "{supervisor_died}");
            Ok(())
        }
        check(look())
    }
}
