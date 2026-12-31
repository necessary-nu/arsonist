//! Which boot of a unit may still run a VM.
//!
//! `units/<unit>/run.lock` is held by the unit's one supervisor for the
//! whole of `stack run`, and by the Firecracker it starts: the supervisor
//! hands the lock to the jailer as standard input, which the jailer keeps
//! while it closes every other descriptor. The lock is an open file
//! description's, so it stays held until the supervisor and its
//! Firecracker have both exited, however the supervisor ended. Firecracker
//! takes its standard input as the serial console's input, so the lock
//! file must stay empty: the guest then reads end of file from it, as from
//! `/dev/null`. Each supervisor writes a fresh id
//! to `units/<unit>/boot.id` as soon as it holds the lock, and a volume's
//! lock file records the unit and id of the boot that attached it last.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::config::valid_pool_name;

pub const RUN_LOCK: &str = "run.lock";
pub const BOOT_ID: &str = "boot.id";

pub fn unit_dir(stacks_dir: &Path, stack: &str, unit: &str) -> PathBuf {
    stacks_dir.join(stack).join("units").join(unit)
}

/// One boot of a unit, as a volume's lock file records the boot that
/// attached the volume.
// [spec:ars:req:stack.volumes.lock-lifetime]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRef {
    pub unit: String,
    pub id: String,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

impl BootRef {
    /// None for anything but a record [`BootRef::record`] wrote, such as
    /// the empty lock file of a volume no boot has attached.
    pub fn parse(text: &str) -> Option<BootRef> {
        let mut words = text.split_whitespace();
        let (unit, id) = (words.next()?, words.next()?);
        (words.next().is_none() && valid_pool_name(unit) && valid_id(id)).then(|| BootRef {
            unit: unit.to_string(),
            id: id.to_string(),
        })
    }

    pub fn record(&self) -> String {
        format!("{} {}\n", self.unit, self.id)
    }
}

/// Whether anything holds the run lock at `path`. A lock file that is not
/// there is held by nothing.
pub(super) fn held(path: &Path) -> Result<bool> {
    let lock = match File::open(path) {
        Ok(lock) => lock,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    if lock.try_lock_shared().is_err() {
        return Ok(true);
    }
    // Before the descriptor closes: a child another thread forked meanwhile
    // has a copy until it execs, and would keep a boot from taking the lock.
    let _ = lock.unlock();
    Ok(false)
}

/// Whether `boot`'s supervisor or Firecracker may still be running: its
/// unit's run lock is held, and `boot.id` names it. A lock held under
/// another id belongs to a later boot, which could take it only once
/// everything of `boot` had exited. A missing or unreadable id while the
/// lock is held counts as `boot`, since a supervisor that has just taken
/// the lock writes its id next.
// [spec:ars:req:stack.volumes.lock-lifetime]
pub fn running(stacks_dir: &Path, stack: &str, boot: &BootRef) -> Result<bool> {
    let dir = unit_dir(stacks_dir, stack, &boot.unit);
    if !held(&dir.join(RUN_LOCK))? {
        return Ok(false);
    }
    match fs::read_to_string(dir.join(BOOT_ID)) {
        Ok(id) => Ok(id.trim() == boot.id),
        Err(_) => Ok(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::HeldLock;
    use crate::stack::testing::temp_dir;

    fn boot(unit: &str, id: &str) -> BootRef {
        BootRef {
            unit: unit.into(),
            id: id.into(),
        }
    }

    // [spec:ars:req:stack.volumes.lock-lifetime/test]
    #[test]
    fn records_name_a_unit_and_a_boot() {
        let holder = boot("holder", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        assert_eq!(BootRef::parse(&holder.record()), Some(holder.clone()));
        for bad in [
            "",
            "\n",
            "holder",
            "holder 0f1e extra",
            "../x 0f1e",
            "holder ../../etc",
            "Holder 0f1e",
            &format!("holder {}", "a".repeat(65)),
        ] {
            assert_eq!(BootRef::parse(bad), None, "{bad:?}");
        }
    }

    // [spec:ars:req:stack.volumes.lock-lifetime/test]
    #[test]
    fn boots_run_while_held_under_their_id() {
        let stacks = temp_dir("boots");
        let dir = unit_dir(&stacks, "accx", "holder");
        let earlier = boot("holder", "1111");
        assert!(
            !running(&stacks, "accx", &earlier).unwrap(),
            "a unit that never ran"
        );

        fs::create_dir_all(&dir).unwrap();
        let lock = File::create(dir.join(RUN_LOCK)).unwrap();
        assert!(
            !running(&stacks, "accx", &earlier).unwrap(),
            "a stale record from a crash: no process holds the lock"
        );

        lock.try_lock().unwrap();
        let lock = HeldLock(lock);
        assert!(
            running(&stacks, "accx", &earlier).unwrap(),
            "held, and the id is not written yet"
        );
        fs::write(dir.join(BOOT_ID), "1111\n").unwrap();
        assert!(running(&stacks, "accx", &earlier).unwrap());
        fs::write(dir.join(BOOT_ID), "2222\n").unwrap();
        assert!(
            !running(&stacks, "accx", &earlier).unwrap(),
            "a later boot holds the lock"
        );
        assert!(running(&stacks, "accx", &boot("holder", "2222")).unwrap());

        drop(lock);
        assert!(!running(&stacks, "accx", &boot("holder", "2222")).unwrap());
        fs::remove_dir_all(&stacks).unwrap();
    }
}
