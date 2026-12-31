//! What a running unit boots, recorded in
//! `state_dir/stacks/<stack>/units/<unit>/running.json` for as long as its
//! VM runs, so that `stack up` can tell which services to restart and
//! `stack ps` which image each runs. Beside it, `run.lock` is held by the
//! one supervisor a unit may have and by the Firecracker it starts, as
//! [`crate::stack::boots`] describes.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::registry::sha256_hex;
pub use crate::stack::boots::unit_dir;
use crate::stack::boots::{BOOT_ID, BootRef, RUN_LOCK, held};
use crate::stack::live::{LIVE_FILE, clear};
use crate::stack::{HeldLock, StacksLock, Unit, UnitKind, create_private_dir, write_private_file};

pub const RUNNING_FILE: &str = "running.json";
/// How often, and how far apart, a run lock is tried before it counts as
/// another's. A volume command probes it from outside the stacks lock,
/// holding it shared for a moment.
const ACQUIRE_TRIES: u32 = 5;
const ACQUIRE_PAUSE: Duration = Duration::from_millis(10);

// [spec:ars:req:stack.lifecycle]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunningRecord {
    /// The unit's `image` as its registration pinned it at boot.
    pub image: String,
    /// The `stacks.kernel` pin at boot.
    pub kernel: String,
    /// [`definition_hash`] of the unit as registered at boot.
    pub definition: String,
    pub booted_at_unix: u64,
}

/// `sha256:<hex>` over the unit's kind and resolved definition, which
/// changes whenever anything in its registration does.
// [spec:ars:req:stack.lifecycle]
pub fn definition_hash(kind: UnitKind, unit: &Unit) -> Result<String> {
    let json = serde_json::to_vec(&(kind.table(), unit))?;
    Ok(format!("sha256:{}", sha256_hex(&json)))
}

impl RunningRecord {
    /// The record of the unit's running VM, or None when neither a
    /// supervisor nor the Firecracker of one holds the unit's run lock, so
    /// that a record a killed supervisor left behind counts only while its
    /// VM may still run. The stacks lock keeps a boot from starting
    /// meanwhile.
    pub fn load_live(lock: &StacksLock, stack: &str, unit: &str) -> Result<Option<RunningRecord>> {
        let dir = unit_dir(lock.dir(), stack, unit);
        if !held(&dir.join(RUN_LOCK))? {
            return Ok(None);
        }
        let path = dir.join(RUNNING_FILE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .with_context(|| format!("{}", path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub(super) fn write(&self, path: &Path) -> Result<()> {
        write_private_file(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// The unit's run lock, held for the whole of `stack run`, so that two
/// supervisors never share a unit's jail, tap and record, and handed to
/// the unit's Firecracker, so that a boot counts as running until its VM
/// has exited too.
pub(super) struct UnitLock {
    lock: HeldLock,
    dir: PathBuf,
    boot: BootRef,
}

/// A fresh id for each boot, from the kernel's random UUIDs.
fn new_boot_id() -> Result<String> {
    let path = "/proc/sys/kernel/random/uuid";
    let id = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    Ok(id.trim().to_string())
}

impl UnitLock {
    /// Taken under the stacks lock, which every other supervisor takes it
    /// under too, so a lock still held after a few tries is another
    /// supervisor's or an earlier boot's Firecracker's. The boot's id is
    /// written beside it at once.
    // [spec:ars:req:stack.lifecycle]
    // [spec:ars:req:stack.volumes.lock-lifetime]
    pub(super) fn try_acquire(lock: &StacksLock, stack: &str, unit: &str) -> Result<UnitLock> {
        let dir = unit_dir(lock.dir(), stack, unit);
        let stack_dir = lock.dir().join(stack);
        for d in [stack_dir.clone(), stack_dir.join("units"), dir.clone()] {
            create_private_dir(&d)?;
        }
        let path = dir.join(RUN_LOCK);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let mut tries = 0;
        while file.try_lock().is_err() {
            tries += 1;
            if tries == ACQUIRE_TRIES {
                bail!(
                    "another `stack run {stack}:{unit}` supervises this unit, or the VM of an earlier one still runs"
                );
            }
            sleep(ACQUIRE_PAUSE);
        }
        let lock = HeldLock(file);
        let boot = BootRef {
            unit: unit.to_string(),
            id: new_boot_id()?,
        };
        clear(&dir.join(LIVE_FILE))?;
        write_private_file(&dir.join(BOOT_ID), format!("{}\n", boot.id).as_bytes())?;
        Ok(UnitLock { lock, dir, boot })
    }

    pub(super) fn record_path(&self) -> PathBuf {
        self.dir.join(RUNNING_FILE)
    }

    pub(super) fn live_path(&self) -> PathBuf {
        self.dir.join(LIVE_FILE)
    }

    pub(super) fn boot(&self) -> &BootRef {
        &self.boot
    }

    /// Standard input for the jailer, and so for Firecracker: another
    /// descriptor of the lock, which keeps it held while either has it
    /// open.
    // [spec:ars:req:stack.volumes.lock-lifetime]
    pub(super) fn vm_stdin(&self) -> Result<File> {
        self.lock.0.try_clone().context("sharing the run lock")
    }

    /// Closes the supervisor's descriptor without unlocking, as the
    /// supervisor's death does.
    #[cfg(test)]
    pub(super) fn close_as_if_killed(self) {
        let held = std::mem::ManuallyDrop::new(self.lock);
        // SAFETY: `held` is never dropped or used again, so the file is
        // moved out of it once and closed once.
        drop(unsafe { std::ptr::read(&held.0) });
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::{io, thread};

    use super::*;
    use crate::stack::Stack;
    use crate::stack::testing::{cicada, temp_dir};

    fn record() -> RunningRecord {
        RunningRecord {
            image: "ghcr.io/divvun/cicada-server@sha256:1".into(),
            kernel: "ghcr.io/necessary-nu/arsonist-kernel@sha256:2".into(),
            definition: "sha256:3".into(),
            booted_at_unix: 1_765_000_000,
        }
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn records_count_only_while_a_supervisor_runs() {
        let state = temp_dir("running-record");
        let lock = StacksLock::acquire(&state).unwrap();
        assert_eq!(
            RunningRecord::load_live(&lock, "cicada", "server").unwrap(),
            None
        );
        let held = UnitLock::try_acquire(&lock, "cicada", "server").unwrap();
        let path = held.record_path();
        assert_eq!(path, lock.dir().join("cicada/units/server/running.json"));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&lock.dir().join("cicada/units")), 0o700);
        assert_eq!(
            RunningRecord::load_live(&lock, "cicada", "server").unwrap(),
            None
        );

        record().write(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        let live = RunningRecord::load_live(&lock, "cicada", "server").unwrap();
        assert_eq!(live, Some(record()));
        let e = UnitLock::try_acquire(&lock, "cicada", "server")
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("another `stack run cicada:server`"));

        // A supervisor that died without removing its record.
        drop(held);
        assert_eq!(
            RunningRecord::load_live(&lock, "cicada", "server").unwrap(),
            None
        );
        let again = UnitLock::try_acquire(&lock, "cicada", "server").unwrap();
        fs::write(&path, "{\"image\":1}").unwrap();
        assert!(RunningRecord::load_live(&lock, "cicada", "server").is_err());
        drop((again, lock));
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn looking_at_a_record_leaves_no_lock() -> Result<()> {
        /// How often a boot found the lock held after a look at the record,
        /// while another thread's children were slow to exec.
        fn produce() -> Result<usize> {
            let state = temp_dir("record-look");
            let lock = StacksLock::acquire(&state)?;
            let dir = unit_dir(lock.dir(), "cicada", "server");
            fs::create_dir_all(&dir)?;
            let boot = File::create(dir.join(RUN_LOCK))?;
            let children = thread::spawn(|| -> io::Result<()> {
                for _ in 0..300 {
                    let mut child = Command::new("true");
                    // SAFETY: `usleep` is safe between fork and exec.
                    unsafe {
                        child.pre_exec(|| {
                            libc::usleep(1000);
                            Ok(())
                        })
                    };
                    child.status()?;
                }
                Ok(())
            });
            let mut refused = 0;
            while !children.is_finished() {
                RunningRecord::load_live(&lock, "cicada", "server")?;
                match boot.try_lock() {
                    Ok(()) => boot.unlock()?,
                    Err(_) => refused += 1,
                }
            }
            children.join().expect("the children's thread")?;
            drop(lock);
            fs::remove_dir_all(&state)?;
            Ok(refused)
        }
        fn check(refused: Result<usize>) -> Result<()> {
            let refused = refused?;
            anyhow::ensure!(refused == 0, "{refused} boots were refused");
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn the_definition_hash_follows_the_registration() {
        let stack = Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap();
        let (kind, server) = stack.unit("server").unwrap();
        let hash = definition_hash(kind, server).unwrap();
        assert!(
            hash.starts_with("sha256:") && hash.len() == 7 + 64,
            "{hash}"
        );
        let reparsed = Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap();
        let json: Stack = serde_json::from_slice(&serde_json::to_vec(&reparsed).unwrap()).unwrap();
        assert_eq!(
            definition_hash(kind, &json.services["server"]).unwrap(),
            hash
        );

        let mut edited = server.clone();
        edited.env.insert("LOG".into(), "debug".into());
        assert_ne!(definition_hash(kind, &edited).unwrap(), hash);
        assert_ne!(definition_hash(UnitKind::Job, server).unwrap(), hash);
        let moved = Stack::parse(&cicada(), Path::new("/srv/other/stack.toml")).unwrap();
        let (_, garage) = moved.unit("garage").unwrap();
        let (_, here) = stack.unit("garage").unwrap();
        assert_ne!(
            definition_hash(kind, garage).unwrap(),
            definition_hash(kind, here).unwrap(),
            "a file's host path is part of the definition"
        );
    }
}
