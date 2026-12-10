//! What a running unit boots, recorded in
//! `state_dir/stacks/<stack>/units/<unit>/running.json` for as long as its
//! VM runs, so that `stack up` can tell which services to restart and
//! `stack ps` which image each runs. Beside it, `run.lock` is held by the
//! one supervisor a unit may have.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::registry::sha256_hex;
use crate::stack::{HeldLock, StacksLock, Unit, UnitKind, create_private_dir, write_private_file};

pub const RUNNING_FILE: &str = "running.json";
const RUN_LOCK: &str = "run.lock";

pub fn unit_dir(stacks_dir: &Path, stack: &str, unit: &str) -> PathBuf {
    stacks_dir.join(stack).join("units").join(unit)
}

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
    /// The record of the unit's running VM, or None when no supervisor
    /// holds the unit, so that a record a killed supervisor left behind
    /// never counts. The stacks lock keeps a boot from starting meanwhile.
    pub fn load_live(lock: &StacksLock, stack: &str, unit: &str) -> Result<Option<RunningRecord>> {
        let dir = unit_dir(lock.dir(), stack, unit);
        let file = match fs::File::open(dir.join(RUN_LOCK)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening {}", dir.display())),
        };
        if file.try_lock_shared().is_ok() {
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
/// supervisors never share a unit's jail, tap and record.
pub(super) struct UnitLock {
    _lock: HeldLock,
    dir: PathBuf,
}

impl UnitLock {
    /// Taken under the stacks lock, without waiting: whoever else takes it
    /// does so under that lock too.
    // [spec:ars:req:stack.lifecycle]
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
        if file.try_lock().is_err() {
            bail!("another `stack run {stack}:{unit}` supervises this unit");
        }
        Ok(UnitLock {
            _lock: HeldLock(file),
            dir,
        })
    }

    pub(super) fn record_path(&self) -> PathBuf {
        self.dir.join(RUNNING_FILE)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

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
