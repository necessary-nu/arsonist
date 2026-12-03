use std::{fs, io};

use serde::{Deserialize, Serialize};

use super::*;
use crate::apple::{
    cache::{
        lease::{Lease, recovery::Recovery},
        store::Store,
    },
    image::{Prepared, disposal::Disposal},
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CleanupPhase {
    Stopped,
    Removing,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cleanup {
    phase: CleanupPhase,
    boot: Disposal,
    cache: Option<Recovery>,
    #[serde(default)]
    sandbox: Option<crate::apple::sandbox::cleanup::Cleanup>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    supervisor_pid: u32,
    state: String,
    boot_id: String,
    directory: PathBuf,
    cleanup: Cleanup,
}

impl Ownership {
    pub fn reconcile(state: &Path, slot: &str, uid: u32) -> Result<()> {
        let path = state.join("slots").join(slot).join("active.json");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let (directory, path) = location(state, slot)?;
        let file = lock(File::from(openat(
            &directory,
            "active.json",
            OFlag::O_RDWR | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
            Mode::empty(),
        )?))?;
        ensure!(
            file.metadata()?.is_file(),
            "ownership record is not a regular file"
        );
        let mut contents = vec![];
        (&*file).take(64 * 1024 + 1).read_to_end(&mut contents)?;
        ensure!(
            contents.len() <= 64 * 1024,
            "ownership record exceeds 64 KiB"
        );
        let mut owner = Self {
            directory,
            file,
            path,
            contents,
            phase: Phase::Held,
            cleanup: None,
        };
        owner.verify()?;
        let record: Record = serde_json::from_slice(&owner.contents)
            .context("boot termination is unproven; slot remains quarantined")?;
        ensure!(
            record.version == 1 && record.state == "disposing",
            "unsupported cleanup record"
        );
        ensure!(
            uid > 0 && record.cleanup.boot.uid == uid,
            "cleanup slot identity changed"
        );
        ensure!(
            record.directory == record.cleanup.boot.path
                && record.directory.file_name().and_then(|name| name.to_str())
                    == Some(record.boot_id.as_str())
                && record.boot_id.starts_with(&format!("{slot}-")),
            "cleanup boot binding changed"
        );
        if let Some(sandbox) = &record.cleanup.sandbox {
            sandbox.verify_boot(&record.boot_id, &record.directory, uid)?;
        }
        let _store = if let Some(cache) = &record.cleanup.cache {
            ensure!(
                cache.boot_path == record.directory
                    && cache.slot_uid == uid
                    && cache.store_path == state.join("macos-cache").join(slot).join("current"),
                "cleanup cache binding changed"
            );
            Some(Store::open(state, slot)?)
        } else {
            None
        };
        owner.cleanup = Some(record.cleanup);
        owner.finish_cleanup()?;
        owner.release()
    }

    /// Call only after revoking grants and proving stop plus reap, or before any spawn attempt.
    pub fn dispose(&mut self, prepared: &Prepared, cache: Option<&Lease>) -> Result<()> {
        self.verify()?;
        if self.cleanup.is_none() {
            prepared.sandbox.verify_boot(
                &prepared.launch.boot_id,
                &prepared.launch.directory,
                prepared.uid,
            )?;
            prepared.sandbox.check_present()?;
            let cleanup = Cleanup {
                phase: CleanupPhase::Stopped,
                boot: Disposal::capture(prepared)?,
                cache: cache.map(Recovery::capture).transpose()?,
                sandbox: Some(prepared.sandbox.clone()),
            };
            self.save_cleanup(&cleanup)?;
            self.cleanup = Some(cleanup);
        }
        self.finish_cleanup()
    }

    fn save_cleanup(&mut self, cleanup: &Cleanup) -> Result<()> {
        self.verify()?;
        let boot_id = cleanup
            .boot
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .context("missing cleanup boot identity")?;
        self.record(&Record {
            version: 1,
            supervisor_pid: std::process::id(),
            state: "disposing".into(),
            boot_id: boot_id.into(),
            directory: cleanup.boot.path.clone(),
            cleanup: cleanup.clone(),
        })?;
        self.directory.sync_all()?;
        Ok(())
    }

    fn finish_cleanup(&mut self) -> Result<()> {
        self.verify()?;
        let mut cleanup = self
            .cleanup
            .clone()
            .context("missing termination checkpoint")?;
        if let Some(cache) = &cleanup.cache {
            cache.reclaim()?;
        }
        if cleanup.phase == CleanupPhase::Stopped {
            cleanup.boot.check_present()?;
            if let Some(sandbox) = &cleanup.sandbox {
                sandbox.check_present()?;
            }
            cleanup.phase = CleanupPhase::Removing;
            self.save_cleanup(&cleanup)?;
            self.cleanup = Some(cleanup.clone());
        }
        self.verify()?;
        if let Some(sandbox) = &cleanup.sandbox {
            sandbox.remove()
        } else {
            cleanup.boot.remove()
        }
    }
}

#[cfg(test)]
mod tests;
