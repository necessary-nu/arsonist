use std::{fs, io, os::unix::fs::MetadataExt, path::PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::apple::permissions::Identity;

use super::{Prepared, files};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Disposal {
    pub path: PathBuf,
    pub uid: u32,
    identity: Identity,
    parent: Identity,
}

impl Disposal {
    pub fn capture(prepared: &Prepared) -> Result<Self> {
        let parent = prepared
            .launch
            .directory
            .parent()
            .context("missing boot parent")?;
        let record = Self {
            path: prepared.launch.directory.clone(),
            uid: prepared.uid,
            identity: Identity::of(&prepared.directory.file.metadata()?),
            parent: Identity::of(&files::directory(parent)?.metadata()?),
        };
        record.check_present()?;
        Ok(record)
    }

    fn parent(&self) -> Result<std::fs::File> {
        let parent = files::directory(self.path.parent().context("missing boot parent")?)?;
        let metadata = parent.metadata()?;
        ensure!(
            Identity::of(&metadata) == self.parent
                && metadata.uid() == self.uid
                && metadata.mode() & 0o077 == 0,
            "boot parent changed; retaining quarantine"
        );
        Ok(parent)
    }

    pub fn check_present(&self) -> Result<()> {
        self.parent()?;
        let file = files::directory(&self.path)?;
        let metadata = file.metadata()?;
        ensure!(
            Identity::of(&metadata) == self.identity
                && metadata.uid() == self.uid
                && metadata.mode() & 0o077 == 0,
            "boot directory changed; retaining quarantine"
        );
        Ok(())
    }

    /// An absent path is allowed only after the supervisor persisted its removal intent.
    pub fn remove(&self) -> Result<()> {
        let parent = self.parent()?;
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => {
                self.check_present()?;
                fs::remove_dir_all(&self.path)?;
            }
        }
        parent.sync_all()?;
        Ok(())
    }
}
