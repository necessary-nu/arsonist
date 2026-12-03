use serde::{Deserialize, Serialize};

use super::*;
use crate::apple::permissions::Identity;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Resource {
    pub path: PathBuf,
    identity: Identity,
    parent: Identity,
    owner: u32,
    mode: u32,
}

impl Resource {
    pub fn capture(path: &Path, owner: u32) -> Result<Self> {
        let file = directory(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.uid() == owner && metadata.mode() & 0o022 == 0,
            "sandbox resource is not controlled by its owner"
        );
        let parent = directory(path.parent().context("missing sandbox parent")?)?;
        let result = Self {
            path: path.into(),
            identity: Identity::of(&metadata),
            parent: Identity::of(&parent.metadata()?),
            owner,
            mode: metadata.mode() & 0o7777,
        };
        result.check(false)?;
        Ok(result)
    }

    pub fn private(&self) -> bool {
        self.mode & 0o077 == 0
    }

    fn check(&self, absent: bool) -> Result<bool> {
        let parent = directory(self.path.parent().context("missing sandbox parent")?)?;
        let metadata = parent.metadata()?;
        ensure!(
            Identity::of(&metadata) == self.parent
                && (metadata.uid() == self.owner || metadata.uid() == 0)
                && (metadata.mode() & 0o022 == 0
                    || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
            "sandbox resource parent changed; retaining quarantine"
        );
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && absent => return Ok(false),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let file = directory(&self.path)?;
        let metadata = file.metadata()?;
        ensure!(
            Identity::of(&metadata) == self.identity
                && metadata.uid() == self.owner
                && metadata.mode() & 0o7777 == self.mode,
            "sandbox resource changed; retaining quarantine"
        );
        Ok(true)
    }

    fn remove(&self) -> Result<()> {
        if self.check(true)? {
            fs::remove_dir_all(&self.path)?;
        }
        directory(self.path.parent().context("missing sandbox parent")?)?.sync_all()?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cleanup {
    pub bundle: Resource,
    pub container: Resource,
    pub scripts: Option<Resource>,
}

impl Cleanup {
    pub fn check_present(&self) -> Result<()> {
        for resource in [&self.container, &self.bundle]
            .into_iter()
            .chain(self.scripts.iter())
        {
            resource.check(false)?;
        }
        Ok(())
    }

    pub fn verify_boot(&self, boot: &str, path: &Path, uid: u32) -> Result<()> {
        let identifier = identifier(boot)?;
        ensure!(
            self.container.owner == uid
                && self.container.private()
                && self.container.path.file_name().and_then(|v| v.to_str()) == Some(&identifier)
                && self.container.path.join("Data/boots").join(boot) == path
                && self.bundle.owner == nix::unistd::geteuid().as_raw()
                && self.bundle.path == bundle_directory(boot),
            "sandbox cleanup belongs to another boot"
        );
        if let Some(scripts) = &self.scripts {
            let library = self
                .container
                .path
                .parent()
                .and_then(Path::parent)
                .context("missing sandbox library")?;
            ensure!(
                scripts.owner == uid
                    && scripts.private()
                    && scripts.path == library.join("Application Scripts").join(identifier),
                "sandbox script cleanup belongs to another boot"
            );
        }
        Ok(())
    }

    /// Call only after recording removal intent and proving termination, or before any VM spawn attempt.
    pub fn remove(&self) -> Result<()> {
        for resource in [&self.container, &self.bundle]
            .into_iter()
            .chain(self.scripts.iter())
        {
            resource.check(true)?;
        }
        self.container.remove()?;
        if let Some(scripts) = &self.scripts {
            scripts.remove()?;
        }
        self.bundle.remove()
    }
}

#[cfg(test)]
mod tests;
