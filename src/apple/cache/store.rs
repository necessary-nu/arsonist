use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use nix::fcntl::{Flock, FlockArg, OFlag};
use serde::{Deserialize, Serialize};

use crate::{apple::session::protocol::Cache, slot::cache::Policy};
use files::Directory;

mod files;
mod publish;
mod requests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    image: String,
    bytes: u64,
    volume_uuid: String,
}

pub struct Generation {
    pub directory: PathBuf,
    pub volume_uuid: String,
}

pub struct Store {
    directory: Directory,
    requests: Directory,
    _lock: Flock<std::fs::File>,
}

impl Store {
    pub fn open(state: &Path, slot: &str) -> Result<Self> {
        let directory = slot_directory(state, slot)?;
        let lock = directory.file("lock", OFlag::O_RDWR | OFlag::O_CREAT)?;
        let lock = Flock::lock(lock, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| error)
            .context("cache store is already in use")?;
        let requests = directory.child("requests", true)?;
        let store = Self {
            directory,
            requests,
            _lock: lock,
        };
        publish::recover(&store.directory, &store.requests)?;
        Ok(store)
    }

    pub fn prepare(&mut self, policy: &Policy) -> Result<Generation> {
        self.prepare_with(policy, super::create)
    }

    pub fn request_reset(&self) -> Result<()> {
        requests::create(&self.requests)
    }

    fn prepare_with(
        &mut self,
        policy: &Policy,
        create: impl FnOnce(&Path, u64, &str) -> Result<String>,
    ) -> Result<Generation> {
        publish::recover(&self.directory, &self.requests)?;
        ensure!(
            self.directory.identity("next")?.is_none(),
            "unfinished cache preparation requires reconciliation"
        );
        let pending = requests::snapshot(&self.requests)?;
        let current = if self.directory.identity("current")?.is_some() {
            Some(self.directory.child("current", false)?)
        } else {
            None
        };
        let manifest = current.as_ref().map(read_generation).transpose()?;
        let reason = if !pending.is_empty() {
            Some("a reset was requested".into())
        } else {
            policy.identity(
                manifest.as_ref().map(|m| m.bytes),
                manifest.as_ref().map_or("", |m| m.image.as_str()),
            )
        };
        if let Some(reason) = reason {
            crate::info!("making a new macOS cache disk: {reason}");
            let next = self.directory.child("next", true)?;
            let uuid = create(&next.path.join("cache.img"), policy.bytes, "arsonist-cache")?;
            Cache::validate_uuid(&uuid)?;
            let disk = next.file("cache.img", OFlag::O_RDONLY)?;
            ensure!(
                disk.metadata()?.len() == policy.bytes,
                "new cache size differs from policy"
            );
            disk.sync_all()?;
            next.write(
                "manifest.json",
                &Manifest {
                    version: 1,
                    image: policy.image.clone(),
                    bytes: policy.bytes,
                    volume_uuid: uuid,
                },
            )?;
            publish::begin(&self.directory, current.as_ref(), &next, pending)?;
            publish::recover(&self.directory, &self.requests)?;
        }
        let current = self.directory.child("current", false)?;
        let manifest = read_generation(&current)?;
        Ok(Generation {
            directory: current.path,
            volume_uuid: manifest.volume_uuid,
        })
    }
}

pub fn request_reset(state: &Path, slot: &str) -> Result<()> {
    let directory = slot_directory(state, slot)?;
    requests::create(&directory.child("requests", true)?)
}

fn slot_directory(state: &Path, slot: &str) -> Result<Directory> {
    ensure!(
        !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid cache slot name"
    );
    Directory::open(state, false)?
        .child("macos-cache", true)?
        .child(slot, true)
}

fn read_generation(directory: &Directory) -> Result<Manifest> {
    ensure!(
        directory.identity("lease.json")?.is_none(),
        "cache has unresolved boot ownership; refusing reuse or replacement"
    );
    let manifest: Manifest = directory.read("manifest.json")?;
    ensure!(manifest.version == 1, "unsupported cache manifest version");
    Cache::validate_uuid(&manifest.volume_uuid)?;
    let disk = directory.file("cache.img", OFlag::O_RDONLY)?;
    ensure!(
        manifest.bytes > 0 && disk.metadata()?.len() == manifest.bytes,
        "cache size differs from its manifest"
    );
    Ok(manifest)
}

#[cfg(test)]
mod tests;
