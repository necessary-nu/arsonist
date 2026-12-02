use std::{
    fs::{self, File, OpenOptions},
    io::{Seek, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::{errno::Errno, fcntl::renameat};

use crate::apple::session::protocol::{INPUT_CHUNK, Inputs as Manifest};

pub(super) mod archive;

pub(super) struct Inputs {
    archive: File,
    root: File,
    backup: File,
    state: PathBuf,
    manifest: Manifest,
    received: u64,
}

impl Inputs {
    pub fn new(state: &Path, manifest: Manifest) -> Result<Self> {
        ensure!(
            !manifest.paths.is_empty() && manifest.size > 0,
            "empty input transfer"
        );
        let state = state.canonicalize()?;
        super::paths::validate(&manifest.paths)?;
        let directory = File::open(&state)?;
        crate::apple::permissions::require_no_acl(&directory)?;
        let archive_path = state.join("inputs.cpio");
        let archive = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&archive_path)?;
        fs::remove_file(archive_path)?;
        for name in ["inputs", "replaced-inputs"] {
            fs::DirBuilder::new().mode(0o700).create(state.join(name))?;
        }
        Ok(Self {
            archive,
            root: archive::directory(&directory, std::ffi::OsStr::new("inputs"))?,
            backup: archive::directory(&directory, std::ffi::OsStr::new("replaced-inputs"))?,
            state,
            manifest,
            received: 0,
        })
    }

    pub fn chunk(&mut self, offset: u64, data: &str) -> Result<()> {
        ensure!(
            offset == self.received && data.len() <= INPUT_CHUNK.div_ceil(3) * 4,
            "invalid input chunk offset or size"
        );
        let bytes = STANDARD.decode(data)?;
        ensure!(
            !bytes.is_empty()
                && bytes.len() <= INPUT_CHUNK
                && self
                    .received
                    .checked_add(bytes.len() as u64)
                    .is_some_and(|end| end <= self.manifest.size),
            "input data exceeds its manifest"
        );
        self.archive.write_all(&bytes)?;
        self.received += bytes.len() as u64;
        Ok(())
    }

    pub fn install(mut self) -> Result<()> {
        ensure!(
            self.received == self.manifest.size,
            "input transfer is incomplete"
        );
        self.archive.rewind()?;
        archive::unpack(&mut self.archive, &self.root, self.manifest.paths.len())?;
        let executable = std::env::current_exe()?.canonicalize()?;
        let destinations =
            super::paths::prepare(&self.manifest.paths, &[&self.state, &executable])?;
        for (_, parent) in &destinations {
            ensure!(
                parent.metadata()?.dev() == self.root.metadata()?.dev(),
                "input destination must be on the guest state filesystem"
            );
        }
        for (index, (destination, parent)) in destinations.into_iter().enumerate() {
            let name = destination
                .file_name()
                .context("input destination has no name")?;
            let source = index.to_string();
            match renameat(&parent, name, &self.backup, source.as_str()) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(error) => return Err(error).context("preserving replaced guest input"),
            }
            renameat(&self.root, source.as_str(), &parent, name)
                .context("installing guest input")?;
            parent.sync_all()?;
        }
        self.backup.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
