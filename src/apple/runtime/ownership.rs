use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{AtFlags, Flock, FlockArg, OFlag, open, openat},
    sys::stat::{Mode, fstatat, mkdirat},
    unistd::{UnlinkatFlags, unlinkat},
};
use serde::Serialize;

use crate::apple::permissions;

mod recovery;

#[derive(PartialEq, Eq)]
enum Phase {
    Held,
    Unlinked,
    Released,
}

pub(super) struct Ownership {
    directory: File,
    file: Flock<File>,
    path: PathBuf,
    contents: Vec<u8>,
    phase: Phase,
    cleanup: Option<recovery::Cleanup>,
}

impl Ownership {
    pub fn reserve(state: &Path, slot: &str) -> Result<Self> {
        let (directory, path) = location(state, slot)?;
        let file = File::from(openat(&directory, "active.json",
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR)
            .context("slot has unresolved ownership or its ownership record cannot be created; refusing reuse")?);
        permissions::require_no_acl(&file)?;
        let file = lock(file)?;
        let mut ownership = Self {
            directory,
            file,
            path,
            contents: vec![],
            phase: Phase::Held,
            cleanup: None,
        };
        ownership.record(&serde_json::json!({"version": 1, "supervisor_pid": std::process::id(), "state": "preparing"}))?;
        ownership.directory.sync_all()?;
        Ok(ownership)
    }

    pub fn bind(&mut self, boot: &str, directory: &Path) -> Result<()> {
        self.verify()?;
        self.record(&serde_json::json!({
            "version": 1, "supervisor_pid": std::process::id(), "state": "owned",
            "boot_id": boot, "directory": directory,
        }))
    }

    fn record(&mut self, record: &impl Serialize) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let bytes = serde_json::to_vec(record)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&bytes)?;
        self.file.set_len(bytes.len() as u64)?;
        self.contents = bytes;
        self.file.sync_all().context("persisting boot ownership")?;
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        ensure!(
            self.phase == Phase::Held,
            "slot ownership has been released"
        );
        let named = File::from(
            open(
                &self.path,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
                Mode::empty(),
            )
            .context("slot ownership record is no longer reachable")?,
        );
        let metadata = named.metadata()?;
        let owned = self.file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.dev() == owned.dev()
                && metadata.ino() == owned.ino()
                && metadata.uid() == nix::unistd::geteuid().as_raw()
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1,
            "slot ownership record changed"
        );
        permissions::require_no_acl(&named)?;
        let mut contents = vec![];
        named
            .take(self.contents.len() as u64 + 1)
            .read_to_end(&mut contents)?;
        ensure!(contents == self.contents, "slot ownership binding changed");
        Ok(())
    }

    /// Release only after private state is removed and the VM and executor are known absent.
    pub fn release(&mut self) -> Result<()> {
        if self.phase == Phase::Released {
            return Ok(());
        }
        if self.phase == Phase::Held {
            self.verify()?;
            let named = fstatat(&self.directory, "active.json", AtFlags::AT_SYMLINK_NOFOLLOW)?;
            let owned = self.file.metadata()?;
            ensure!(
                named.st_dev as u64 == owned.dev() && named.st_ino == owned.ino(),
                "slot ownership changed; refusing to remove its record"
            );
            unlinkat(&self.directory, "active.json", UnlinkatFlags::NoRemoveDir)?;
            self.phase = Phase::Unlinked;
        }
        self.directory.sync_all()?;
        self.phase = Phase::Released;
        Ok(())
    }
}

fn lock(file: File) -> Result<Flock<File>> {
    Flock::lock(file, FlockArg::LockExclusiveNonblock)
        .map_err(|(_, error)| error)
        .context("slot ownership is held by a live supervisor or reconciler")
}

fn location(state: &Path, slot: &str) -> Result<(File, PathBuf)> {
    ensure!(
        !slot.is_empty()
            && slot
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "invalid slot ownership name"
    );
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let root = File::from(open(state, flags, Mode::empty())?);
    let metadata = root.metadata()?;
    ensure!(
        metadata.uid() == nix::unistd::geteuid().as_raw() && metadata.mode() & 0o022 == 0,
        "slot state must be controlled by the supervisor"
    );
    permissions::require_no_acl(&root)?;
    let slots = private_directory(&root, "slots")?;
    Ok((
        private_directory(&slots, slot)?,
        state.join("slots").join(slot).join("active.json"),
    ))
}

fn private_directory(parent: &File, name: &str) -> Result<File> {
    match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let file = File::from(openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    ensure!(
        metadata.uid() == nix::unistd::geteuid().as_raw() && metadata.mode() & 0o077 == 0,
        "slot ownership directories must be private to the supervisor"
    );
    permissions::require_no_acl(&file)?;
    parent.sync_all()?;
    Ok(file)
}

#[cfg(test)]
mod tests;
