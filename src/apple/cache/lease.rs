use std::{
    ffi::CStr,
    fs::{File, Metadata},
    io::Write,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{AtFlags, OFlag, open, openat},
    sys::stat::{Mode, fstatat},
    unistd::{Gid, Uid, UnlinkatFlags, fchown, unlinkat},
};

use crate::apple::permissions;

const FLAGS: OFlag = OFlag::O_NOFOLLOW.union(OFlag::O_CLOEXEC);

pub(crate) mod recovery;

#[derive(PartialEq, Eq)]
enum Phase {
    Attached,
    Returned,
    Unlinked,
    Released,
}

/// Dropping a lease retains its record: process exit does not prove that the VM stopped.
pub struct Lease {
    store: File,
    store_path: PathBuf,
    boot: File,
    boot_path: PathBuf,
    image: File,
    identity: Metadata,
    record: File,
    contents: Vec<u8>,
    phase: Phase,
    slot_uid: u32,
}

impl Lease {
    pub fn acquire(store: &Path, boot_id: &str, boot: &Path, slot_uid: u32) -> Result<Self> {
        ensure!(
            !boot_id.is_empty()
                && boot_id.len() <= 128
                && boot_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid cache boot identity"
        );
        let supervisor = nix::unistd::geteuid().as_raw();
        ensure!(slot_uid > 0, "cache requires an unprivileged slot");
        let store_path = store.to_path_buf();
        let boot_path = boot.to_path_buf();
        let store = directory(store, supervisor)?;
        let boot = directory(boot, slot_uid)?;
        let store_meta = store.metadata()?;
        let boot_meta = boot.metadata()?;
        ensure!(
            store_meta.dev() == boot_meta.dev() && store_meta.ino() != boot_meta.ino(),
            "cache store and boot must be distinct directories on the same filesystem"
        );
        ensure!(
            matches!(
                fstatat(&store, "lease.json", AtFlags::AT_SYMLINK_NOFOLLOW),
                Err(Errno::ENOENT)
            ),
            "cache has unresolved ownership; refusing reuse"
        );
        let image = File::from(openat(
            &store,
            "cache.img",
            FLAGS | OFlag::O_RDWR | OFlag::O_NONBLOCK,
            Mode::empty(),
        )?);
        let identity = image.metadata()?;
        check_image(&image, &identity, supervisor)?;
        ensure!(
            matches!(
                fstatat(&boot, "cache.img", AtFlags::AT_SYMLINK_NOFOLLOW),
                Err(Errno::ENOENT)
            ),
            "boot cache destination already exists or cannot be inspected"
        );
        let mut record = File::from(
            openat(
                &store,
                "lease.json",
                FLAGS | OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .context("cache ownership was claimed concurrently; refusing reuse")?,
        );
        permissions::require_no_acl(&record)?;
        let bytes = serde_json::to_vec(&serde_json::json!({
            "version": 1, "boot_id": boot_id, "directory": boot_path,
            "device": identity.dev(), "inode": identity.ino(), "bytes": identity.len(),
            "owner_uid": identity.uid(), "owner_gid": identity.gid(), "slot_uid": slot_uid,
        }))?;
        record.write_all(&bytes)?;
        record.sync_all()?;
        store.sync_all()?;
        check_named(&store, c"cache.img", &image)?;
        // Mode 0600 grants no group access; retain the group when the slot already owns the disk.
        if identity.uid() != slot_uid {
            assign(&image, slot_uid, boot_meta.gid())
                .context("assigning cache ownership to slot")?;
        }
        move_image(&store, &boot)?;
        boot.sync_all()?;
        store.sync_all()?;
        check_named(&boot, c"cache.img", &image)?;
        Ok(Self {
            store,
            store_path,
            boot,
            boot_path,
            image,
            identity,
            record,
            contents: bytes,
            phase: Phase::Attached,
            slot_uid,
        })
    }

    /// Reclaim requires proof that the VM stopped and its executor and helpers released the disk.
    pub fn reclaim(&mut self) -> Result<()> {
        if self.phase == Phase::Released {
            return Ok(());
        }
        check_directory(&self.store_path, &self.store, self.identity.uid())?;
        if self.phase != Phase::Unlinked {
            check_named(&self.store, c"lease.json", &self.record)?;
            if self.phase == Phase::Attached {
                check_directory(&self.boot_path, &self.boot, self.slot_uid)?;
                check_image(&self.image, &self.identity, self.slot_uid)?;
                check_named(&self.boot, c"cache.img", &self.image)?;
                self.image.sync_all()?;
                move_image(&self.boot, &self.store)?;
                self.phase = Phase::Returned;
            }
            check_named(&self.store, c"cache.img", &self.image)?;
            let uid = self.image.metadata()?.uid();
            ensure!(
                uid == self.slot_uid || uid == self.identity.uid(),
                "returned cache ownership changed"
            );
            check_image(&self.image, &self.identity, uid)?;
            assign(&self.image, self.identity.uid(), self.identity.gid())
                .context("restoring cache ownership to supervisor")?;
            self.image.sync_all()?;
            self.boot.sync_all()?;
            self.store.sync_all()?;
            check_named(&self.store, c"lease.json", &self.record)?;
            unlinkat(&self.store, "lease.json", UnlinkatFlags::NoRemoveDir)?;
            self.phase = Phase::Unlinked;
        }
        self.store.sync_all()?;
        self.phase = Phase::Released;
        Ok(())
    }
}

fn directory(path: &Path, uid: u32) -> Result<File> {
    ensure!(path.is_absolute(), "cache directory must be absolute");
    let file = File::from(open(
        path,
        FLAGS | OFlag::O_RDONLY | OFlag::O_DIRECTORY,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    ensure!(
        metadata.uid() == uid && metadata.mode() & 0o7777 == 0o700,
        "cache directories must be private to their assigned identity"
    );
    permissions::require_no_acl(&file)?;
    Ok(file)
}

fn check_directory(path: &Path, owned: &File, uid: u32) -> Result<()> {
    let named = directory(path, uid)?.metadata()?;
    let owned = owned.metadata()?;
    ensure!(
        (named.dev(), named.ino()) == (owned.dev(), owned.ino()),
        "cache directory was replaced; retaining ownership"
    );
    Ok(())
}

fn check_image(image: &File, identity: &Metadata, uid: u32) -> Result<()> {
    let metadata = image.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() > 0
            && metadata.len() == identity.len()
            && (metadata.dev(), metadata.ino()) == (identity.dev(), identity.ino())
            && metadata.uid() == uid
            && metadata.mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "cache image identity, size or permissions changed"
    );
    permissions::require_no_acl(image)?;
    Ok(())
}

fn check_named(directory: &File, name: &CStr, file: &File) -> Result<()> {
    let named = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    let owned = file.metadata()?;
    ensure!(
        named.st_dev as u64 == owned.dev() && named.st_ino == owned.ino(),
        "cache resource was replaced; retaining ownership"
    );
    Ok(())
}

fn assign(image: &File, uid: u32, gid: u32) -> Result<()> {
    let metadata = image.metadata()?;
    if metadata.uid() != uid || metadata.gid() != gid {
        fchown(image, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
    }
    Ok(())
}

fn move_image(source: &File, destination: &File) -> Result<()> {
    // RENAME_EXCL prevents a racing destination from being replaced; both directories stay pinned.
    // SAFETY: descriptors and the static NUL-terminated filename stay live for the call.
    let result = unsafe {
        libc::renameatx_np(
            source.as_raw_fd(),
            c"cache.img".as_ptr(),
            destination.as_raw_fd(),
            c"cache.img".as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    ensure!(
        result == 0,
        "moving leased cache without replacement: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

#[cfg(test)]
mod tests;
