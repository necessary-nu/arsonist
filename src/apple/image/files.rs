use std::{
    cell::Cell,
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::apple::permissions;

pub(super) fn directory(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening directory {}", path.display()))?;
    permissions::require_no_acl(&file)
        .with_context(|| format!("checking directory {}", path.display()))?;
    Ok(file)
}

pub(super) fn open_at(directory: &File, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: Both the directory descriptor and NUL-terminated name remain live through openat.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    ensure!(
        fd >= 0,
        "opening {}: {}",
        name.to_string_lossy(),
        io::Error::last_os_error()
    );
    // SAFETY: A successful openat returns a newly owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    permissions::require_no_acl(&file)
        .with_context(|| format!("checking {}", name.to_string_lossy()))?;
    Ok(file)
}

pub(super) fn immutable_file(directory: &File, name: &CStr) -> Result<File> {
    let file = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() > 0 && metadata.nlink() == 1,
        "{} must be a nonempty regular file without hard links",
        name.to_string_lossy()
    );
    ensure!(
        (metadata.uid() == nix::unistd::geteuid().as_raw() || metadata.uid() == 0)
            && metadata.mode() & 0o222 == 0,
        "{} must be owned by the image publisher and read-only",
        name.to_string_lossy()
    );
    Ok(file)
}

pub(super) struct Directory {
    pub path: PathBuf,
    pub file: File,
    removed: Cell<bool>,
}

impl Directory {
    pub fn create(parent: &File, parent_path: &Path, name: &CStr, existing: bool) -> Result<Self> {
        // SAFETY: mkdirat only reads the live parent descriptor and NUL-terminated name.
        let created = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
        if created != 0 {
            let error = io::Error::last_os_error();
            ensure!(
                existing && error.kind() == io::ErrorKind::AlreadyExists,
                "creating boot directory: {error}"
            );
        }
        let file = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_dir() && metadata.mode() & 0o077 == 0,
            "boot directories must be private"
        );
        if created == 0 {
            ensure!(
                metadata.uid() == nix::unistd::geteuid().as_raw(),
                "new boot directory changed ownership"
            );
        }
        Ok(Self {
            path: parent_path.join(name.to_str()?),
            file,
            removed: Cell::new(false),
        })
    }

    pub fn remove(&self) -> Result<()> {
        let named = match fs::symlink_metadata(&self.path) {
            Ok(named) => named,
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.removed.get() => {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let owned = self.file.metadata()?;
        ensure!(
            named.is_dir() && (named.dev(), named.ino()) == (owned.dev(), owned.ino()),
            "boot directory was replaced; refusing to remove it"
        );
        fs::remove_dir_all(&self.path)
            .with_context(|| format!("removing {}", self.path.display()))?;
        self.removed.set(true);
        Ok(())
    }
}

pub(super) fn assign(file: &File, uid: u32, gid: u32) -> Result<()> {
    let metadata = file.metadata()?;
    if metadata.uid() != uid || metadata.gid() != gid {
        nix::unistd::fchown(
            file,
            Some(nix::unistd::Uid::from_raw(uid)),
            Some(nix::unistd::Gid::from_raw(gid)),
        )?;
    }
    Ok(())
}

pub(super) fn clone_disk(
    source: &File,
    directory: &File,
    name: &CStr,
    uid: u32,
    gid: u32,
) -> Result<()> {
    // CLONE_NOOWNERCOPY excludes source ownership; CLONE_ACL is deliberately absent.
    // SAFETY: The source and destination descriptors and name remain live during fclonefileat.
    let cloned = unsafe {
        libc::fclonefileat(
            source.as_raw_fd(),
            directory.as_raw_fd(),
            name.as_ptr(),
            0x0002,
        )
    };
    let output = if cloned == 0 {
        open_at(directory, name, libc::O_RDONLY)?
    } else {
        let error = io::Error::last_os_error();
        ensure!(
            matches!(error.raw_os_error(), Some(libc::ENOTSUP | libc::EXDEV)),
            "cloning {}: {error}",
            name.to_string_lossy()
        );
        let output = open_at(
            directory,
            name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        copy_disk(source, &output)?;
        output
    };
    output.set_permissions(fs::Permissions::from_mode(0o600))?;
    assign(&output, uid, gid)?;
    output.sync_all()?;
    Ok(())
}

fn copy_disk(source: &File, output: &File) -> Result<()> {
    let length = source.metadata()?.len();
    let mut buffer = vec![0; 1024 * 1024];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(&mut buffer[..count], offset)?;
        if buffer[..count].iter().any(|byte| *byte != 0) {
            output.write_all_at(&buffer[..count], offset)?;
        }
        offset += count as u64;
    }
    output.set_len(length)?;
    Ok(())
}

#[cfg(test)]
mod tests;
