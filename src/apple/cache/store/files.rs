use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{AtFlags, OFlag, open, openat},
    sys::stat::{Mode, fstatat, mkdirat},
    unistd::{UnlinkatFlags, unlinkat},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::apple::permissions;

const FLAGS: OFlag = OFlag::O_NOFOLLOW.union(OFlag::O_CLOEXEC);

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
}

pub(super) struct Directory {
    pub path: PathBuf,
    pub file: File,
}

impl Directory {
    pub fn open(path: &Path, private: bool) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "cache store requires an absolute state directory"
        );
        let file = File::from(open(
            path,
            FLAGS | OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            Mode::empty(),
        )?);
        let metadata = file.metadata()?;
        ensure!(
            metadata.uid() == nix::unistd::geteuid().as_raw()
                && metadata.mode() & if private { 0o077 } else { 0o022 } == 0,
            "cache directory is not controlled by the supervisor"
        );
        permissions::require_no_acl(&file)?;
        Ok(Self {
            path: path.into(),
            file,
        })
    }

    pub fn child(&self, name: &str, create: bool) -> Result<Self> {
        if create {
            match mkdirat(&self.file, name, Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let child = Self::open(&self.path.join(name), true)?;
        let named = self
            .identity(name)?
            .context("cache directory disappeared")?;
        ensure!(
            named == child.own_identity()?,
            "cache directory changed while opening it"
        );
        self.file.sync_all()?;
        Ok(child)
    }

    pub fn own_identity(&self) -> Result<Identity> {
        let metadata = self.file.metadata()?;
        Ok(Identity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn identity(&self, name: &str) -> Result<Option<Identity>> {
        match fstatat(&self.file, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(Identity {
                device: stat.st_dev as u64,
                inode: stat.st_ino,
            })),
            Err(Errno::ENOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn file(&self, name: &str, flags: OFlag) -> Result<File> {
        let file = File::from(openat(
            &self.file,
            name,
            FLAGS | OFlag::O_NONBLOCK | flags,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == nix::unistd::geteuid().as_raw()
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "cache store file must be private, regular and owned by the supervisor"
        );
        permissions::require_no_acl(&file)?;
        Ok(file)
    }

    pub fn read<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        let mut bytes = vec![];
        self.file(name, OFlag::O_RDONLY)?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 64 * 1024, "cache record exceeds 64 KiB");
        serde_json::from_slice(&bytes).context("invalid cache store record")
    }

    pub fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        ensure!(bytes.len() <= 64 * 1024, "cache record exceeds 64 KiB");
        let mut file = self.file(name, OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        self.file.sync_all()?;
        Ok(())
    }

    pub fn unlink(&self, name: &str) -> Result<()> {
        unlinkat(&self.file, name, UnlinkatFlags::NoRemoveDir)?;
        self.file.sync_all()?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str, flags: u32) -> Result<()> {
        let from = CString::new(from)?;
        let to = CString::new(to)?;
        // SAFETY: the directory descriptor and both NUL-terminated names stay live during renameatx_np.
        let result = unsafe {
            libc::renameatx_np(
                self.file.as_raw_fd(),
                from.as_ptr(),
                self.file.as_raw_fd(),
                to.as_ptr(),
                flags,
            )
        };
        ensure!(
            result == 0,
            "publishing cache generation: {}",
            std::io::Error::last_os_error()
        );
        self.file.sync_all()?;
        Ok(())
    }
}
