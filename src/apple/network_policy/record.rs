use std::{fs::File, io::Write, os::unix::fs::MetadataExt, path::Path};

use anyhow::{Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{OFlag, openat, renameat},
    sys::stat::{Mode, mkdirat},
};

use super::{Policy, read_policy};
use crate::apple::permissions::require_no_acl;

const NAME: &str = "network-policy.json";

pub(super) fn open(path: &Path, create: bool, uid: u32) -> Result<File> {
    let parent = File::from(nix::fcntl::open(
        path.parent().expect("policy directory has a parent"),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = parent.metadata()?;
    ensure!(
        metadata.uid() == uid && metadata.mode() & 0o022 == 0,
        "network policy parent must be controlled by its administrator"
    );
    require_no_acl(&parent)?;
    let name = path.file_name().expect("policy directory has a name");
    if create {
        match mkdirat(&parent, name, Mode::S_IRWXU) {
            Ok(()) => parent.sync_all()?,
            Err(Errno::EEXIST) => (),
            Err(error) => return Err(error.into()),
        }
    }
    let directory = File::from(openat(
        &parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = directory.metadata()?;
    ensure!(
        metadata.uid() == uid && metadata.mode() & 0o777 == 0o700,
        "network policy directory must be private and administrator-owned"
    );
    require_no_acl(&directory)?;
    Ok(directory)
}

pub(super) fn read(directory: &File, uid: u32) -> Result<Option<Policy>> {
    let file = match openat(
        directory,
        NAME,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(file) => File::from(file),
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == uid
            && metadata.mode() & 0o777 == 0o600
            && metadata.nlink() == 1,
        "network policy record must be a private administrator-owned regular file"
    );
    require_no_acl(&file)?;
    Ok(Some(read_policy(file)?))
}

pub(super) fn write(directory: &File, policy: &Policy, uid: u32) -> Result<()> {
    // Validate any existing record before replacing it; an unreadable record is not a reset request.
    read(directory, uid)?;
    let temporary = format!("network-policy.{}.new", std::process::id());
    let mut file = File::from(openat(
        directory,
        temporary.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )?);
    require_no_acl(&file)?;
    file.write_all(&serde_json::to_vec(policy)?)?;
    file.sync_all()?;
    renameat(directory, temporary.as_str(), directory, NAME)?;
    directory.sync_all()?;
    Ok(())
}
