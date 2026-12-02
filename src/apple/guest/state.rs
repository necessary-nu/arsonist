use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

use anyhow::{Context, Result, ensure};

use crate::apple::permissions::require_no_acl;

pub(super) fn consume(path: &Path, boot: &str) -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "bootstrap requires an unprivileged user"
    );
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("creating guest boot state"),
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = directory.metadata()?;
    ensure!(
        metadata.uid() == uid.as_raw() && metadata.mode() & 0o077 == 0,
        "guest boot state must be private and owned by the bootstrap user"
    );
    require_no_acl(&directory)?;
    // SAFETY: The directory is pinned and the literal relative name cannot escape it.
    // Exclusive creation consumes this private root even if startup or persistence later fails.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"consumed.json".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    ensure!(
        descriptor >= 0,
        "guest boot is already consumed or cannot be recorded: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: Successful openat transferred this unique descriptor.
    let mut file = unsafe { File::from_raw_fd(descriptor) };
    require_no_acl(&file)?;
    serde_json::to_writer(&mut file, &serde_json::json!({"boot_id": boot}))?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    directory.sync_all()?;
    File::open(path.parent().context("guest state has no parent")?)?.sync_all()?;
    Ok(())
}
