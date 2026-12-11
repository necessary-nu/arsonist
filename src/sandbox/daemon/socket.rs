//! The daemon's Unix socket: its directory, its owner and mode, and the
//! group that may reach it.

use std::fs::{self, DirBuilder, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::unistd::Group;

/// Listens at `path`, mode 0660 and owned by the daemon and by `group`
/// when given, else by the group the socket is created with.
///
/// Bound in a fresh directory beside `path` that only the daemon can
/// search, the socket has its final owner and mode before a rename puts it
/// where clients connect, so no client ever finds it with the umask's mode
/// or the daemon's own group. The rename replaces a stale socket at once.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.socket-group]
pub fn bind_socket(path: &Path, group: Option<&Group>) -> Result<UnixListener> {
    let dir = socket_dir(path);
    create_dirs(dir)?;
    if let Some(group) = group {
        check_reachable(dir, group)?;
    }
    let private = nix::unistd::mkdtemp(&dir.join(".arsonist-XXXXXX"))
        .with_context(|| format!("creating a private directory in {}", dir.display()))?;
    let staged = private.join("s");
    let listener = stage(&staged, path, group);
    // Only a failed stage leaves anything here.
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&private);
    listener
}

// [spec:ars:req:sandbox.daemon.socket-group]
fn stage(staged: &Path, path: &Path, group: Option<&Group>) -> Result<UnixListener> {
    let listener = UnixListener::bind(staged)
        .with_context(|| format!("binding daemon socket {}", staged.display()))?;
    if let Some(group) = group {
        give_to(staged, path, group)?;
    }
    fs::set_permissions(staged, Permissions::from_mode(0o660))
        .with_context(|| format!("chmod 0660 {}", staged.display()))?;
    listener.set_nonblocking(true)?;
    fs::rename(staged, path)
        .with_context(|| format!("placing daemon socket {}", path.display()))?;
    Ok(listener)
}

/// `.` for a bare file name, whose parent is empty.
fn socket_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Creates the missing directories on the way to `dir`, each 0755 whatever
/// the umask: the socket's own mode is what decides who connects.
// [spec:ars:req:sandbox.daemon.socket-group]
fn create_dirs(dir: &Path) -> Result<()> {
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|d| {
            !d.as_os_str().is_empty()
                && matches!(fs::symlink_metadata(d), Err(e) if e.kind() == ErrorKind::NotFound)
        })
        .collect();
    for d in missing.into_iter().rev() {
        match DirBuilder::new().mode(0o755).create(d) {
            Ok(()) => fs::set_permissions(d, Permissions::from_mode(0o755))
                .with_context(|| format!("chmod 0755 {}", d.display()))?,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e).with_context(|| format!("creating socket dir {}", d.display()));
            }
        }
    }
    Ok(())
}

/// Refuses a group whose members could not search every directory on the
/// way to the socket in `dir`, as written and with its links resolved.
// [spec:ars:req:sandbox.daemon.socket-group]
pub(super) fn check_reachable(dir: &Path, group: &Group) -> Result<()> {
    let written = std::path::absolute(dir)
        .with_context(|| format!("resolving socket dir {}", dir.display()))?;
    let resolved =
        fs::canonicalize(dir).with_context(|| format!("resolving socket dir {}", dir.display()))?;
    for d in written.ancestors().chain(resolved.ancestors()) {
        let meta = fs::metadata(d).with_context(|| format!("reading {}", d.display()))?;
        if !searchable(meta.mode(), meta.gid(), group.gid.as_raw()) {
            bail!(
                "sandbox.socket_group: group {} (gid {}) cannot reach the socket: {} is mode {:04o}, owner {}, group {}, which lets neither that group nor others search it",
                group.name,
                group.gid,
                d.display(),
                meta.mode() & 0o7777,
                meta.uid(),
                meta.gid(),
            );
        }
    }
    Ok(())
}

/// Whether a member of `gid` may search a directory of `mode` whose group
/// is `dir_gid`. Its owner's bits never count: the group is not a user, and
/// a member that owns the directory is not every member.
// [spec:ars:req:sandbox.daemon.socket-group]
pub(super) fn searchable(mode: u32, dir_gid: u32, gid: u32) -> bool {
    let bit = if dir_gid == gid { 0o010 } else { 0o001 };
    mode & bit != 0
}

/// Gives the socket staged for `path` to `group`, keeping its owner, the
/// daemon's UID.
// [spec:ars:req:sandbox.daemon.socket-group]
fn give_to(staged: &Path, path: &Path, group: &Group) -> Result<()> {
    match nix::unistd::chown(staged, None, Some(group.gid)) {
        Ok(()) => Ok(()),
        Err(Errno::EPERM) => bail!(
            "sandbox.socket_group: the daemon runs as uid {}, neither root nor a member of group {} (gid {}), so it cannot give {} to that group",
            nix::unistd::geteuid(),
            group.name,
            group.gid,
            path.display(),
        ),
        Err(e) => {
            Err(e).with_context(|| format!("giving {} to group {}", path.display(), group.name))
        }
    }
}
