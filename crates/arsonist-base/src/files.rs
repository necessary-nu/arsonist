//! Files and directories that only their owner may read.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result};

/// Makes `dir` and those above it, mode 0700, and gives it that mode if it
/// is there already.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("{}", dir.display()))?;
    Ok(())
}

/// Replaces `path` whole, so that a reader sees the old contents or the new,
/// never a mix, with mode 0600.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let tmp = path.with_extension("new");
    let mut open = fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut out = open
        .open(&tmp)
        .with_context(|| format!("{}", tmp.display()))?;
    // A leftover from an interrupted write keeps its old mode through open.
    #[cfg(unix)]
    out.set_permissions(fs::Permissions::from_mode(0o600))?;
    std::io::Write::write_all(&mut out, contents)
        .and_then(|()| out.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))?;
    drop(out);
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        fs::File::open(dir).and_then(|d| d.sync_all())?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testing::temp_dir;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn files_are_replaced_whole_and_private() {
        let dir = temp_dir("private-file");
        let path = dir.join("state.json");
        fs::write(&path, "an older and longer file").unwrap();
        fs::write(path.with_extension("new"), "left by an interrupted write").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn directories_become_private() {
        let dir = temp_dir("private-dir");
        let inner = dir.join("a/b");
        create_private_dir(&inner).unwrap();
        assert_eq!((mode(&dir.join("a")), mode(&inner)), (0o700, 0o700));
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&inner).unwrap();
        assert_eq!(mode(&inner), 0o700);
    }
}
