//! Named persistent volumes: per-tenant sandbox volumes under
//! `<state_dir>/volumes/`, and stacks' volumes in stores of their own.
//!
//! Each volume is a raw filesystem image (ext4 on Linux, APFS on macOS) guarded
//! by an exclusive `flock(2)` lock file so concurrent runs cannot corrupt the
//! same block device and active volumes cannot be deleted.

#[cfg(unix)]
use std::fs::TryLockError;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use arsonist_oci::registry::Platform;
use sha2::{Digest, Sha256};

use crate::disks;

pub use arsonist_boot::GuestVolume;

use arsonist_client::Tenant;
pub use arsonist_client::{VolumeInfo, VolumeMount, validate_volume_name as validate_name};

/// Deterministic 16-byte filesystem label valid for both ext4 and APFS.
pub fn volume_label(name: &str) -> String {
    let digest = Sha256::digest(name.as_bytes());
    let mut hex = String::with_capacity(13);
    for byte in &digest[..7] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex.truncate(13);
    format!("av-{hex}")
}

/// Exclusive lock on one named volume; releasing it unlocks the volume.
// [spec:ars:req:sandbox.volumes+1]
pub struct VolumeLease {
    pub name: String,
    pub label: String,
    pub path: PathBuf,
    lock_path: PathBuf,
    _lock: File,
}

impl VolumeLease {
    /// Removes the image and then the lock file, returning whether the
    /// image existed.
    // [spec:ars:req:sandbox.volumes+1]
    // [spec:ars:req:stack.volumes.transfer]
    pub fn delete(self) -> Result<bool> {
        let existed = match fs::remove_file(&self.path) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e).with_context(|| format!("removing {}", self.path.display())),
        };
        let lock_path = self.lock_path.clone();
        // Unlinked while still locked, so that anyone who opened it before
        // finds it gone once they lock it, and opens the path again.
        #[cfg(unix)]
        let _ = fs::remove_file(&lock_path);
        drop(self);
        #[cfg(windows)]
        let _ = fs::remove_file(&lock_path);
        Ok(existed)
    }
}

#[cfg(unix)]
impl VolumeLease {
    /// The note a lease left in the lock file, empty when none did.
    pub fn note(&self) -> Result<String> {
        use std::os::unix::fs::FileExt;
        let mut note = vec![0; 256];
        let n = self
            ._lock
            .read_at(&mut note, 0)
            .with_context(|| format!("reading {}", self.lock_path.display()))?;
        note.truncate(n);
        Ok(String::from_utf8_lossy(&note).into_owned())
    }

    /// Replaces the lock file's note; it lasts after the lease ends.
    pub fn set_note(&self, note: &str) -> Result<()> {
        use std::os::unix::fs::FileExt;
        self._lock
            .set_len(0)
            .and_then(|()| self._lock.write_all_at(note.as_bytes(), 0))
            .with_context(|| format!("writing {}", self.lock_path.display()))
    }
}

impl Drop for VolumeLease {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = self._lock.unlock();
    }
}

// [spec:ars:req:sandbox.volumes+1]
#[derive(Debug, Clone)]
pub struct VolumeStore {
    root: PathBuf,
}

impl VolumeStore {
    /// The sandbox volumes.
    pub fn new(state_dir: &Path) -> Self {
        Self::at(state_dir.join("volumes"))
    }

    /// Volumes kept in `root`, apart from any other store's.
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// A tenant's own volumes, apart from the shared ones and every other
    /// tenant's: a peer names only volumes in its own store.
    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn for_tenant(&self, tenant: &Tenant) -> Self {
        Self::at(self.root.join("peers").join(tenant.as_str()))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn image_path(&self, name: &str) -> PathBuf {
        #[cfg(windows)]
        {
            self.root.join(format!("{name}.vhdx"))
        }
        #[cfg(not(windows))]
        {
            self.root.join(format!("{name}.img"))
        }
    }

    fn lock_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.lock"))
    }

    pub fn acquire_ntfs(&self, name: &str, size_mib: u64, mkfs_ntfs: &Path) -> Result<VolumeLease> {
        ensure!(
            size_mib >= 16,
            "volume {name:?}: size_mib must be at least 16"
        );
        let bytes = size_mib
            .checked_mul(1024 * 1024)
            .context("volume size overflows u64")?;
        let label = volume_label(name);
        self.acquire_with(name, &label, |path| {
            disks::create_ntfs_image(mkfs_ntfs, path, bytes, &label)
        })
    }

    // [spec:ars:req:sandbox.volumes+1]
    // [spec:ars:req:macos-linux.platform.validation]
    pub fn acquire_for(
        &self,
        platform: Platform,
        name: &str,
        size_mib: u64,
        mkfs_ntfs: &Path,
    ) -> Result<VolumeLease> {
        ensure!(
            size_mib >= 16,
            "volume {name:?}: size_mib must be at least 16"
        );
        let bytes = size_mib
            .checked_mul(1024 * 1024)
            .context("volume size overflows u64")?;
        let label = volume_label(name);
        self.acquire_with(name, &label, |path| match platform {
            Platform::LinuxAmd64 | Platform::LinuxArm64 => {
                #[cfg(unix)]
                {
                    crate::tools::format_ext4(
                        &arsonist_config::Tools::default(),
                        path,
                        bytes,
                        &label,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, bytes, &label);
                    bail!("Linux ext4 volumes require a Unix host")
                }
            }
            Platform::MacosArm64 => {
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                {
                    disks::apfs::create(path, bytes, &label)
                }
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                {
                    let _ = (path, bytes, &label);
                    bail!("macOS APFS volumes require an Apple silicon macOS host")
                }
            }
            Platform::WindowsAmd64 => {
                #[cfg(windows)]
                {
                    let _ = mkfs_ntfs;
                    // [spec:ars:req:arrowslit.sandbox.io]
                    arrowslit::hcs::create_dynamic_vhdx(path, bytes)
                }
                #[cfg(not(windows))]
                {
                    disks::create_ntfs_image(mkfs_ntfs, path, bytes, &label)
                }
            }
        })
    }

    pub fn acquire_with(
        &self,
        name: &str,
        label: &str,
        create: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<VolumeLease> {
        validate_name(name)?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        let mut lease = self.lock(name)?;
        lease.label = label.to_owned();
        let path = &lease.path;
        if !path.exists() {
            if let Err(err) = create(path) {
                let _ = fs::remove_file(path);
                return Err(err);
            }
            #[cfg(unix)]
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(lease)
    }

    /// Locks a volume, whether or not its image exists, without creating
    /// it. The store's directory must exist.
    // [spec:ars:req:sandbox.volumes+1]
    // [spec:ars:req:stack.volumes.transfer]
    pub fn lock(&self, name: &str) -> Result<VolumeLease> {
        validate_name(name)?;
        let lock_path = self.lock_path(name);
        let lock = open_lock(&lock_path, name)?;
        Ok(VolumeLease {
            name: name.to_owned(),
            label: volume_label(name),
            path: self.image_path(name),
            lock_path,
            _lock: lock,
        })
    }

    /// The note in a volume's lock file, read without taking the lock:
    /// empty when there is none.
    #[cfg(unix)]
    pub fn note(&self, name: &str) -> Result<String> {
        validate_name(name)?;
        let path = self.lock_path(name);
        match fs::read(&path) {
            Ok(note) => Ok(String::from_utf8_lossy(&note).into_owned()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn list(&self) -> Result<Vec<VolumeInfo>> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.root.display())),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let file_name = entry.file_name();
            let suffix = if cfg!(windows) { ".vhdx" } else { ".img" };
            let Some(name) = file_name.to_str().and_then(|s| s.strip_suffix(suffix)) else {
                continue;
            };
            if validate_name(name).is_err() {
                continue;
            }
            let bytes = entry.metadata()?.len();
            let locked = is_locked(&self.lock_path(name));
            out.push(VolumeInfo {
                name: name.to_owned(),
                bytes,
                locked,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn delete(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        if !self.image_path(name).exists() && !self.lock_path(name).exists() {
            return Ok(false);
        }
        self.lock(name)?.delete()
    }
}

/// How often, and how far apart, a lock that only a look or a deletion kept
/// from being taken is tried again.
const LOCK_TRIES: u32 = 500;
const LOCK_PAUSE: Duration = Duration::from_millis(2);

/// Takes a volume's lock, or refuses while a run holds it. [`is_locked`]
/// takes the lock too, for a moment and shared, so being refused is not
/// enough to tell: only a run keeps such a look out as well.
fn open_lock(lock_path: &Path, name: &str) -> Result<File> {
    for _ in 0..LOCK_TRIES {
        let taken = try_open_lock(lock_path)
            .with_context(|| format!("locking volume {name:?} at {}", lock_path.display()))?;
        if let Some(file) = taken {
            return Ok(file);
        }
        if is_locked(lock_path) {
            bail!("volume {name:?} is currently in use by an active run");
        }
        thread::sleep(LOCK_PAUSE);
    }
    bail!("volume {name:?} kept being looked at or deleted while it was being locked")
}

/// [`VolumeLease::delete`] unlinks a lock file while holding it, so a lock
/// taken on a file that has left `lock_path` guards nothing, and counts as
/// not taken.
#[cfg(unix)]
fn try_open_lock(lock_path: &Path) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    let held = file.metadata()?;
    match fs::metadata(lock_path) {
        Ok(now) if (now.dev(), now.ino()) == (held.dev(), held.ino()) => Ok(Some(file)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// [spec:ars:req:arrowslit.sandbox.io]
#[cfg(windows)]
fn try_open_lock(lock_path: &Path) -> io::Result<Option<File>> {
    match OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .share_mode(0)
        .open(lock_path)
    {
        Ok(file) => Ok(Some(file)),
        Err(e) if is_sharing_violation(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether a run holds the lock at `lock_path`. Looks do not keep each
/// other out.
#[cfg(unix)]
fn is_locked(lock_path: &Path) -> bool {
    let Ok(file) = File::open(lock_path) else {
        return false;
    };
    match file.try_lock_shared() {
        // Before the descriptor closes, since a child another thread is
        // starting has a copy that would keep the lock.
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(e) => matches!(e, TryLockError::WouldBlock),
    }
}

/// Whether a run holds the lock at `lock_path`, opened to share it with
/// other looks.
#[cfg(windows)]
fn is_locked(lock_path: &Path) -> bool {
    File::open(lock_path).is_err_and(|e| is_sharing_violation(&e))
}

/// `ERROR_SHARING_VIOLATION` or `ERROR_LOCK_VIOLATION`.
#[cfg(windows)]
fn is_sharing_violation(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}

#[cfg(test)]
mod tests {
    use arsonist_base::testing::temp_dir;

    use super::*;

    // [spec:ars:req:sandbox.volumes+1/test]
    #[test]
    fn volume_store_validates_locks_lists_and_deletes() {
        assert!(validate_name("user_abc-123").is_ok());
        assert!(validate_name("../escape").is_err());
        assert!(validate_name("Upper").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name(&"a".repeat(65)).is_err());
        assert_eq!(volume_label("instance").len(), 16);
        assert_ne!(volume_label("user_1"), volume_label("user_2"));

        let dir = std::env::temp_dir().join(format!("arsonist-vol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = VolumeStore::new(&dir);
        assert!(store.list().unwrap().is_empty());

        let label = volume_label("user_a");
        let lease = store
            .acquire_with("user_a", &label, |p| {
                fs::write(p, b"disk-bytes")?;
                Ok(())
            })
            .unwrap();
        assert!(lease.path.exists());

        assert!(store.acquire_with("user_a", &label, |_| Ok(())).is_err());
        assert!(store.delete("user_a").is_err());

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "user_a");
        assert_eq!(listed[0].bytes, 10);
        assert!(listed[0].locked);

        drop(lease);
        let listed = store.list().unwrap();
        assert!(!listed[0].locked);

        let lease2 = store
            .acquire_with("user_a", &label, |_| panic!("should reuse existing image"))
            .unwrap();
        assert_eq!(fs::read(&lease2.path).unwrap(), b"disk-bytes");
        drop(lease2);

        assert!(store.delete("user_a").unwrap());
        assert!(!store.delete("user_a").unwrap());
        assert!(store.list().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.volumes+1/test]
    #[test]
    fn looking_at_a_volume_refuses_no_run() -> Result<(), String> {
        struct Volume {
            listed_while_looked_at: bool,
            taken_while_looked_at: Result<(), String>,
            listed_while_held: bool,
            taken_while_held: Result<(), String>,
        }
        fn produce() -> Volume {
            let dir = temp_dir("volume-looks");
            let store = VolumeStore::new(&dir);
            let take = || {
                store
                    .acquire_with("data", "av-test", |p| Ok(fs::write(p, b"disk")?))
                    .map_err(|e| format!("{e:#}"))
            };
            drop(take().unwrap());
            let listed = || store.list().unwrap()[0].locked;

            let look = File::open(store.lock_path("data")).unwrap();
            #[cfg(unix)]
            look.try_lock_shared().unwrap();
            let listed_while_looked_at = listed();
            let over = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let _ = look.unlock();
            });
            let lease = take();
            over.join().unwrap();
            Volume {
                listed_while_looked_at,
                listed_while_held: listed(),
                taken_while_held: take().map(drop),
                taken_while_looked_at: lease.map(drop),
            }
        }
        fn check(
            Volume {
                listed_while_looked_at,
                taken_while_looked_at,
                listed_while_held,
                taken_while_held,
            }: Volume,
        ) -> Result<(), String> {
            taken_while_looked_at?;
            if listed_while_looked_at {
                return Err("one look took another for a run".into());
            }
            match taken_while_held {
                Err(e) if e.contains("in use by an active run") && listed_while_held => Ok(()),
                other => Err(format!("held, listed {listed_while_held}: {other:?}")),
            }
        }
        check(produce())
    }
}
