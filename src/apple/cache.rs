use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::cmd::Cmd;

pub mod lease;
pub mod store;

/// Create a new APFS cache with a guest-writable data directory. Existing caches are never mounted.
pub fn create(path: &Path, bytes: u64, volume_name: &str) -> Result<String> {
    ensure!(path.is_absolute(), "cache image path must be absolute");
    ensure!(
        bytes >= 128 * 1024 * 1024 && bytes.is_multiple_of(4096),
        "invalid APFS cache size"
    );
    ensure!(
        !volume_name.is_empty()
            && volume_name.len() <= 80
            && volume_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid cache volume name"
    );
    let parent = path.parent().context("cache image has no parent")?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let owner = directory.metadata()?;
    ensure!(
        owner.uid() == nix::unistd::geteuid().as_raw() && owner.mode() & 0o077 == 0,
        "cache creation requires a private directory owned by the supervisor"
    );
    super::permissions::require_no_acl(&directory)?;
    ensure!(
        fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "cache image already exists or cannot be inspected"
    );
    Cmd::new("/usr/sbin/diskutil")
        .args([
            "image", "create", "blank", "--format", "RAW", "--fs", "APFS", "--size",
        ])
        .arg(bytes.to_string())
        .arg("--volumeName")
        .arg(volume_name)
        .arg(path)
        .run()?;
    let image = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = image.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == owner.uid()
            && metadata.nlink() == 1
            && metadata.len() == bytes,
        "cache creator returned an unexpected image"
    );
    image.set_permissions(fs::Permissions::from_mode(0o600))?;
    super::permissions::require_no_acl(&image)?;
    let devices = plist(
        Cmd::new("/usr/bin/hdiutil")
            .args(["attach", "-nomount", "-noverify", "-noautofsck", "-plist"])
            .arg(path),
    )?;
    let entities = devices["system-entities"]
        .as_array()
        .context("missing cache attachment devices")?;
    let whole = entities
        .iter()
        .find(|e| e["content-hint"] == "GUID_partition_scheme")
        .and_then(|e| e["dev-entry"].as_str())
        .context("missing cache image device")?;
    let mut attachment = Attachment {
        device: Some(whole.into()),
        mount: None,
    };
    let volumes: Vec<_> = entities
        .iter()
        .filter(|e| e["volume-kind"] == "apfs")
        .collect();
    ensure!(volumes.len() == 1, "new cache must contain one APFS volume");
    let volume = volumes[0]["dev-entry"]
        .as_str()
        .context("missing APFS cache device")?;
    let mount = nix::unistd::mkdtemp(&parent.join("cache-mount-XXXXXX"))?.canonicalize()?;
    attachment.mount = Some(mount.clone());
    Cmd::new("/usr/sbin/diskutil")
        .args(["mount", "-mountOptions", "noowners", "-mountPoint"])
        .arg(&mount)
        .arg(volume)
        .run()?;
    let info = plist(Cmd::new("/usr/sbin/diskutil").args(["info", "-plist", volume]))?;
    ensure!(
        info["MountPoint"].as_str() == mount.to_str() && info["FilesystemType"] == "apfs",
        "cache volume did not mount at its private location"
    );
    let uuid = info["VolumeUUID"]
        .as_str()
        .context("missing cache volume identity")?
        .to_owned();
    let data = mount.join("data");
    fs::create_dir(&data)?;
    // Guest UIDs come from the image, independently of the host slot account.
    fs::set_permissions(&data, fs::Permissions::from_mode(0o1777))?;
    File::open(data)?.sync_all()?;
    File::open(&mount)?.sync_all()?;
    attachment.detach()?;
    image.sync_all()?;
    directory.sync_all()?;
    Ok(uuid)
}

pub(super) fn plist(command: Cmd) -> Result<Value> {
    let xml = command.run()?.stdout;
    let json = Cmd::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(xml.into_bytes())
        .run()?
        .stdout;
    Ok(serde_json::from_str(&json)?)
}

struct Attachment {
    device: Option<String>,
    mount: Option<PathBuf>,
}

impl Attachment {
    fn detach(&mut self) -> Result<()> {
        if let Some(device) = &self.device {
            Cmd::new("/usr/bin/hdiutil")
                .arg("detach")
                .arg(device)
                .run()
                .context("cache image remains attached; it must not be handed to a VM")?;
            self.device = None;
        }
        if let Some(mount) = &self.mount {
            fs::remove_dir(mount)?;
            self.mount = None;
        }
        Ok(())
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        if let Err(error) = self.detach() {
            crate::warn!("cache preparation cleanup failed: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn creation_refuses_shared_redirected_or_existing_resources() {
        let root = nix::unistd::mkdtemp("/tmp/arsonist-cache-creation-XXXXXX").unwrap();
        let disk = root.join("cache.img");
        let size = 512 * 1024 * 1024;
        for bytes in [0, 4096, size + 1] {
            assert!(create(&disk, bytes, "cache").is_err());
            assert!(!disk.exists());
        }
        for name in ["", "../cache", "cache volume", "-cache;command"] {
            assert!(create(&disk, size, name).is_err());
            assert!(!disk.exists());
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            create(&disk, size, "cache")
                .unwrap_err()
                .to_string()
                .contains("private directory")
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.join("alias");
        symlink(&root, &alias).unwrap();
        assert!(create(&alias.join("cache.img"), size, "cache").is_err());
        fs::write(&disk, b"existing cache").unwrap();
        assert!(
            create(&disk, size, "cache")
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
        assert_eq!(fs::read(&disk).unwrap(), b"existing cache");
        let target = root.join("link.img");
        symlink(&disk, &target).unwrap();
        assert!(create(&target, size, "cache").is_err());
        assert_eq!(fs::read(&disk).unwrap(), b"existing cache");
        fs::remove_dir_all(root).unwrap();
    }
}
