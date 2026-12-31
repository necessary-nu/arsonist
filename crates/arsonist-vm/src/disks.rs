//! Making the disks guests get, each with the filesystem its guest reads.

#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use arsonist_base::cmd::Cmd;
use arsonist_config::Tools;

use crate::tools::HostTool;

#[cfg(unix)]
pub fn make_ext4(file: &Path, bytes: u64, label: &str) -> Result<()> {
    let mkfs = HostTool::MkfsExt4.resolve(&Tools::default())?;
    let f = File::create(file).with_context(|| format!("{}", file.display()))?;
    f.set_len(bytes)?;
    drop(f);
    Cmd::new(mkfs)
        .args(["-q", "-F", "-m", "0", "-L", label])
        .args(["-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard"])
        .arg(file)
        .run()?;
    Ok(())
}

/// How full an ext4 image is, from its superblock.
pub fn ext4_usage(file: &Path) -> Result<(u64, u64)> {
    let dumpe2fs = HostTool::Dumpe2fs.resolve(&Tools::default())?;
    let out = Cmd::new(dumpe2fs).arg("-h").arg(file).run()?.stdout;
    let field = |name: &str| -> Result<u64> {
        out.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(str::trim))
            .and_then(|v| v.parse().ok())
            .with_context(|| format!("dumpe2fs -h {} has no {name:?}", file.display()))
    };
    let block_size = field("Block size")?;
    let total = field("Block count")?;
    let free = field("Free blocks")?;
    Ok(((total - free) * block_size, total * block_size))
}

/// Create a sparse raw disk image of `bytes` and format it as NTFS with `label`.
// [spec:ars:req:windows-kvm.lifecycle]
pub fn create_ntfs_image(mkfs_ntfs: &Path, path: &Path, bytes: u64, label: &str) -> Result<()> {
    ensure!(bytes >= (4 << 20), "NTFS disk must be at least 4 MiB");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("ntfs.new");
    let _ = fs::remove_file(&tmp);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    file.set_len(bytes)?;
    drop(file);

    let out = Command::new(mkfs_ntfs)
        .args(["-F", "-Q", "-L", label])
        .arg(&tmp)
        .output()
        .with_context(|| format!("running {}", mkfs_ntfs.display()))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        anyhow::bail!(
            "mkfs.ntfs failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// The APFS volumes macOS guests mount.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod apfs {
    use serde_json::Value;

    use super::*;

    /// The directory on a volume the guest user can write.
    pub const DATA: &str = "data";
    /// Marker file at a volume root that tells Spotlight (`mds`) not to index it.
    pub const SPOTLIGHT_OPT_OUT: &str = ".metadata_never_index";

    pub fn create(disk: &Path, bytes: u64, volume_name: &str) -> Result<()> {
        Cmd::new("/usr/sbin/diskutil")
            .args([
                "image", "create", "blank", "--format", "RAW", "--fs", "APFS",
            ])
            .arg("--size")
            .arg(bytes.to_string())
            .args(["--volumeName", volume_name])
            .arg(disk)
            .run()?;
        // A new volume's root is root's, and the guest's user is not. Mount it
        // here, ignoring ownership, to make it a directory anyone can write.
        let attached = plist(
            Cmd::new("/usr/bin/hdiutil")
                .args(["attach", "-nomount", "-noverify", "-noautofsck", "-plist"])
                .arg(disk),
        )?;
        let entities = attached["system-entities"]
            .as_array()
            .context("hdiutil attach listed no devices")?;
        let device = |pick: &dyn Fn(&Value) -> bool| {
            entities
                .iter()
                .find(|e| pick(e))
                .and_then(|e| e["dev-entry"].as_str())
                .map(String::from)
        };
        let whole = device(&|e| e["content-hint"] == "GUID_partition_scheme")
            .context("the new cache disk has no partition map")?;
        let result = (|| {
            let volume = device(&|e| e["volume-kind"] == "apfs")
                .context("the new cache disk has no APFS volume")?;
            let mount = nix::unistd::mkdtemp(&disk.with_extension("mount.XXXXXX"))?;
            Cmd::new("/usr/sbin/diskutil")
                .args(["mount", "-mountOptions", "noowners", "-mountPoint"])
                .arg(&mount)
                .arg(&volume)
                .run()?;
            let made = init_apfs_mount(&mount);
            Cmd::new("/usr/sbin/diskutil")
                .arg("unmount")
                .arg(&volume)
                .run()?;
            fs::remove_dir(&mount)?;
            made
        })();
        Cmd::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg(&whole)
            .run()?;
        result
    }

    fn init_apfs_mount(mount: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let data = mount.join(DATA);
        fs::create_dir(&data)
            .and_then(|()| fs::set_permissions(&data, fs::Permissions::from_mode(0o1777)))
            .with_context(|| format!("making {}", data.display()))?;
        let opt_out = mount.join(SPOTLIGHT_OPT_OUT);
        fs::write(&opt_out, [])
            .and_then(|()| fs::set_permissions(&opt_out, fs::Permissions::from_mode(0o644)))
            .with_context(|| format!("writing {}", opt_out.display()))?;
        Ok(())
    }

    fn plist(command: Cmd) -> Result<Value> {
        let xml = command.run()?.stdout;
        let json = Cmd::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "-"])
            .stdin(xml.into_bytes())
            .run()?
            .stdout;
        Ok(serde_json::from_str(&json)?)
    }

    #[cfg(test)]
    mod tests {
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        #[test]
        fn init_apfs_mount_sets_up_data_and_spotlight() {
            let mount = nix::unistd::mkdtemp("/tmp/arsonist-apfs-mount-XXXXXX").unwrap();
            init_apfs_mount(&mount).unwrap();
            let data = mount.join(DATA);
            assert!(data.is_dir());
            assert_eq!(
                fs::metadata(&data).unwrap().permissions().mode() & 0o7777,
                0o1777
            );
            assert!(mount.join(SPOTLIGHT_OPT_OUT).is_file());
            fs::remove_dir_all(mount).unwrap();
        }
    }
}
