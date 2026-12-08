//! NTFS cache and volume disk creation on Linux via `mkfs.ntfs` for `windows-kvm`.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::config::{Config, Slot};
use crate::info;
use crate::slot::cache::Policy;
use crate::windows::protocol::CACHE_LABEL;

pub struct CachePaths {
    pub disk: PathBuf,
    pub marker: PathBuf,
}

pub fn cache_paths(config: &Config, slot: &Slot) -> CachePaths {
    let dir = config.state_dir.join("cache");
    CachePaths {
        disk: dir.join(format!("{}.ntfs.img", slot.name)),
        marker: dir.join(format!("{}.image", slot.name)),
    }
}

pub fn cache_disk_bytes(config: &Config, slot: &Slot) -> Option<u64> {
    fs::metadata(cache_paths(config, slot).disk)
        .ok()
        .map(|m| m.len())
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

/// Prepare or reset the per-slot NTFS cache disk according to Arsonist's
/// shared cache reset policy (`reset_on_image_change`, size, `reset_usage`).
// [spec:ars:req:windows-kvm.lifecycle]
pub fn prepare_cache_disk(config: &Config, slot: &Slot, image_id: &str) -> Result<Option<PathBuf>> {
    let pool = config.pool(slot);
    if pool.cache.0 == 0 || config.cache.paths.is_empty() {
        return Ok(None);
    }
    let paths = cache_paths(config, slot);
    let policy = Policy::new(config, slot, image_id);
    let existing = fs::metadata(&paths.disk).ok().map(|m| m.len());
    let recorded_image = fs::read_to_string(&paths.marker).unwrap_or_default();

    let reason = policy.identity(existing, &recorded_image).or_else(|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&paths.disk).ok()?;
            let allocated = meta.blocks().saturating_mul(512);
            policy.usage(allocated, meta.len())
        }
        #[cfg(not(unix))]
        {
            None
        }
    });

    if let Some(reason_text) = reason {
        info!(
            "{}: NTFS cache disk ({reason_text}), formatting {} MiB",
            slot.name,
            pool.cache.0 >> 20
        );
        create_ntfs_image(
            &config.windows_kvm.mkfs_ntfs,
            &paths.disk,
            pool.cache.0,
            CACHE_LABEL,
        )?;
        fs::write(&paths.marker, format!("{image_id}\n"))?;
    }
    Ok(Some(paths.disk))
}

pub fn reset_cache(config: &Config, slot: &Slot) -> Result<()> {
    let paths = cache_paths(config, slot);
    let _ = fs::remove_file(&paths.marker);
    match fs::remove_file(&paths.disk) {
        Ok(()) => info!(
            "removed {}; {} starts a new NTFS cache at its next boot",
            paths.disk.display(),
            slot.name
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!("{} has no NTFS cache disk", slot.name)
        }
        Err(e) => return Err(e).with_context(|| format!("{}", paths.disk.display())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:windows-kvm.lifecycle/test]
    #[test]
    fn ntfs_cache_formats_and_resets() {
        let mkfs_ntfs = Path::new("/usr/sbin/mkfs.ntfs");
        if !mkfs_ntfs.is_file() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("arsonist-kvm-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = Config::parse(
            &format!(
                r#"
backend = "windows-kvm"
state_dir = "{}"

[runner]
command = ['C:\runner\run.exe']

[cache]
paths = ['C:\cache\cargo']
reset_on_image_change = true

[pools.win]
image = "ghcr.io/example/win:latest"
count = 1
memory = "2G"
cache = "8M"
"#,
                dir.display()
            ),
            Path::new("/etc/arsonist/config.toml"),
            4,
        )
        .unwrap();
        let slot = &cfg.slots[0];

        let disk = prepare_cache_disk(&cfg, slot, "img@sha256:aaa")
            .unwrap()
            .unwrap();
        assert!(disk.is_file());
        assert_eq!(cache_disk_bytes(&cfg, slot), Some(8 << 20));
        // NTFS boot sector signature ("NTFS    ") sits at bytes 3..11.
        let mut header = [0u8; 16];
        use std::io::Read;
        fs::File::open(&disk)
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
        assert_eq!(&header[3..11], b"NTFS    ");

        // Second boot with the same image preserves the marker and disk.
        let disk2 = prepare_cache_disk(&cfg, slot, "img@sha256:aaa")
            .unwrap()
            .unwrap();
        assert_eq!(disk, disk2);

        // Changing the image updates the marker and reformats cleanly.
        prepare_cache_disk(&cfg, slot, "img@sha256:bbb").unwrap();
        let marker = fs::read_to_string(cache_paths(&cfg, slot).marker).unwrap();
        assert_eq!(marker.trim(), "img@sha256:bbb");

        reset_cache(&cfg, slot).unwrap();
        assert!(!disk.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
