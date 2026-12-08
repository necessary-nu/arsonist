//! Persistent per-slot NTFS VHDX cache disks under `<state_dir>/cache/`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

use crate::{
    config::{Config, Slot},
    info,
    slot::cache::Policy,
};

pub struct CachePaths {
    pub disk: PathBuf,
    pub marker: PathBuf,
}

pub fn cache_paths(config: &Config, slot: &Slot) -> CachePaths {
    let dir = config.state_dir.join("cache");
    CachePaths {
        disk: dir.join(format!("{}.vhdx", slot.name)),
        marker: dir.join(format!("{}.image", slot.name)),
    }
}

pub fn cache_disk_bytes(config: &Config, slot: &Slot) -> Option<u64> {
    fs::metadata(cache_paths(config, slot).disk)
        .ok()
        .map(|m| m.len())
}

/// Ensure the slot's persistent VHDX cache disk matches `Policy`, recreating it
/// on size change or image change.
// [spec:ars:req:arrowslit.isolation.cache]
pub fn ensure_cache(config: &Config, slot: &Slot, image_ref: &str) -> Result<PathBuf> {
    ensure_cache_with(config, slot, image_ref, |disk, bytes| {
        #[cfg(windows)]
        {
            arrowslit::hcs::create_dynamic_vhdx(disk, bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = (disk, bytes);
            anyhow::bail!("VHDX cache creation requires Windows")
        }
    })
}

fn ensure_cache_with(
    config: &Config,
    slot: &Slot,
    image_ref: &str,
    create_vhdx: impl FnOnce(&Path, u64) -> Result<()>,
) -> Result<PathBuf> {
    let paths = cache_paths(config, slot);
    if let Some(parent) = paths.disk.parent() {
        fs::create_dir_all(parent)?;
    }
    let policy = Policy::new(config, slot, image_ref);
    let existing = fs::metadata(&paths.disk).ok().map(|m| m.len());
    let made_for = if existing.is_some() && config.cache.reset_on_image_change {
        fs::read_to_string(&paths.marker).unwrap_or_default()
    } else {
        String::new()
    };
    let needs_reset = if existing.is_none() {
        Some("no cache disk yet".to_owned())
    } else if config.cache.reset_on_image_change && made_for.trim() != image_ref {
        Some("pool image changed".to_owned())
    } else {
        policy.identity(Some(policy.bytes), &made_for)
    };
    if let Some(reason) = needs_reset {
        info!("making a new VHDX cache disk for {}: {reason}", slot.name);
        let _ = fs::remove_file(&paths.disk);
        create_vhdx(&paths.disk, policy.bytes)?;
        fs::write(&paths.marker, format!("{image_ref}\n"))?;
    }
    Ok(paths.disk)
}

// [spec:ars:req:arrowslit.isolation.cache]
pub fn reset_cache(config: &Config, slot: &Slot) -> Result<()> {
    let paths = cache_paths(config, slot);
    match fs::remove_file(&paths.disk) {
        Ok(()) => info!(
            "removed {}; {} starts a new VHDX cache at its next boot",
            paths.disk.display(),
            slot.name
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!("{} has no cache disk", slot.name);
        }
        Err(e) => return Err(e).with_context(|| format!("{}", paths.disk.display())),
    }
    let _ = fs::remove_file(&paths.marker);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.isolation.cache/test]
    #[test]
    fn vhdx_cache_persists_and_resets_on_change() {
        let dir = std::env::temp_dir().join(format!("arsonist-wcache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = Config::parse(
            &format!(
                "backend = 'windows-hyperv'\nstate_dir = '{}'\n[runner]\ncommand = ['C:\\\\run.exe']\n[pools.win]\nimage = 'img'\ncount = 1\nmemory = '4G'\n",
                dir.display()
            ),
            Path::new("config.toml"),
            8,
        )
        .unwrap();
        let slot = &cfg.slots[0];
        let mut created = 0u32;

        let path = ensure_cache_with(&cfg, slot, "img@sha256:1", |p, _| {
            created += 1;
            fs::write(p, b"vhdx-v1")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(created, 1);
        assert_eq!(cache_disk_bytes(&cfg, slot), Some(7));

        // Same image reuses the persisted disk.
        ensure_cache_with(&cfg, slot, "img@sha256:1", |_, _| {
            panic!("should reuse existing cache")
        })
        .unwrap();

        // Image change recreates the cache disk.
        ensure_cache_with(&cfg, slot, "img@sha256:2", |p, _| {
            created += 1;
            fs::write(p, b"vhdx-v2")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(created, 2);
        assert_eq!(fs::read(&path).unwrap(), b"vhdx-v2");

        reset_cache(&cfg, slot).unwrap();
        assert!(!path.exists());
        assert!(cache_disk_bytes(&cfg, slot).is_none());
        fs::remove_dir_all(dir).unwrap();
    }
}
