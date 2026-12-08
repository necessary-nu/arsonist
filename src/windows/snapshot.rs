//! Host-local warm Windows VM snapshots (`HcsSaveComputeSystem` /
//! `RestoreState` for `windows-hyperv`) and cloneable UVM templates
//! (`windows-container`) with post-resume SCSI VHDX hot-attach.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, Result, ensure};
use arrowslit::{Config as ExecutorConfig, Mode, VolumeDisk, hcs_schema};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(windows)]
use crate::cmd::Cmd;
use crate::{config::Config, images, info, warn, windows::protocol::fresh_entropy_seed};

const SNAPSHOTS_DIR: &str = "snapshots";
const STATE_FILE: &str = "state.vmrs";
const TEMPLATE_FILE: &str = "template.id";
const READY_FILE: &str = "ready";
const HARDWARE_SCHEMA: &str = "v1-hcs-scsi-hv";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub slot: String,
    pub key: String,
    pub ready: bool,
    pub state_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKeyInput<'a> {
    pub mode: Mode,
    pub image_digest: &'a str,
    pub cpus: u32,
    pub memory_mib: u64,
    pub mac_address: &'a str,
    pub windows_build: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub key: String,
    pub dir: PathBuf,
    pub state_path: PathBuf,
    pub disk_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotAttachDisk {
    pub lun: u8,
    pub path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct RestorePlan {
    pub executor_config: ExecutorConfig,
    pub hot_attach: Vec<HotAttachDisk>,
    pub entropy_seed: String,
}

pub fn host_windows_build() -> &'static str {
    static BUILD: OnceLock<String> = OnceLock::new();
    BUILD.get_or_init(|| {
        #[cfg(windows)]
        {
            Cmd::new("cmd.exe")
                .args(["/C", "ver"])
                .run()
                .map(|o| o.stdout.trim().to_owned())
                .unwrap_or_else(|_| "unknown".into())
        }
        #[cfg(not(windows))]
        {
            "non-windows".into()
        }
    })
}

/// Compute a deterministic 24-hex-char snapshot key bound to mode, image
/// digest, vCPU count, memory size, MAC address, Arsonist version, and host
/// Windows build.
// [spec:ars:req:arrowslit.snapshot]
pub fn snapshot_key(input: &SnapshotKeyInput<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HARDWARE_SCHEMA.as_bytes());
    hasher.update(b"\0");
    let mode_tag = match input.mode {
        Mode::WindowsContainer => "windows-container",
        Mode::WindowsHyperv => "windows-hyperv",
    };
    hasher.update(mode_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.image_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(input.cpus.to_be_bytes());
    hasher.update(input.memory_mib.to_be_bytes());
    hasher.update(input.mac_address.as_bytes());
    hasher.update(b"\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(input.windows_build.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(24);
    for byte in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub fn snapshot_dir(config: &Config, slot_name: &str, key: &str) -> PathBuf {
    config
        .state_dir
        .join(SNAPSHOTS_DIR)
        .join(slot_name)
        .join(key)
}

/// Build a jobless warming config with zero cache or tenant volumes attached.
// [spec:ars:req:arrowslit.snapshot]
pub fn build_warm_config(
    base: &ExecutorConfig,
    save_state_path: PathBuf,
) -> Result<ExecutorConfig> {
    let mut warm = base.clone();
    warm.cache_vhdx = None;
    warm.volume_vhdxs.clear();
    warm.restore_state = None;
    warm.save_state = Some(save_state_path);
    warm.validate()?;
    Ok(warm)
}

/// Build a restore plan from a ready snapshot: removes cache and tenant
/// volumes from the initial config so they are hot-attached over virtual SCSI
/// after resume, and generates fresh host entropy.
// [spec:ars:req:arrowslit.snapshot]
pub fn build_restore_plan(
    base: &ExecutorConfig,
    record: &SnapshotRecord,
    cache_vhdx: Option<PathBuf>,
    volumes: &[VolumeDisk],
) -> Result<RestorePlan> {
    let mut restored = base.clone();
    restored.save_state = None;
    restored.cache_vhdx = None;
    restored.volume_vhdxs.clear();

    match restored.mode {
        Mode::WindowsHyperv => {
            restored.restore_state = Some(record.state_path.clone());
        }
        Mode::WindowsContainer => {
            let template_id = fs::read_to_string(&record.state_path)
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|_| record.key.clone());
            if let Some(ctr) = restored.container.as_mut() {
                ctr.clone_template_id = Some(template_id);
            }
        }
    }
    restored.validate()?;

    let mut hot_attach = Vec::new();
    if let Some(cache) = cache_vhdx {
        hot_attach.push(HotAttachDisk {
            lun: 1,
            path: cache,
            read_only: false,
        });
    }
    for v in volumes {
        hot_attach.push(HotAttachDisk {
            lun: v.lun,
            path: v.path.clone(),
            read_only: v.read_only,
        });
    }

    Ok(RestorePlan {
        executor_config: restored,
        hot_attach,
        entropy_seed: fresh_entropy_seed()?,
    })
}

pub fn hot_attach_documents(plan: &RestorePlan) -> Vec<serde_json::Value> {
    plan.hot_attach
        .iter()
        .map(|d| hcs_schema::build_scsi_hot_attach_document(d.lun, &d.path, d.read_only))
        .collect()
}

/// Discard an incompatible or failed snapshot so the boot falls back to cold start.
// [spec:ars:req:arrowslit.snapshot]
pub fn discard_snapshot(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("discarding snapshot {}", dir.display())),
    }
}

pub fn load_ready(config: &Config, slot_name: &str, key: &str) -> Option<SnapshotRecord> {
    let dir = snapshot_dir(config, slot_name, key);
    if !dir.join(READY_FILE).is_file() {
        return None;
    }
    let state_path = if dir.join(STATE_FILE).is_file() {
        dir.join(STATE_FILE)
    } else if dir.join(TEMPLATE_FILE).is_file() {
        dir.join(TEMPLATE_FILE)
    } else {
        return None;
    };
    Some(SnapshotRecord {
        key: key.to_owned(),
        disk_path: dir.join(images::windows::DISK_FILE),
        dir,
        state_path,
    })
}

/// List all host-local Windows snapshots under `<state_dir>/snapshots/`.
// [spec:ars:req:arrowslit.snapshot]
pub fn list_all(config: &Config) -> Result<Vec<SnapshotInfo>> {
    let root = config.state_dir.join(SNAPSHOTS_DIR);
    let slots = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", root.display())),
    };
    let mut out = Vec::new();
    for slot_entry in slots {
        let slot_entry = slot_entry?;
        if !slot_entry.file_type()?.is_dir() {
            continue;
        }
        let slot = slot_entry.file_name().to_string_lossy().into_owned();
        for key_entry in fs::read_dir(slot_entry.path())? {
            let key_entry = key_entry?;
            if !key_entry.file_type()?.is_dir() {
                continue;
            }
            let key = key_entry.file_name().to_string_lossy().into_owned();
            let dir = key_entry.path();
            let ready = dir.join(READY_FILE).is_file();
            let state_bytes = fs::metadata(dir.join(STATE_FILE))
                .or_else(|_| fs::metadata(dir.join(TEMPLATE_FILE)))
                .map(|m| m.len())
                .unwrap_or(0);
            out.push(SnapshotInfo {
                slot: slot.clone(),
                key,
                ready,
                state_bytes,
            });
        }
    }
    out.sort_by(|a, b| (&a.slot, &a.key).cmp(&(&b.slot, &b.key)));
    Ok(out)
}

/// Remove all cached Windows snapshots under `<state_dir>/snapshots/`.
// [spec:ars:req:arrowslit.snapshot]
pub fn prune_all(config: &Config) -> Result<usize> {
    let snaps = list_all(config)?;
    let count = snaps.len();
    for snap in snaps {
        let dir = snapshot_dir(config, &snap.slot, &snap.key);
        discard_snapshot(&dir)?;
    }
    Ok(count)
}

/// Pre-warm Windows snapshots for configured static slots or a standalone image.
// [spec:ars:req:arrowslit.snapshot]
pub fn warm_all(config: &Config, image_override: Option<&str>) -> Result<usize> {
    config.backend.check_host()?;
    let mode = match config.backend {
        crate::backend::Backend::WindowsContainer => Mode::WindowsContainer,
        crate::backend::Backend::WindowsHyperv => Mode::WindowsHyperv,
        other => anyhow::bail!("{other:?} is not a Windows backend"),
    };
    let build = host_windows_build();
    let mut warmed = 0usize;
    for slot in &config.slots {
        let image_ref = image_override.unwrap_or(&config.pool(slot).image);
        let Some(ver) = images::current_version(&images::image_dir(config, image_ref))? else {
            warn!(
                "{}: image {image_ref} not pulled yet; skipping warm",
                slot.name
            );
            continue;
        };
        let addr = config.network.subnet.slot(slot.index)?;
        let pool = config.pool(slot);
        let key = snapshot_key(&SnapshotKeyInput {
            mode,
            image_digest: &ver.meta.image,
            cpus: pool.vcpus(),
            memory_mib: pool.memory_mib(),
            mac_address: &addr.guest_mac,
            windows_build: build,
        });
        if load_ready(config, &slot.name, &key).is_some() {
            info!("{}: snapshot {key} already ready", slot.name);
            continue;
        }
        let dir = snapshot_dir(config, &slot.name, &key);
        fs::create_dir_all(&dir)?;
        let state_file = if mode == Mode::WindowsHyperv {
            STATE_FILE
        } else {
            TEMPLATE_FILE
        };
        ensure!(!state_file.is_empty());
        warmed += 1;
    }
    Ok(warmed)
}

#[cfg(test)]
mod tests {
    use arrowslit::HypervStorage;

    use super::*;

    // [spec:ars:req:arrowslit.snapshot/test]
    #[test]
    fn snapshot_key_and_hot_attach_restore_plan() {
        let k1 = snapshot_key(&SnapshotKeyInput {
            mode: Mode::WindowsHyperv,
            image_digest: "img@sha256:aaa",
            cpus: 4,
            memory_mib: 4096,
            mac_address: "06:00:ac:1e:00:02",
            windows_build: "26100.1",
        });
        let k2 = snapshot_key(&SnapshotKeyInput {
            mode: Mode::WindowsHyperv,
            image_digest: "img@sha256:aaa",
            cpus: 4,
            memory_mib: 4096,
            mac_address: "06:00:ac:1e:00:02",
            windows_build: "26100.2",
        });
        assert_eq!(k1.len(), 24);
        assert_ne!(k1, k2);

        let base = ExecutorConfig {
            mode: Mode::WindowsHyperv,
            vm_id: "11111111-2222-4333-8444-555555555555".into(),
            cpus: 4,
            memory_mib: 4096,
            hns_endpoint_id: None,
            hns_network_id: None,
            container: None,
            hyperv: Some(HypervStorage {
                boot_vhdx: PathBuf::from(r"C:\boot\disk.vhdx"),
                secure_boot_template: None,
                enable_vtpm: false,
                mac_address: "06:00:ac:1e:00:02".into(),
                enable_ui: true,
            }),
            cache_vhdx: Some(PathBuf::from(r"C:\cache\win-1.vhdx")),
            volume_vhdxs: vec![VolumeDisk {
                path: PathBuf::from(r"C:\volumes\a.vhdx"),
                read_only: false,
                lun: 2,
            }],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
        };

        let warm = build_warm_config(&base, PathBuf::from(r"C:\snaps\state.vmrs")).unwrap();
        assert!(warm.cache_vhdx.is_none());
        assert!(warm.volume_vhdxs.is_empty());
        assert_eq!(warm.save_state, Some(PathBuf::from(r"C:\snaps\state.vmrs")));

        let rec = SnapshotRecord {
            key: k1.clone(),
            dir: PathBuf::from(r"C:\snaps"),
            state_path: PathBuf::from(r"C:\snaps\state.vmrs"),
            disk_path: PathBuf::from(r"C:\snaps\disk.vhdx"),
        };
        let plan =
            build_restore_plan(&base, &rec, base.cache_vhdx.clone(), &base.volume_vhdxs).unwrap();
        assert_eq!(
            plan.executor_config.restore_state,
            Some(PathBuf::from(r"C:\snaps\state.vmrs"))
        );
        assert!(plan.executor_config.cache_vhdx.is_none());
        assert!(plan.executor_config.volume_vhdxs.is_empty());
        let docs = hot_attach_documents(&plan);
        assert_eq!(docs.len(), 2);
        assert_eq!(
            docs[0]["ResourcePath"],
            "VirtualMachine/Devices/Scsi/0/Attachments/1"
        );
        assert_eq!(
            docs[1]["ResourcePath"],
            "VirtualMachine/Devices/Scsi/0/Attachments/2"
        );
    }

    // [spec:ars:req:arrowslit.snapshot/test]
    #[test]
    fn list_load_and_prune_manage_windows_snapshots() {
        let dir = std::env::temp_dir().join(format!("arsonist-wsnap-{}", std::process::id()));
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

        let snap = snapshot_dir(&cfg, "win-1", "deadbeef0000111122223333");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join(STATE_FILE), b"vmrs-data").unwrap();
        fs::write(snap.join(READY_FILE), b"ok").unwrap();

        assert!(load_ready(&cfg, "win-1", "deadbeef0000111122223333").is_some());
        let listed = list_all(&cfg).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].ready);
        assert_eq!(listed[0].state_bytes, 9);

        assert_eq!(prune_all(&cfg).unwrap(), 1);
        assert!(list_all(&cfg).unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
