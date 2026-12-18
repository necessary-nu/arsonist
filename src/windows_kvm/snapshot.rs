//! Host-local warm VM snapshots for `backend = "windows-kvm"` using
//! `MAP_PRIVATE` shared memory files (`memory-backend-file,share=off`),
//! `x-ignore-shared` QMP migration, cloned `OVMF_VARS.fd` / `swtpm` state,
//! `qcow2` backing overlays, and QMP `virtio-scsi` hot-attach after resume.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::host::resolve_ovmf_pair;
use crate::images::{self, Version, windows as win_images};
#[cfg(unix)]
use crate::windows_kvm::{qmp::QmpClient, vm::QemuInstance};
use crate::windows_kvm::{
    runtime::copy_ovmf_vars,
    vm::{MemoryBacking, QemuConfig, qemu_version},
    vsock,
};
use crate::{info, warn};

pub const META_FILE: &str = "snapshot.json";
pub const DISK_FILE: &str = "disk.qcow2";
pub const MEM_FILE: &str = "snapshot.mem";
pub const DEVICE_STATE_FILE: &str = "device.state";
pub const OVMF_VARS_FILE: &str = "ovmf_vars.fd";
pub const SWTPM_DIR: &str = "swtpm";

/// All inputs that invalidate a `windows-kvm` warm snapshot when changed.
// [spec:ars:req:windows-kvm.snapshot]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKeyInput {
    pub image_digest: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub mac: String,
    pub arsonist_version: String,
    pub qemu_version: String,
}

/// Deterministic 24-hex-char snapshot directory key derived from all host/image inputs.
// [spec:ars:req:windows-kvm.snapshot]
pub fn snapshot_key(input: &SnapshotKeyInput) -> String {
    let mut hasher = Sha256::new();
    for field in [
        input.image_digest.as_str(),
        &input.cpus.to_string(),
        &input.memory_mib.to_string(),
        input.mac.as_str(),
        input.arsonist_version.as_str(),
        input.qemu_version.as_str(),
    ] {
        hasher.update(field.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub key: String,
    pub slot: String,
    pub image: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub mac: String,
    pub arsonist_version: String,
    pub qemu_version: String,
    pub enable_vtpm: bool,
    pub secure_boot: bool,
    pub ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub slot: String,
    pub key: String,
    pub state_bytes: u64,
    pub ready: bool,
}

/// Per-boot private files cloned from an immutable warm snapshot directory.
// [spec:ars:req:windows-kvm.snapshot]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRestore {
    pub snapshot_dir: PathBuf,
    pub boot_disk: PathBuf,
    pub ovmf_vars: PathBuf,
    pub swtpm_state_dir: Option<PathBuf>,
    pub memory_file: PathBuf,
    pub device_state: PathBuf,
}

pub fn snapshots_root(config: &Config) -> PathBuf {
    config.state_dir.join("snapshots")
}

pub fn snapshot_dir(config: &Config, slot: &str, key: &str) -> PathBuf {
    config.state_dir.join("snapshots").join(slot).join(key)
}

pub fn discard_snapshot(dir: &Path) {
    if dir.exists() {
        warn!("discarding stale or corrupt snapshot {}", dir.display());
        let _ = fs::remove_dir_all(dir);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let dest = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &dest)?;
        } else {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

/// Validate a warm snapshot directory and prepare per-boot writable clones
/// (`boot.qcow2`, `ovmf_vars.fd`, optional `swtpm/`). Returns `Ok(None)` and
/// removes the snapshot directory if it is missing, incomplete, or corrupt so
/// the caller falls back cleanly to a cold boot.
// [spec:ars:req:windows-kvm.snapshot]
pub fn prepare_restore(
    snap_dir: &Path,
    expected_key: &str,
    boot_dir: &Path,
    qemu_img: &Path,
) -> Result<Option<PreparedRestore>> {
    if !snap_dir.is_dir() {
        return Ok(None);
    }
    let meta_path = snap_dir.join(META_FILE);
    let Ok(raw) = fs::read(&meta_path) else {
        discard_snapshot(snap_dir);
        return Ok(None);
    };
    let Ok(meta) = serde_json::from_slice::<SnapshotMeta>(&raw) else {
        discard_snapshot(snap_dir);
        return Ok(None);
    };
    let snap_disk = snap_dir.join(DISK_FILE);
    let mem_file = snap_dir.join(MEM_FILE);
    let device_state = snap_dir.join(DEVICE_STATE_FILE);
    let snap_vars = snap_dir.join(OVMF_VARS_FILE);
    let swtpm_src = snap_dir.join(SWTPM_DIR);

    let files_ok = meta.ready
        && meta.key == expected_key
        && fs::metadata(&snap_disk).is_ok_and(|m| m.len() > 0)
        && fs::metadata(&mem_file).is_ok_and(|m| m.len() > 0)
        && fs::metadata(&device_state).is_ok_and(|m| m.len() > 0)
        && fs::metadata(&snap_vars).is_ok_and(|m| m.len() > 0)
        && (!meta.enable_vtpm || swtpm_src.is_dir());

    if !files_ok {
        discard_snapshot(snap_dir);
        return Ok(None);
    }

    fs::create_dir_all(boot_dir)?;
    let boot_disk = boot_dir.join(win_images::KVM_OVERLAY_FILE);
    if let Err(err) = win_images::create_qcow2_overlay(qemu_img, &snap_disk, "qcow2", &boot_disk) {
        warn!("snapshot overlay failed ({err:#}); falling back to cold boot");
        discard_snapshot(snap_dir);
        return Ok(None);
    }
    let ovmf_vars = copy_ovmf_vars(&snap_vars, boot_dir)?;
    let swtpm_state_dir = if meta.enable_vtpm {
        let dst = boot_dir.join(SWTPM_DIR);
        copy_dir_recursive(&swtpm_src, &dst)?;
        Some(dst)
    } else {
        None
    };

    Ok(Some(PreparedRestore {
        snapshot_dir: snap_dir.to_path_buf(),
        boot_disk,
        ovmf_vars,
        swtpm_state_dir,
        memory_file: mem_file,
        device_state,
    }))
}

/// Apply `PreparedRestore` to a `QemuConfig`, configuring `MAP_PRIVATE`
/// (`share = false`) memory backing and `-incoming defer`.
// [spec:ars:req:windows-kvm.snapshot]
pub fn apply_restore_to_qemu(cfg: &mut QemuConfig, restore: &PreparedRestore) {
    cfg.boot_disk = restore.boot_disk.clone();
    cfg.ovmf_vars = restore.ovmf_vars.clone();
    cfg.swtpm_state_dir = restore.swtpm_state_dir.clone();
    cfg.memory_backing = Some(MemoryBacking {
        path: restore.memory_file.clone(),
        share: false,
    });
    cfg.incoming_defer = true;
    // Extra cache/volume disks are hot-attached via QMP after migrate-incoming.
    cfg.extra_disks.clear();
}

/// Attempt warm restore (`MAP_PRIVATE` RAM, `x-ignore-shared` `migrate-incoming`,
/// QMP SCSI hot-attach, and `cont`); on any restore failure, discard the corrupt
/// snapshot and fall back cleanly to booting `cold_cfg`.
// [spec:ars:req:windows-kvm.snapshot]
#[cfg(unix)]
pub fn launch_with_warm_fallback(
    cold_cfg: &QemuConfig,
    restore: Option<&PreparedRestore>,
    hot_attach_disks: &[crate::windows_kvm::vm::ScsiDisk],
) -> Result<(
    QemuInstance,
    QmpClient<std::io::BufReader<std::os::unix::net::UnixStream>, std::os::unix::net::UnixStream>,
)> {
    if let Some(res) = restore {
        let mut warm_cfg = cold_cfg.clone();
        apply_restore_to_qemu(&mut warm_cfg, res);
        match try_warm_launch(&warm_cfg, res, hot_attach_disks) {
            Ok(pair) => return Ok(pair),
            Err(err) => {
                warn!("warm snapshot restore failed ({err:#}); falling back to cold boot");
                discard_snapshot(&res.snapshot_dir);
            }
        }
    }

    let inst = QemuInstance::spawn(cold_cfg)?;
    let mut qmp = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(10))?;
    for disk in hot_attach_disks {
        qmp.hot_attach_scsi_disk(
            &disk.node_name,
            &disk.dev_id,
            &disk.path,
            &disk.format,
            disk.read_only,
            disk.lun,
        )?;
    }
    Ok((inst, qmp))
}

#[cfg(unix)]
fn try_warm_launch(
    warm_cfg: &QemuConfig,
    restore: &PreparedRestore,
    hot_attach_disks: &[crate::windows_kvm::vm::ScsiDisk],
) -> Result<(
    QemuInstance,
    QmpClient<std::io::BufReader<std::os::unix::net::UnixStream>, std::os::unix::net::UnixStream>,
)> {
    let mut inst = QemuInstance::spawn(warm_cfg)?;
    let res = (|| -> Result<_> {
        let mut qmp = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(10))?;
        qmp.set_ignore_shared()?;
        qmp.migrate_incoming_file(&restore.device_state, Duration::from_secs(60))?;
        for disk in hot_attach_disks {
            qmp.hot_attach_scsi_disk(
                &disk.node_name,
                &disk.dev_id,
                &disk.path,
                &disk.format,
                disk.read_only,
                disk.lun,
            )?;
        }
        qmp.cont()?;
        Ok(qmp)
    })();
    match res {
        Ok(qmp) => Ok((inst, qmp)),
        Err(err) => {
            inst.kill();
            let stderr = inst.take_stderr();
            if stderr.trim().is_empty() {
                Err(err)
            } else {
                Err(err.context(format!("QEMU stderr: {}", stderr.trim())))
            }
        }
    }
}

/// Capture one warm snapshot by booting a jobless warming VM with `share = on`
/// RAM backing, sending `ToGuest::Snapshot`, pausing via QMP, and saving
/// `device.state` with `x-ignore-shared`.
// [spec:ars:req:windows-kvm.snapshot]
#[allow(clippy::too_many_arguments)]
pub fn warm_snapshot(
    config: &Config,
    slot_name: &str,
    slot_index: u32,
    image: &Version,
    cpus: u32,
    memory_mib: u64,
    mac: &str,
) -> Result<PathBuf> {
    let qver = qemu_version(&config.windows_kvm.qemu)?;
    let key = snapshot_key(&SnapshotKeyInput {
        image_digest: image.meta.image.clone(),
        cpus,
        memory_mib,
        mac: mac.to_string(),
        arsonist_version: env!("CARGO_PKG_VERSION").into(),
        qemu_version: qver.clone(),
    });
    let final_dir = snapshot_dir(config, slot_name, &key);
    if final_dir.join(META_FILE).is_file() {
        return Ok(final_dir);
    }

    let parent = final_dir.parent().context("snapshot parent dir")?;
    fs::create_dir_all(parent)?;
    let staging = parent.join(format!("{key}.partial"));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;

    let snap_disk = staging.join(DISK_FILE);
    let (base_disk, base_fmt) = win_images::kvm_base_disk(&image.dir).with_context(|| {
        format!(
            "image {} has no base VM disk for snapshot warming",
            image.dir.display()
        )
    })?;
    win_images::create_qcow2_overlay(
        &config.windows_kvm.qemu_img,
        &base_disk,
        base_fmt,
        &snap_disk,
    )?;

    let (ovmf_code, default_vars) = resolve_ovmf_pair(
        config.windows_kvm.ovmf_code.as_deref(),
        config.windows_kvm.ovmf_vars.as_deref(),
    )?;
    let vars_template = win_images::kvm_ovmf_vars(&image.dir).unwrap_or(default_vars);
    let ovmf_vars = copy_ovmf_vars(&vars_template, &staging)?;

    let mem_path = staging.join(MEM_FILE);
    let mem_bytes = memory_mib
        .checked_mul(1024 * 1024)
        .context("snapshot memory size overflow")?;
    let mem_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&mem_path)?;
    mem_file.set_len(mem_bytes)?;
    drop(mem_file);

    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let uid = config.uid_base + slot_index;
    let vsock_cid = vsock::slot_vsock_cid(slot_index)?;
    let swtpm_dir = win_meta.enable_vtpm.then(|| staging.join(SWTPM_DIR));

    let qemu_cfg = QemuConfig {
        qemu_bin: config.windows_kvm.qemu.clone(),
        swtpm_bin: config.windows_kvm.swtpm.clone(),
        boot_dir: staging.clone(),
        qmp_socket: staging.join("qmp.sock"),
        vcpus: cpus,
        memory_mib,
        uid,
        gid: uid,
        boot_disk: snap_disk,
        ovmf_code,
        ovmf_vars,
        secure_boot: win_meta.secure_boot_template.is_some(),
        enable_vtpm: win_meta.enable_vtpm,
        swtpm_state_dir: swtpm_dir,
        enable_ui: win_meta.enable_ui,
        vsock_cid,
        tap: None,
        extra_disks: Vec::new(),
        memory_backing: Some(MemoryBacking {
            path: mem_path,
            share: true,
        }),
        incoming_defer: false,
        serial_log: Some(staging.join("serial.log")),
    };

    let settle = Duration::from_secs(config.windows_kvm.snapshot_settle_secs);
    let capture = capture_warming_vm(&qemu_cfg, &staging, settle);
    if let Err(err) = capture {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    let _ = fs::remove_file(staging.join("qmp.sock"));
    let _ = fs::remove_file(staging.join("swtpm.sock"));
    let meta = SnapshotMeta {
        key: key.clone(),
        slot: slot_name.to_string(),
        image: image.meta.image.clone(),
        cpus,
        memory_mib,
        mac: mac.to_string(),
        arsonist_version: env!("CARGO_PKG_VERSION").into(),
        qemu_version: qver,
        enable_vtpm: win_meta.enable_vtpm,
        secure_boot: win_meta.secure_boot_template.is_some(),
        ready: true,
    };
    fs::write(staging.join(META_FILE), serde_json::to_vec_pretty(&meta)?)?;
    #[cfg(unix)]
    make_snapshot_world_readable(&staging)?;
    let _ = fs::remove_dir_all(&final_dir);
    fs::rename(&staging, &final_dir)?;
    info!("{slot_name}: warmed windows-kvm snapshot {key}");
    Ok(final_dir)
}

#[cfg(unix)]
pub(crate) fn make_snapshot_world_readable(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            make_snapshot_world_readable(&p)?;
        } else {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn snapshot_settle_remaining(elapsed: Duration, settle: Duration) -> Option<Duration> {
    settle.checked_sub(elapsed).filter(|d| !d.is_zero())
}

#[cfg(target_os = "linux")]
fn capture_warming_vm(qemu_cfg: &QemuConfig, staging: &Path, settle: Duration) -> Result<()> {
    use std::io::{Read, Write};
    use std::time::Instant;

    use crate::windows::protocol::ToGuest;

    let boot_started = Instant::now();
    let mut inst = QemuInstance::spawn(qemu_cfg)?;
    let mut qmp = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(10))?;

    let mut stream = vsock::VsockStream::connect_retry(
        qemu_cfg.vsock_cid,
        vsock::CONTROL_PORT,
        Duration::from_secs(180),
    )?;
    if let Some(remaining) = snapshot_settle_remaining(boot_started.elapsed(), settle) {
        info!(
            "waiting {}s for Windows post-boot background activity to settle before snapshot",
            remaining.as_secs()
        );
        std::thread::sleep(remaining);
    }
    writeln!(stream, "{}", serde_json::to_string(&ToGuest::Snapshot)?)?;
    stream.flush()?;
    let mut eof_buf = [0u8; 64];
    let _ = stream.read(&mut eof_buf);
    drop(stream);

    qmp.stop()?;
    qmp.set_ignore_shared()?;
    qmp.migrate_to_file(&staging.join(DEVICE_STATE_FILE), Duration::from_secs(60))?;
    qmp.quit()?;
    inst.kill();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn capture_warming_vm(_qemu_cfg: &QemuConfig, _staging: &Path, _settle: Duration) -> Result<()> {
    anyhow::bail!("windows-kvm snapshot warming requires Linux x86_64")
}

/// List all `windows-kvm` snapshots under `<state_dir>/snapshots/`.
// [spec:ars:req:windows-kvm.snapshot]
pub fn list_all(config: &Config) -> Result<Vec<SnapshotSummary>> {
    let root = snapshots_root(config);
    let Ok(slots) = fs::read_dir(&root) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for slot_entry in slots.flatten() {
        if !slot_entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let slot = slot_entry.file_name().to_string_lossy().into_owned();
        let Ok(keys) = fs::read_dir(slot_entry.path()) else {
            continue;
        };
        for key_entry in keys.flatten() {
            if !key_entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let key = key_entry.file_name().to_string_lossy().into_owned();
            if key.ends_with(".partial") {
                continue;
            }
            let dir = key_entry.path();
            let ready = fs::read(dir.join(META_FILE))
                .ok()
                .and_then(|b| serde_json::from_slice::<SnapshotMeta>(&b).ok())
                .is_some_and(|m| m.ready);
            let state_bytes = dir_bytes(&dir);
            out.push(SnapshotSummary {
                slot: slot.clone(),
                key,
                state_bytes,
                ready,
            });
        }
    }
    out.sort_by(|a, b| a.slot.cmp(&b.slot).then_with(|| a.key.cmp(&b.key)));
    Ok(out)
}

fn dir_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| {
            let p = e.path();
            if e.file_type().is_ok_and(|ft| ft.is_dir()) {
                dir_bytes(&p)
            } else {
                fs::metadata(&p).map_or(0, |m| m.len())
            }
        })
        .sum()
}

/// Pre-warm snapshots for all configured `windows-kvm` slots (optionally
/// filtered to one image reference).
pub fn warm_all(config: &Config, filter_image: Option<&str>) -> Result<usize> {
    let mut warmed = 0usize;
    for slot in &config.slots {
        let pool = config.pool(slot);
        if let Some(target) = filter_image
            && pool.image != target
        {
            continue;
        }
        let Some(image) =
            images::current_image(config, &pool.image, crate::registry::Platform::WindowsAmd64)?
        else {
            continue;
        };
        if win_images::kvm_base_disk(&image.dir).is_none() {
            continue;
        }
        let addr = config.network.subnet.slot(slot.index)?;
        warm_snapshot(
            config,
            &slot.name,
            slot.index,
            &image,
            pool.vcpus(),
            pool.memory_mib(),
            &addr.guest_mac,
        )?;
        warmed += 1;
    }
    Ok(warmed)
}

/// Remove incomplete `.partial` directories and snapshots whose keys no longer
/// match any currently configured slot/image/QEMU combination.
// [spec:ars:req:windows-kvm.snapshot]
pub fn prune_all(config: &Config) -> Result<usize> {
    let root = snapshots_root(config);
    if !root.is_dir() {
        return Ok(0);
    }
    let qver = qemu_version(&config.windows_kvm.qemu).unwrap_or_default();
    let mut keep = std::collections::HashSet::new();
    for slot in &config.slots {
        let pool = config.pool(slot);
        if let Ok(Some(image)) =
            images::current_image(config, &pool.image, crate::registry::Platform::WindowsAmd64)
            && let Ok(addr) = config.network.subnet.slot(slot.index)
        {
            let key = snapshot_key(&SnapshotKeyInput {
                image_digest: image.meta.image,
                cpus: pool.vcpus(),
                memory_mib: pool.memory_mib(),
                mac: addr.guest_mac,
                arsonist_version: env!("CARGO_PKG_VERSION").into(),
                qemu_version: qver.clone(),
            });
            keep.insert((slot.name.clone(), key));
        }
    }

    let mut removed = 0usize;
    for slot_entry in fs::read_dir(&root)?.flatten() {
        if !slot_entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let slot = slot_entry.file_name().to_string_lossy().into_owned();
        for key_entry in fs::read_dir(slot_entry.path())?.flatten() {
            let key = key_entry.file_name().to_string_lossy().into_owned();
            if key.ends_with(".partial") || !keep.contains(&(slot.clone(), key)) {
                let _ = fs::remove_dir_all(key_entry.path());
                removed += 1;
            }
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_input() -> SnapshotKeyInput {
        SnapshotKeyInput {
            image_digest: "ghcr.io/example/win2025@sha256:abc".into(),
            cpus: 4,
            memory_mib: 4096,
            mac: "02:61:72:00:00:01".into(),
            arsonist_version: "0.1.0".into(),
            qemu_version: "QEMU emulator version 10.0.13".into(),
        }
    }

    // [spec:ars:req:windows-kvm.snapshot/test]
    #[test]
    fn snapshot_key_changes_with_every_input_field() {
        let base = key_input();
        let k0 = snapshot_key(&base);
        assert_eq!(k0.len(), 24);
        assert_eq!(k0, snapshot_key(&base));

        let mut c = base.clone();
        c.image_digest = "ghcr.io/example/win2025@sha256:def".into();
        assert_ne!(k0, snapshot_key(&c));

        let mut c = base.clone();
        c.cpus = 2;
        assert_ne!(k0, snapshot_key(&c));

        let mut c = base.clone();
        c.memory_mib = 2048;
        assert_ne!(k0, snapshot_key(&c));

        let mut c = base.clone();
        c.mac = "02:61:72:00:00:02".into();
        assert_ne!(k0, snapshot_key(&c));

        let mut c = base.clone();
        c.arsonist_version = "0.2.0".into();
        assert_ne!(k0, snapshot_key(&c));

        let mut c = base;
        c.qemu_version = "QEMU emulator version 10.1.0".into();
        assert_ne!(k0, snapshot_key(&c));
    }

    // [spec:ars:req:windows-kvm.snapshot/test]
    #[test]
    fn prepare_restore_maps_private_ram_and_discards_corrupt() {
        let qemu_img = Path::new("/usr/bin/qemu-img");
        if !qemu_img.is_file() {
            return;
        }
        let root = std::env::temp_dir().join(format!("arsonist-kvm-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap = root.join("snapshots/win-1/deadbeef");
        fs::create_dir_all(snap.join(SWTPM_DIR)).unwrap();

        let status = std::process::Command::new(qemu_img)
            .args(["create", "-f", "qcow2"])
            .arg(snap.join(DISK_FILE))
            .arg("4M")
            .status()
            .unwrap();
        assert!(status.success());
        fs::write(snap.join(MEM_FILE), vec![0u8; 4096]).unwrap();
        fs::write(snap.join(DEVICE_STATE_FILE), b"state").unwrap();
        fs::write(snap.join(OVMF_VARS_FILE), b"vars").unwrap();
        fs::write(snap.join(SWTPM_DIR).join("tpm2-00.permall"), b"tpm").unwrap();

        let meta = SnapshotMeta {
            key: "deadbeef".into(),
            slot: "win-1".into(),
            image: "img@sha256:abc".into(),
            cpus: 4,
            memory_mib: 4096,
            mac: "02:61:72:00:00:01".into(),
            arsonist_version: "0.1.0".into(),
            qemu_version: "10.0.13".into(),
            enable_vtpm: true,
            secure_boot: true,
            ready: true,
        };
        fs::write(snap.join(META_FILE), serde_json::to_vec(&meta).unwrap()).unwrap();

        let boot_dir = root.join("boot");
        let restored = prepare_restore(&snap, "deadbeef", &boot_dir, qemu_img)
            .unwrap()
            .expect("valid snapshot restores");
        assert!(restored.boot_disk.is_file());
        assert!(restored.ovmf_vars.is_file());
        assert!(
            restored
                .swtpm_state_dir
                .as_ref()
                .unwrap()
                .join("tpm2-00.permall")
                .is_file()
        );

        let mut qcfg = QemuConfig {
            qemu_bin: PathBuf::from("/usr/bin/qemu-system-x86_64"),
            swtpm_bin: PathBuf::from("/usr/bin/swtpm"),
            boot_dir: boot_dir.clone(),
            qmp_socket: boot_dir.join("qmp.sock"),
            vcpus: 4,
            memory_mib: 4096,
            uid: 900_000,
            gid: 900_000,
            boot_disk: PathBuf::from("/unused"),
            ovmf_code: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
            ovmf_vars: PathBuf::from("/unused"),
            secure_boot: true,
            enable_vtpm: true,
            swtpm_state_dir: None,
            enable_ui: false,
            vsock_cid: 3,
            tap: None,
            extra_disks: vec![crate::windows_kvm::vm::ScsiDisk {
                node_name: "c".into(),
                dev_id: "c0".into(),
                path: PathBuf::from("/tmp/cache.img"),
                format: "raw".into(),
                read_only: false,
                lun: 1,
            }],
            memory_backing: None,
            incoming_defer: false,
            serial_log: None,
        };
        apply_restore_to_qemu(&mut qcfg, &restored);
        assert!(qcfg.incoming_defer);
        assert!(qcfg.extra_disks.is_empty());
        assert_eq!(
            qcfg.memory_backing,
            Some(MemoryBacking {
                path: snap.join(MEM_FILE),
                share: false,
            })
        );

        // Key mismatch discards stale snapshot and returns None (cold boot fallback).
        let mismatch = prepare_restore(&snap, "wrongkey", &root.join("boot2"), qemu_img).unwrap();
        assert!(mismatch.is_none());
        assert!(!snap.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_settle_remaining_accounts_for_boot_time() {
        assert_eq!(
            snapshot_settle_remaining(Duration::from_secs(25), Duration::from_secs(90)),
            Some(Duration::from_secs(65))
        );
        assert_eq!(
            snapshot_settle_remaining(Duration::from_secs(90), Duration::from_secs(90)),
            None
        );
        assert_eq!(
            snapshot_settle_remaining(Duration::from_secs(120), Duration::from_secs(90)),
            None
        );
        assert_eq!(
            snapshot_settle_remaining(Duration::from_secs(0), Duration::from_secs(0)),
            None
        );
    }
}
