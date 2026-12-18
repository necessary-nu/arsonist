//! Host-local warm `VZVirtualMachine` snapshots for fast macOS VM starts.
//!
//! Snapshots live under `<container>/Data/snapshots/<key>/` (owned by the slot
//! user inside Crabapple's App Sandbox container) and are keyed by image
//! digest, vCPU count, memory size, MAC address, DNS servers, Arsonist version,
//! and host macOS build.

use std::{
    fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use sha2::{Digest, Sha256};

use super::{
    STARTUP, STOP, SlotUser, inheritable_fds_above, link, protocol::ToGuest, remove, terminate,
};
use crate::{cmd::Cmd, config::Config, images, info, net::SlotAddress, warn};

const SNAPSHOTS_DIR: &str = "snapshots";
const STATE_FILE: &str = "state.vzvmsave";
const READY_FILE: &str = "ready";
/// Bump whenever Crabapple's virtual hardware topology changes so incompatible
/// `.vzvmsave` files are not reused.
const HARDWARE_SCHEMA: &str = "v2-virtio-rng";
const SAVE_TIMEOUT: Duration = Duration::from_secs(90);

// [spec:ars:req:crabapple.snapshot]
#[derive(Debug, Clone)]
pub(super) struct Snapshot {
    pub(super) key: String,
    pub(super) disk: PathBuf,
    pub(super) nvram: PathBuf,
    pub(super) state: PathBuf,
    pub(super) machine_id: String,
}

pub(super) fn host_os_build() -> &'static str {
    static BUILD: OnceLock<String> = OnceLock::new();
    BUILD.get_or_init(|| {
        Cmd::new("/usr/bin/sw_vers")
            .arg("-buildVersion")
            .run()
            .map(|out| out.stdout.trim().to_owned())
            .unwrap_or_else(|_| "unknown".into())
    })
}

// [spec:ars:req:crabapple.snapshot]
pub(super) fn snapshot_key(
    image: &str,
    cpus: u32,
    memory_mib: u64,
    mac_address: &str,
    dns: &[Ipv4Addr],
    os_build: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HARDWARE_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(image.as_bytes());
    hasher.update(b"\0");
    hasher.update(cpus.to_be_bytes());
    hasher.update(memory_mib.to_be_bytes());
    hasher.update(mac_address.as_bytes());
    hasher.update(b"\0");
    for server in dns {
        hasher.update(server.octets());
    }
    hasher.update(b"\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(os_build.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(24);
    for byte in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn snapshot_dir(data: &Path, key: &str) -> PathBuf {
    data.join(SNAPSHOTS_DIR).join(key)
}

// [spec:ars:req:crabapple.snapshot]
pub(super) fn load_ready(data: &Path, key: &str) -> Result<Option<Snapshot>> {
    let dir = snapshot_dir(data, key);
    if !dir.join(READY_FILE).is_file() {
        return Ok(None);
    }
    let disk = dir.join("disk.img");
    let nvram = dir.join("nvram.bin");
    let state = dir.join(STATE_FILE);
    let id_path = crabapple::machine_id_path(&state);
    if !(disk.is_file() && nvram.is_file() && state.is_file() && id_path.is_file()) {
        return Ok(None);
    }
    let machine_id = fs::read_to_string(&id_path)?.trim().to_owned();
    if machine_id.is_empty() {
        return Ok(None);
    }
    Ok(Some(Snapshot {
        key: key.to_owned(),
        disk,
        nvram,
        state,
        machine_id,
    }))
}

// [spec:ars:req:crabapple.snapshot]
pub(super) fn invalidate(data: &Path, key: &str) {
    let dir = snapshot_dir(data, key);
    if dir.exists() {
        warn!("discarding macOS warm snapshot {key}");
        let _ = remove(&dir);
    }
}

pub(super) struct SnapshotSpec<'a> {
    pub(super) config: &'a Config,
    pub(super) user: &'a SlotUser,
    pub(super) data: &'a Path,
    pub(super) image: &'a images::Version,
    pub(super) hardware_model: &'a str,
    pub(super) address: &'a SlotAddress,
    pub(super) dns: &'a [Ipv4Addr],
    pub(super) cpus: u32,
    pub(super) memory_mib: u64,
}

/// Return a ready warm snapshot, warming one on the first boot if absent.
/// Returns `None` if save/restore is unavailable so callers fall back to a
/// cold boot cleanly.
// [spec:ars:req:crabapple.snapshot]
pub(super) fn ensure(spec: &SnapshotSpec<'_>) -> Option<Snapshot> {
    let key = snapshot_key(
        &spec.image.meta.image,
        spec.cpus,
        spec.memory_mib,
        &spec.address.guest_mac,
        spec.dns,
        host_os_build(),
    );
    match load_ready(spec.data, &key) {
        Ok(Some(snap)) => return Some(snap),
        Ok(None) => {}
        Err(e) => {
            warn!("failed to inspect snapshot {key}: {e:#}");
            invalidate(spec.data, &key);
        }
    }
    match warm(spec, &key) {
        Ok(snap) => Some(snap),
        Err(e) => {
            warn!("warm macOS snapshot unavailable ({e:#}); falling back to cold boot");
            None
        }
    }
}

fn warm(spec: &SnapshotSpec<'_>, key: &str) -> Result<Snapshot> {
    let started = Instant::now();
    let root = spec.data.join(SNAPSHOTS_DIR);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)?;
    spec.user.own(&root)?;

    let staging = root.join(format!("{key}.staging.{}", std::process::id()));
    remove(&staging)?;
    fs::DirBuilder::new().mode(0o700).create(&staging)?;

    let result = warm_in_staging(spec, &staging, key);
    if result.is_err() {
        let _ = remove(&staging);
        return result;
    }

    let final_dir = snapshot_dir(spec.data, key);
    remove(&final_dir)?;
    fs::rename(&staging, &final_dir)
        .with_context(|| format!("publishing snapshot {}", final_dir.display()))?;
    prune_other_snapshots(&root, key);

    let snap = load_ready(spec.data, key)?.context("published snapshot is incomplete")?;
    info!(
        "warmed macOS snapshot {key} in {:.1}s",
        started.elapsed().as_secs_f64()
    );
    Ok(snap)
}

fn warm_in_staging(spec: &SnapshotSpec<'_>, staging: &Path, key: &str) -> Result<Snapshot> {
    let disk = staging.join("disk.img");
    let nvram = staging.join("nvram.bin");
    let state = staging.join(STATE_FILE);
    for (from, to) in [("disk.img", &disk), ("nvram.bin", &nvram)] {
        fs::copy(spec.image.dir.join(from), to)
            .with_context(|| format!("cloning {}", spec.image.dir.join(from).display()))?;
        fs::set_permissions(to, fs::Permissions::from_mode(0o600))?;
    }

    let vm = crabapple::Config::Macos(crabapple::MacosConfig {
        cpus: spec.cpus.try_into()?,
        memory_mib: spec.memory_mib,
        hardware_model: spec.hardware_model.to_owned(),
        mac_address: spec.address.guest_mac.clone(),
        disk: disk.clone(),
        nvram: nvram.clone(),
        cache: None,
        volumes: vec![],
        machine_id: None,
        save_state: Some(state.clone()),
        restore_state: None,
    });
    let vm_json = staging.join(crabapple::CONFIG_FILE);
    fs::write(&vm_json, serde_json::to_vec_pretty(&vm)?)?;
    for path in [staging, &disk, &nvram, &vm_json] {
        spec.user.own(path)?;
    }

    // Permit only DNS to the advertised resolvers during warming so macOS boot
    // never stalls on blackholed port-53 lookups, while dropping all other egress.
    let uplink = if spec.dns.is_empty() {
        None
    } else {
        let mut u = super::network::Uplink::new(&spec.config.network)?;
        u.set_allowlist(vec![], spec.dns);
        Some(u)
    };
    let (mut link, worker) =
        link::Link::new(spec.address.clone(), uplink, spec.dns.to_vec(), None)?;
    let mut cmd = spec.user.command(&spec.config.crabapple.executable);
    let fd = worker.as_raw_fd();
    let extra = inheritable_fds_above(crabapple::NETWORK_FD);
    // SAFETY: dup2 and fcntl are async-signal-safe and `extra` is allocated before fork.
    unsafe {
        cmd.pre_exec(move || {
            let moved = if fd == crabapple::NETWORK_FD {
                libc::fcntl(fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, crabapple::NETWORK_FD)
            };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            for &other in &extra {
                libc::fcntl(other, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    cmd.arg(&vm_json);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("starting {}", spec.config.crabapple.executable.display()))?;
    drop(worker);

    info!(
        "warming macOS snapshot {key} from {}",
        spec.image.meta.image
    );
    let probe = serde_json::to_vec(&ToGuest::Snapshot)?;
    let mut outgoing = probe;
    outgoing.push(b'\n');

    let probe_result = (|| -> Result<()> {
        let deadline = Instant::now() + STARTUP;
        let mut control = None;
        let mut buf = [0u8; 64];
        loop {
            if let Some(status) = child.try_wait()? {
                bail!("Crabapple exited {status} before snapshot probe completed");
            }
            ensure!(
                Instant::now() < deadline,
                "guest did not become ready for snapshot within {}s",
                STARTUP.as_secs()
            );
            let mut moved = false;
            for _ in 0..16 {
                if !link.poll()? {
                    break;
                }
                moved = true;
            }
            if control.is_none() {
                control = link.take_control();
                if control.is_some() {
                    info!("snapshot {key}: guest ready, sending snapshot probe");
                }
            }
            if let Some(stream) = control.as_mut() {
                while !outgoing.is_empty() {
                    match stream.write(&outgoing) {
                        Ok(n) => drop(outgoing.drain(..n)),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e).context("writing snapshot probe"),
                    }
                }
                if outgoing.is_empty() {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e).context("awaiting snapshot probe close"),
                    }
                }
            }
            if !moved {
                thread::sleep(Duration::from_millis(5));
            }
        }
        // Pump FIN-ACK and give the guest's sync() a moment before pausing.
        let settle = Instant::now() + Duration::from_millis(100);
        while Instant::now() < settle {
            let _ = link.poll();
            thread::sleep(Duration::from_millis(5));
        }
        kill(Pid::from_raw(child.id() as i32), Signal::SIGUSR1)
            .context("signalling Crabapple to save snapshot")?;

        let save_deadline = Instant::now() + SAVE_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "Crabapple snapshot save exited {status}");
                return Ok(());
            }
            if Instant::now() >= save_deadline {
                bail!(
                    "Crabapple did not finish saving snapshot within {}s",
                    SAVE_TIMEOUT.as_secs()
                );
            }
            thread::sleep(Duration::from_millis(25));
        }
    })();

    if let Err(err) = probe_result {
        let _ = terminate(&mut child);
        let kill_at = Instant::now() + STOP;
        while child.try_wait().ok().flatten().is_none() {
            if Instant::now() >= kill_at {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        return Err(err);
    }

    let id_path = crabapple::machine_id_path(&state);
    ensure!(state.is_file(), "snapshot state file was not written");
    let machine_id = fs::read_to_string(&id_path)
        .context("reading saved machine_id")?
        .trim()
        .to_owned();
    ensure!(!machine_id.is_empty(), "saved machine_id was empty");
    let _ = fs::remove_file(&vm_json);
    fs::write(staging.join(READY_FILE), b"ok\n")?;
    spec.user.own(&staging.join(READY_FILE))?;

    Ok(Snapshot {
        key: key.to_owned(),
        disk,
        nvram,
        state,
        machine_id,
    })
}

fn prune_other_snapshots(root: &Path, keep_key: &str) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == keep_key || name_str.contains(".staging.") {
            continue;
        }
        let _ = remove(&entry.path());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SnapshotInfo {
    pub slot: String,
    pub key: String,
    pub state_bytes: u64,
    pub ready: bool,
}

fn slot_containers(config: &Config) -> Vec<(String, PathBuf)> {
    let mut targets: Vec<(String, u32)> = config
        .slots
        .iter()
        .map(|s| (s.name.clone(), config.slot_uid(s)))
        .collect();
    if let Some(sb) = &config.sandbox {
        let base_idx = config.slots.len() as u32;
        for offset in 0..sb.max_concurrent {
            let index = base_idx + offset;
            let name = format!("sandbox-{}", offset + 1);
            targets.push((name, config.uid_base + index));
        }
    }
    let mut seen_dirs = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (name, uid) in targets {
        let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) else {
            continue;
        };
        let data = user
            .dir
            .join("Library/Containers")
            .join(crabapple::BUNDLE_ID)
            .join("Data");
        if seen_dirs.insert(data.clone()) {
            out.push((name, data));
        }
    }
    out
}

fn list_in_dir(slot: &str, data: &Path) -> Result<Vec<SnapshotInfo>> {
    let root = data.join(SNAPSHOTS_DIR);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e).with_context(|| format!("reading {}", root.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let key = entry.file_name().to_string_lossy().into_owned();
        if key.contains(".staging.") {
            continue;
        }
        let state_bytes = fs::metadata(path.join(STATE_FILE))
            .map(|m| m.len())
            .unwrap_or(0);
        let ready = path.join(READY_FILE).is_file();
        out.push(SnapshotInfo {
            slot: slot.to_owned(),
            key,
            state_bytes,
            ready,
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

fn prune_in_dir(data: &Path) -> Result<usize> {
    let root = data.join(SNAPSHOTS_DIR);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).with_context(|| format!("reading {}", root.display())),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            remove(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Inspect cached macOS warm snapshots across all configured slot containers.
// [spec:ars:req:crabapple.snapshot]
pub fn list_all(config: &Config) -> Result<Vec<SnapshotInfo>> {
    let mut out = Vec::new();
    for (slot, data) in slot_containers(config) {
        out.extend(list_in_dir(&slot, &data)?);
    }
    Ok(out)
}

/// Remove all cached macOS warm snapshots across configured slot containers.
// [spec:ars:req:crabapple.snapshot]
pub fn prune_all(config: &Config) -> Result<usize> {
    let mut removed = 0usize;
    for (_slot, data) in slot_containers(config) {
        removed += prune_in_dir(&data)?;
    }
    Ok(removed)
}

/// Pre-warm macOS snapshots for configured static slots, or for one sandbox
/// image when `image_override` is provided.
// [spec:ars:req:crabapple.snapshot]
pub fn warm_all(config: &Config, image_override: Option<&str>) -> Result<usize> {
    let uplink = super::network::Uplink::new(&config.network)?;
    let dns = uplink.resolvers(&config.network.dns)?;
    let mut warmed = 0usize;
    if let Some(image_ref) = image_override {
        let sb = config
            .sandbox
            .as_ref()
            .context("warming a standalone image requires a [sandbox] table in config")?;
        let image =
            images::current_image(config, image_ref, crate::registry::Platform::MacosArm64)?
                .with_context(|| format!("image {image_ref:?} is not pulled yet"))?;
        let macos = image
            .meta
            .macos
            .as_ref()
            .with_context(|| format!("{} is not a macOS image", image.meta.image))?;
        let base_idx = config.slots.len() as u32;
        for offset in 0..sb.max_concurrent {
            let index = base_idx + offset;
            let name = format!("sandbox-{}", offset + 1);
            let uid = config.uid_base + index;
            let user = SlotUser::for_uid(uid, &name)?;
            let data = user.container(&config.crabapple.executable)?;
            let address = config.network.subnet.slot(index)?;
            let snap = ensure(&SnapshotSpec {
                config,
                user: &user,
                data: &data,
                image: &image,
                hardware_model: &macos.hardware_model,
                address: &address,
                dns: &dns,
                cpus: sb.vcpus(),
                memory_mib: sb.memory_mib(),
            });
            ensure!(snap.is_some(), "failed to warm snapshot for {name}");
            warmed += 1;
        }
        return Ok(warmed);
    }

    for slot in &config.slots {
        let pool = config.pool(slot);
        let Some(image) =
            images::current_image(config, &pool.image, crate::registry::Platform::MacosArm64)?
        else {
            warn!(
                "{}: image {} not converted yet; skipping",
                slot.name, pool.image
            );
            continue;
        };
        let macos = image
            .meta
            .macos
            .as_ref()
            .with_context(|| format!("{} is not a macOS image", image.meta.image))?;
        let user = SlotUser::for_uid(config.slot_uid(slot), &slot.name)?;
        let data = user.container(&config.crabapple.executable)?;
        let address = config.network.subnet.slot(slot.index)?;
        let snap = ensure(&SnapshotSpec {
            config,
            user: &user,
            data: &data,
            image: &image,
            hardware_model: &macos.hardware_model,
            address: &address,
            dns: &dns,
            cpus: pool.vcpus(),
            memory_mib: pool.memory_mib(),
        });
        ensure!(snap.is_some(), "failed to warm snapshot for {}", slot.name);
        warmed += 1;
    }
    Ok(warmed)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    // [spec:ars:req:crabapple.snapshot/test]
    #[test]
    fn snapshot_keys_store_and_invalidation_work() {
        let dns = [Ipv4Addr::new(1, 1, 1, 1)];
        let k1 = snapshot_key("img@sha256:1", 4, 8192, "06:00:ac:1e:00:02", &dns, "25A1");
        assert_eq!(k1.len(), 24);
        assert_ne!(
            k1,
            snapshot_key("img@sha256:2", 4, 8192, "06:00:ac:1e:00:02", &dns, "25A1")
        );
        assert_ne!(
            k1,
            snapshot_key("img@sha256:1", 8, 8192, "06:00:ac:1e:00:02", &dns, "25A1")
        );
        assert_ne!(
            k1,
            snapshot_key("img@sha256:1", 4, 8192, "06:00:ac:1e:00:02", &[], "25A1")
        );
        assert_ne!(
            k1,
            snapshot_key("img@sha256:1", 4, 8192, "06:00:ac:1e:00:02", &dns, "25A2")
        );

        let dir = nix::unistd::mkdtemp("/tmp/arsonist-snap-XXXXXX").unwrap();
        assert!(load_ready(&dir, &k1).unwrap().is_none());

        let snap_dir = snapshot_dir(&dir, &k1);
        fs::create_dir_all(&snap_dir).unwrap();
        fs::write(snap_dir.join("disk.img"), b"d").unwrap();
        fs::write(snap_dir.join("nvram.bin"), b"n").unwrap();
        let state = snap_dir.join(STATE_FILE);
        fs::write(&state, b"s").unwrap();
        fs::write(crabapple::machine_id_path(&state), b"AQID\n").unwrap();
        assert!(load_ready(&dir, &k1).unwrap().is_none());

        fs::write(snap_dir.join(READY_FILE), b"ok\n").unwrap();
        let loaded = load_ready(&dir, &k1).unwrap().unwrap();
        assert_eq!(loaded.machine_id, "AQID");
        assert_eq!(loaded.state, state);

        let listed = list_in_dir("macos-1", &dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].ready);
        assert_eq!(listed[0].state_bytes, 1);
        assert_eq!(prune_in_dir(&dir).unwrap(), 1);
        assert!(list_in_dir("macos-1", &dir).unwrap().is_empty());

        invalidate(&dir, &k1);
        assert!(load_ready(&dir, &k1).unwrap().is_none());

        let mut probe = Cursor::new(b"\"snapshot\"\n".as_slice());
        assert!(
            super::super::guest::receive_or_snapshot(&mut probe, &dir)
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
