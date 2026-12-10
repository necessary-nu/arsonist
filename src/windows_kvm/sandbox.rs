//! On-demand ephemeral sandbox execution for `backend = "windows-kvm"`:
//! Linux Unix-socket `arsonist serve`, `flock`-locked NTFS volumes hot-attached
//! via QMP `virtio-scsi`, `AF_VSOCK` framed stdio (`1023`), and scoped bridges
//! (`1024 + i`).

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
#[cfg(any(target_os = "linux", test))]
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use anyhow::{Context, Result};

use crate::config::Config;
use crate::host::resolve_ovmf_pair;
use crate::images::{self, Version, windows as win_images};
use crate::net::SlotAddress;
use crate::protocol::VmInfo;
use crate::sandbox::io::GuestEndpoint;
#[cfg(target_os = "linux")]
use crate::sandbox::io::{MAX_FRAME, StdioFrame, read_frame, write_frame};
use crate::sandbox::network::ResolvedNetwork;
use crate::sandbox::runtime::{CancelToken, RunIo, RunOutcome, SlotLease, ValidatedRun};
#[cfg(target_os = "linux")]
use crate::sandbox::runtime::{StdinInput, StopAction, StopController};
use crate::sandbox::volumes::{GuestVolume, VolumeLease};
use crate::windows::protocol::{Job, fresh_entropy_seed};
#[cfg(target_os = "linux")]
use crate::windows::runtime::HostEvent;
use crate::windows::runtime::pack_files_tar;
#[cfg(target_os = "linux")]
use crate::windows::sandbox::run_exit_code;
use crate::windows_kvm::{
    runtime::{NetworkPlan, copy_ovmf_vars, now_utc_unix_secs},
    snapshot::{self, PreparedRestore, SnapshotKeyInput},
    uvm,
    vm::{QemuConfig, ScsiDisk, qemu_version},
    vsock,
};

#[cfg(target_os = "linux")]
const BOOT_WAIT_TIMEOUT: Duration = Duration::from_secs(180);

/// Pure launch + hot-attach plan for one `windows-kvm` on-demand sandbox run.
// [spec:ars:req:windows-kvm.sandbox]
pub struct KvmSandboxPlan {
    pub boot_dir: PathBuf,
    pub slot_addr: SlotAddress,
    pub network: NetworkPlan,
    pub qemu_cfg: QemuConfig,
    pub hot_attach_volumes: Vec<ScsiDisk>,
    pub job: Job,
}

fn network_plan_from_resolved(
    resolved: &ResolvedNetwork,
    slot_addr: &SlotAddress,
    dns: &[std::net::Ipv4Addr],
) -> NetworkPlan {
    match resolved {
        ResolvedNetwork::None => NetworkPlan::None,
        ResolvedNetwork::Egress => NetworkPlan::Egress {
            tap: slot_addr.tap.clone(),
            mac: slot_addr.guest_mac.clone(),
        },
        ResolvedNetwork::Allowlist(allowed) => NetworkPlan::Allowlist {
            tap: slot_addr.tap.clone(),
            mac: slot_addr.guest_mac.clone(),
            allowed: allowed.clone(),
            dns: dns.to_vec(),
        },
    }
}

/// Build the validated QEMU, QMP hot-attach volume, network, and `Job` plan for
/// one on-demand `windows-kvm` sandbox run.
// [spec:ars:req:windows-kvm.sandbox]
#[allow(clippy::too_many_arguments)]
pub fn plan_kvm_sandbox(
    config: &Config,
    slot: &SlotLease,
    image: &Version,
    validated: &ValidatedRun,
    volumes: &[(PathBuf, String, String)],
    boot_dir: &Path,
    ovmf_code: PathBuf,
    ovmf_vars: PathBuf,
    overlay: PathBuf,
    files_tar_len: u64,
) -> Result<KvmSandboxPlan> {
    let slot_addr = config.network.subnet.slot(slot.index)?;
    let dns = if config.network.dns.is_empty() {
        crate::net::host_resolvers().unwrap_or_default()
    } else {
        config.network.dns.clone()
    };
    let network = network_plan_from_resolved(&validated.network, &slot_addr, &dns);
    let uid = config.uid_base + slot.index;
    let vsock_cid = vsock::slot_vsock_cid(slot.index)?;

    let mut guest_volumes = Vec::with_capacity(volumes.len());
    let mut hot_attach_volumes = Vec::with_capacity(volumes.len());
    for (idx, (path, label, guest_path)) in volumes.iter().enumerate() {
        guest_volumes.push(GuestVolume {
            label: label.clone(),
            guest_path: guest_path.clone(),
            root: None,
        });
        hot_attach_volumes.push(ScsiDisk {
            node_name: format!("vol{idx}"),
            dev_id: format!("scsi-vol{idx}"),
            path: path.clone(),
            format: "raw".into(),
            read_only: false,
            lun: 2 + idx as u32,
        });
    }

    let command = match &validated.command {
        Some(cmd) => cmd.clone(),
        None => {
            let mut cmd = image.meta.entrypoint.clone();
            cmd.extend(image.meta.cmd.iter().cloned());
            cmd
        }
    };
    let mut env = image.meta.env.clone();
    env.extend(validated.env.iter().cloned());
    let guest_bridges: Vec<GuestEndpoint> =
        validated.bridges.iter().map(|b| b.guest.clone()).collect();

    let job = Job {
        env,
        command,
        working_dir: image.meta.working_dir.clone(),
        cache: None,
        files: files_tar_len,
        ssh_agent: false,
        stdio: validated.stdio,
        bridges: guest_bridges,
        volumes: guest_volumes,
        info: Some(VmInfo {
            slot: slot.name.clone(),
            host: crate::slot::host_name(),
            image: image.meta.image.clone(),
            kernel: "windows-kvm".into(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(fresh_entropy_seed()?),
        utc_unix_secs: Some(now_utc_unix_secs()),
    };

    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let qemu_cfg = QemuConfig {
        qemu_bin: config.windows_kvm.qemu.clone(),
        swtpm_bin: config.windows_kvm.swtpm.clone(),
        boot_dir: boot_dir.to_path_buf(),
        qmp_socket: boot_dir.join("qmp.sock"),
        vcpus: validated.vcpus,
        memory_mib: validated.memory_mib,
        uid,
        gid: uid,
        boot_disk: overlay,
        ovmf_code,
        ovmf_vars,
        secure_boot: win_meta.secure_boot_template.is_some(),
        enable_vtpm: win_meta.enable_vtpm,
        swtpm_state_dir: None,
        enable_ui: win_meta.enable_ui,
        vsock_cid,
        tap: network.tap_attach(),
        extra_disks: Vec::new(),
        memory_backing: None,
        incoming_defer: false,
        serial_log: Some(boot_dir.join("serial.log")),
    };

    Ok(KvmSandboxPlan {
        boot_dir: boot_dir.to_path_buf(),
        slot_addr,
        network,
        qemu_cfg,
        hot_attach_volumes,
        job,
    })
}

/// Execute one on-demand `windows-kvm` sandbox run from start to disposal.
// [spec:ars:req:windows-kvm.sandbox]
pub fn run(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    config.backend.check_host()?;
    let image = images::current_image(config, &validated.image)?.with_context(|| {
        format!(
            "image {} is not installed; run `arsonist images pull {}`",
            validated.image, validated.image
        )
    })?;

    let boot_dir = slot.boot_dir(config);
    let _ = fs::remove_dir_all(&boot_dir);
    fs::create_dir_all(&boot_dir)?;

    let uvm_plan = if uvm::is_container_image(&image) {
        let plan = uvm::plan_uvm_container(config, &image, &boot_dir)?;
        uvm::ensure_uvm_layer_disk(config, &plan, slot.index)?;
        uvm::prepare_sandbox_disk(config, &plan)?;
        Some(plan)
    } else {
        None
    };
    let vm_image = uvm_plan.as_ref().map(|p| &p.uvm_image).unwrap_or(&image);

    let overlay = win_images::prepare_kvm_boot_overlay(
        &config.windows_kvm.qemu_img,
        &vm_image.dir,
        &boot_dir,
    )?;
    let (ovmf_code, default_vars) = resolve_ovmf_pair(
        config.windows_kvm.ovmf_code.as_deref(),
        config.windows_kvm.ovmf_vars.as_deref(),
    )?;
    let vars_template = win_images::kvm_ovmf_vars(&vm_image.dir).unwrap_or(default_vars);
    let ovmf_vars = copy_ovmf_vars(&vars_template, &boot_dir)?;

    let mut decoded_pairs: Vec<(String, Vec<u8>)> = validated
        .files
        .iter()
        .map(|f| (f.guest_path.clone(), f.data.clone()))
        .collect();
    let vol_specs: Vec<(PathBuf, String, String)> = volumes
        .iter()
        .map(|(lease, gp)| (lease.path.clone(), lease.label.clone(), gp.clone()))
        .collect();

    let mut files_tar = pack_files_tar(&decoded_pairs)?;
    let mut plan = plan_kvm_sandbox(
        config,
        slot,
        &image,
        validated,
        &vol_specs,
        &boot_dir,
        ovmf_code,
        ovmf_vars,
        overlay,
        files_tar.len() as u64,
    )?;
    if let Some(uvm_p) = &uvm_plan {
        let (mut outer, arrowslit_cfg) = uvm::build_uvm_container_job(
            &plan.job,
            &uvm_p.layer_names,
            validated.vcpus,
            validated.memory_mib,
        )?;
        decoded_pairs.push((
            uvm::UVM_VM_JSON_PATH.to_string(),
            serde_json::to_vec_pretty(&arrowslit_cfg)?,
        ));
        files_tar = pack_files_tar(&decoded_pairs)?;
        outer.files = files_tar.len() as u64;
        plan.job = outer;
        plan.hot_attach_volumes
            .extend(uvm::uvm_container_scsi_disks(uvm_p));
        let uvm_win = vm_image.meta.windows.clone().unwrap_or_default();
        plan.qemu_cfg.secure_boot = uvm_win.secure_boot_template.is_some();
        plan.qemu_cfg.enable_vtpm = uvm_win.enable_vtpm;
        plan.qemu_cfg.enable_ui = uvm_win.enable_ui;
    }

    let restore = qemu_version(&config.windows_kvm.qemu)
        .ok()
        .and_then(|qver| {
            let key = snapshot::snapshot_key(&SnapshotKeyInput {
                image_digest: vm_image.meta.image.clone(),
                cpus: validated.vcpus,
                memory_mib: validated.memory_mib,
                mac: plan.slot_addr.guest_mac.clone(),
                arsonist_version: env!("CARGO_PKG_VERSION").into(),
                qemu_version: qver,
            });
            let dir = snapshot::snapshot_dir(config, &slot.name, &key);
            snapshot::prepare_restore(&dir, &key, &boot_dir, &config.windows_kvm.qemu_img)
                .ok()
                .flatten()
        });

    #[cfg(target_os = "linux")]
    plan.network.apply(&plan.slot_addr, plan.qemu_cfg.uid)?;

    let result = run_planned_sandbox(&plan, restore.as_ref(), validated, &files_tar, io, cancel);

    #[cfg(target_os = "linux")]
    plan.network.teardown(&plan.slot_addr);
    let _ = fs::remove_dir_all(&boot_dir);
    result
}

#[cfg(target_os = "linux")]
fn run_planned_sandbox(
    plan: &KvmSandboxPlan,
    restore: Option<&PreparedRestore>,
    validated: &ValidatedRun,
    files_tar: &[u8],
    io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    let (mut instance, mut qmp) =
        snapshot::launch_with_warm_fallback(&plan.qemu_cfg, restore, &plan.hot_attach_volumes)?;

    let stop_relays = Arc::new(AtomicBool::new(false));
    let mut relay_threads = Vec::new();

    for (idx, bridge) in validated.bridges.iter().enumerate() {
        relay_threads.push(spawn_vsock_bridge_relay(
            plan.qemu_cfg.vsock_cid,
            vsock::BRIDGE_PORT_BASE + idx as u32,
            bridge.host.clone(),
            stop_relays.clone(),
        )?);
    }

    let stdio_thread = if validated.stdio {
        Some(spawn_vsock_stdio_relay(
            plan.qemu_cfg.vsock_cid,
            io,
            stop_relays.clone(),
        )?)
    } else {
        drop(io);
        None
    };

    let ctrl_stream = vsock::VsockStream::connect_retry(
        plan.qemu_cfg.vsock_cid,
        vsock::CONTROL_PORT,
        BOOT_WAIT_TIMEOUT,
    )?;
    let (tx, rx) = mpsc::channel();
    let (ctrl_handle, ctrl_reader) = crate::windows::runtime::start_host_control_session(
        ctrl_stream.clone(),
        ctrl_stream,
        &plan.job,
        files_tar,
        tx,
    )?;

    let mut stop_ctrl = StopController::new(
        Instant::now() + validated.timeout,
        crate::windows::runtime::DISPOSE_GRACE,
    );
    let mut reported: Option<i32> = None;
    let mut ended = "the guest closed its control stream";

    loop {
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Force => {
                let _ = qmp.quit();
                instance.kill();
                break;
            }
            StopAction::Drain => {
                let _ = ctrl_handle.send_drain();
                let _ = qmp.system_powerdown();
            }
            StopAction::None => {}
        }

        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(HostEvent::Started) => {}
            Ok(event @ HostEvent::Exited { .. }) => {
                reported = event.exit_code();
                break;
            }
            Ok(HostEvent::Disconnected(_)) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if instance.try_wait()?.is_some() {
                    ended = "QEMU exited";
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    stop_relays.store(true, Ordering::Release);
    let _ = qmp.quit();
    instance.kill();
    let _ = ctrl_reader.join();
    // The reader has ended, so whatever the guest reported is in.
    reported = reported.or_else(|| rx.try_iter().find_map(|event| event.exit_code()));
    for handle in relay_threads {
        let _ = handle.join();
    }
    let stdio_exit = stdio_thread.and_then(|h| h.join().ok().flatten());

    Ok(RunOutcome {
        exit_code: run_exit_code(reported.or(stdio_exit), &stop_ctrl, ended)?,
        timed_out: stop_ctrl.timed_out(),
        cancelled: stop_ctrl.cancelled(),
    })
}

#[cfg(not(target_os = "linux"))]
fn run_planned_sandbox(
    _plan: &KvmSandboxPlan,
    _restore: Option<&PreparedRestore>,
    _validated: &ValidatedRun,
    _files_tar: &[u8],
    _io: RunIo,
    _cancel: &CancelToken,
) -> Result<RunOutcome> {
    anyhow::bail!("windows-kvm sandboxes require Linux x86_64")
}

#[cfg(target_os = "linux")]
fn spawn_vsock_stdio_relay(
    expected_cid: u32,
    io: RunIo,
    stop: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<Option<i32>>> {
    let listener = vsock::VsockListener::bind(vsock::STDIO_PORT)?;
    listener.set_nonblocking(true)?;
    Ok(std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_cid)) => {
                    if peer_cid != expected_cid {
                        stream.shutdown_both();
                        continue;
                    }
                    return relay_framed_vsock_stdio(stream, io);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return None,
            }
        }
        None
    }))
}

#[cfg(target_os = "linux")]
fn relay_framed_vsock_stdio(stream: vsock::VsockStream, mut io: RunIo) -> Option<i32> {
    let mut guest_r = stream.clone();
    let mut guest_w = stream;
    let stdin_rx = io.stdin;
    let stdin_thread = std::thread::spawn(move || {
        if let Some(rx) = stdin_rx {
            while let Ok(input) = rx.recv() {
                match input {
                    StdinInput::Data(bytes) => {
                        for chunk in bytes.chunks(MAX_FRAME) {
                            if write_frame(&mut guest_w, &StdioFrame::Stdin(chunk.to_vec()))
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    StdinInput::Eof => {
                        let _ = write_frame(&mut guest_w, &StdioFrame::StdinEof);
                        guest_w.shutdown_write();
                        return;
                    }
                }
            }
        }
        let _ = write_frame(&mut guest_w, &StdioFrame::StdinEof);
        guest_w.shutdown_write();
    });

    let mut exit_code = None;
    loop {
        match read_frame(&mut guest_r) {
            Ok(Some(StdioFrame::Stdout(bytes))) => (io.on_stdout)(&bytes),
            Ok(Some(StdioFrame::Stderr(bytes))) => (io.on_stderr)(&bytes),
            Ok(Some(StdioFrame::Exit(code))) => {
                exit_code = Some(code);
                break;
            }
            Ok(Some(StdioFrame::Stdin(_) | StdioFrame::StdinEof)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    let _ = stdin_thread.join();
    exit_code
}

#[cfg(target_os = "linux")]
fn spawn_vsock_bridge_relay(
    expected_cid: u32,
    port: u32,
    target: crate::sandbox::io::HostEndpoint,
    stop: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    use std::io;
    use std::net::{Shutdown, TcpStream};
    use std::os::unix::net::UnixStream;

    let listener = vsock::VsockListener::bind(port)?;
    listener.set_nonblocking(true)?;
    Ok(std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut guest, peer_cid)) => {
                    if peer_cid != expected_cid {
                        guest.shutdown_both();
                        continue;
                    }
                    let target = target.clone();
                    std::thread::spawn(move || match target {
                        crate::sandbox::io::HostEndpoint::Tcp { port } => {
                            let Ok(mut host) = TcpStream::connect(("127.0.0.1", port)) else {
                                guest.shutdown_both();
                                return;
                            };
                            let Ok(mut host_w) = host.try_clone() else {
                                return;
                            };
                            let mut guest_r = guest.clone();
                            let up = std::thread::spawn(move || {
                                let _ = io::copy(&mut guest_r, &mut host_w);
                                let _ = host_w.shutdown(Shutdown::Write);
                            });
                            let _ = io::copy(&mut host, &mut guest);
                            guest.shutdown_write();
                            let _ = up.join();
                        }
                        crate::sandbox::io::HostEndpoint::Unix { path } => {
                            let Ok(mut host) = UnixStream::connect(&path) else {
                                guest.shutdown_both();
                                return;
                            };
                            let Ok(mut host_w) = host.try_clone() else {
                                return;
                            };
                            let mut guest_r = guest.clone();
                            let up = std::thread::spawn(move || {
                                let _ = io::copy(&mut guest_r, &mut host_w);
                                let _ = host_w.shutdown(Shutdown::Write);
                            });
                            let _ = io::copy(&mut host, &mut guest);
                            guest.shutdown_write();
                            let _ = up.join();
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::io::{HostEndpoint, ResolvedBridge};
    use crate::sandbox::runtime::SlotAllocator;
    use crate::sandbox::volumes::VolumeStore;

    // [spec:ars:req:windows-kvm.sandbox/test]
    #[test]
    fn kvm_sandbox_plan_maps_volumes_bridges_and_network() {
        let cfg = Config::parse(
            include_str!("../../config.windows-kvm.example.toml"),
            Path::new("/etc/arsonist/config.toml"),
            8,
        )
        .unwrap();
        let alloc = SlotAllocator::new(cfg.slots.len() as u32, 2);
        let lease = alloc.acquire().unwrap();
        let image = Version {
            dir: PathBuf::from("/var/lib/arsonist/images/win/abc"),
            meta: images::Meta {
                image: "ghcr.io/example/win2025@sha256:abc".into(),
                working_dir: Some(r"C:\work".into()),
                ..Default::default()
            },
        };
        let validated = ValidatedRun {
            image: "ghcr.io/example/win2025:latest".into(),
            command: Some(vec![r"C:\app\agent.exe".into()]),
            env: vec![("MODE".into(), "acp".into())],
            files: vec![],
            volumes: vec![],
            bridges: vec![ResolvedBridge {
                name: "mcp".into(),
                host: HostEndpoint::Tcp { port: 4400 },
                guest: GuestEndpoint::Tcp { port: 4400 },
            }],
            network: ResolvedNetwork::None,
            timeout: Duration::from_secs(600),
            vcpus: 4,
            memory_mib: 4096,
            stdio: true,
            scratch_bytes: 16 << 30,
            io_engine: crate::config::IoEngine::Sync,
            labels: Default::default(),
            ssh_agent: false,
        };
        let vols = vec![(
            PathBuf::from("/var/lib/arsonist/volumes/tenant_a.img"),
            "av-0123456789abc".into(),
            r"C:\tenant".into(),
        )];

        let plan = plan_kvm_sandbox(
            &cfg,
            &lease,
            &image,
            &validated,
            &vols,
            Path::new("/tmp/sb-boot"),
            PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
            PathBuf::from("/tmp/sb-boot/ovmf_vars.fd"),
            PathBuf::from("/tmp/sb-boot/boot.qcow2"),
            0,
        )
        .unwrap();

        assert_eq!(plan.network, NetworkPlan::None);
        assert!(plan.qemu_cfg.tap.is_none());
        assert_eq!(plan.qemu_cfg.vsock_cid, 3 + lease.index);
        assert_eq!(plan.hot_attach_volumes.len(), 1);
        assert_eq!(plan.hot_attach_volumes[0].lun, 2);
        assert_eq!(plan.hot_attach_volumes[0].format, "raw");
        assert!(plan.job.stdio);
        assert_eq!(plan.job.bridges.len(), 1);
        assert_eq!(plan.job.volumes.len(), 1);
        assert_eq!(plan.job.volumes[0].guest_path, r"C:\tenant");
        assert!(plan.job.utc_unix_secs.is_some());

        // Also test allowlist plan mapping.
        let mut allow_run = validated;
        allow_run.network = ResolvedNetwork::Allowlist(vec!["203.0.113.0/24".parse().unwrap()]);
        let allow_plan = plan_kvm_sandbox(
            &cfg,
            &lease,
            &image,
            &allow_run,
            &vols,
            Path::new("/tmp/sb-boot2"),
            PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
            PathBuf::from("/tmp/sb-boot2/ovmf_vars.fd"),
            PathBuf::from("/tmp/sb-boot2/boot.qcow2"),
            0,
        )
        .unwrap();
        assert!(allow_plan.qemu_cfg.tap.is_some());
        assert!(matches!(allow_plan.network, NetworkPlan::Allowlist { .. }));
    }

    // [spec:ars:req:windows-kvm.sandbox/test]
    #[test]
    fn ntfs_tenant_volume_acquires_locks_and_formats() {
        let mkfs_ntfs = Path::new("/usr/sbin/mkfs.ntfs");
        if !mkfs_ntfs.is_file() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("arsonist-kvm-vol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let store = VolumeStore::new(&dir);
        let lease = store.acquire_ntfs("tenant_win", 16, mkfs_ntfs).unwrap();
        assert!(lease.path.is_file());
        // Concurrent acquire and delete are refused while the flock is held.
        assert!(store.acquire_ntfs("tenant_win", 16, mkfs_ntfs).is_err());
        assert!(store.delete("tenant_win").is_err());

        let mut hdr = [0u8; 16];
        use std::io::Read;
        fs::File::open(&lease.path)
            .unwrap()
            .read_exact(&mut hdr)
            .unwrap();
        assert_eq!(&hdr[3..11], b"NTFS    ");

        drop(lease);
        assert!(store.delete("tenant_win").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }
}
