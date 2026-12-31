//! On-demand ephemeral sandbox execution for Windows (`windows-container` and
//! `windows-hyperv`) with framed stdio, scoped host-service bridges over
//! `AF_HYPERV`, per-tenant VHDX volumes, and HNS VFP network policies.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use arrowslit::{Config as ExecutorConfig, ContainerStorage, HypervStorage, Mode, VolumeDisk};

use crate::{
    backend::Backend,
    config::Config,
    images::{self, Version, windows::BootClone},
    protocol::VmInfo,
    sandbox::{
        io::{GuestEndpoint, MAX_FRAME, ResolvedBridge, StdioFrame, read_frame, write_frame},
        runtime::{
            CancelToken, RunIo, RunOutcome, SlotLease, StdinInput, StopAction, StopController,
            ValidatedRun,
        },
        volumes::{GuestVolume, VolumeLease},
    },
    windows::{
        protocol::{BRIDGE_PORT_BASE, Job, build_hcs_process_params, fresh_entropy_seed},
        runtime::{
            DISPOSE_GRACE, dispose_boot_dir, fresh_vm_uuid, pack_files_tar, read_shared_files,
            reset_boot_dir,
        },
        snapshot::{self, SnapshotKeyInput},
    },
};

const FIRST_VOLUME_LUN: u8 = 2;

/// Scoped bridge binding mapped to an `AF_HYPERV` port (`BRIDGE_PORT_BASE + index`).
// [spec:ars:req:arrowslit.sandbox.io]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HvBridgeBinding {
    pub index: usize,
    pub port: u32,
    pub bridge: ResolvedBridge,
}

pub fn plan_hv_bridges(bridges: &[ResolvedBridge]) -> Vec<HvBridgeBinding> {
    bridges
        .iter()
        .enumerate()
        .map(|(index, bridge)| HvBridgeBinding {
            index,
            port: BRIDGE_PORT_BASE + index as u32,
            bridge: bridge.clone(),
        })
        .collect()
}

pub struct SandboxTarget {
    pub vm_id: String,
    pub clone: BootClone,
    pub hns: Option<(String, Option<String>)>,
    pub files_tar_len: u64,
}

/// Build the `arrowslit::Config` and guest `Job` for one on-demand Windows run.
// [spec:ars:req:arrowslit.sandbox.io]
pub fn build_sandbox_plan(
    config: &Config,
    slot: &SlotLease,
    image: &Version,
    validated: &ValidatedRun,
    volumes: &[(PathBuf, String, String)],
    target: SandboxTarget,
) -> Result<(ExecutorConfig, Job)> {
    let SandboxTarget {
        vm_id,
        clone,
        hns,
        files_tar_len,
    } = target;
    let command = match &validated.command {
        Some(cmd) => cmd.clone(),
        None => {
            let mut oci = image.meta.entrypoint.clone();
            oci.extend(image.meta.cmd.iter().cloned());
            ensure!(
                !oci.is_empty(),
                "no command in run request and image {} defines neither ENTRYPOINT nor CMD",
                image.meta.image
            );
            oci
        }
    };

    let addr = config.network.subnet.slot(slot.index)?;
    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let (hns_endpoint_id, hns_network_id) = match hns {
        Some((ep, net)) => (Some(ep), net),
        None => (None, None),
    };

    let mut volume_vhdxs = Vec::with_capacity(volumes.len());
    let mut guest_volumes = Vec::with_capacity(volumes.len());
    for (idx, (disk_path, label, guest_path)) in volumes.iter().enumerate() {
        let lun = FIRST_VOLUME_LUN
            .checked_add(idx as u8)
            .context("too many attached volumes")?;
        volume_vhdxs.push(VolumeDisk {
            path: disk_path.clone(),
            read_only: false,
            lun,
        });
        guest_volumes.push(GuestVolume {
            label: label.clone(),
            guest_path: guest_path.clone(),
            root: None,
        });
    }

    let (mode, container, hyperv) = match (config.backend, clone) {
        (
            Backend::WindowsContainer,
            BootClone::Container {
                layers,
                sandbox_folder,
            },
        ) => (
            Mode::WindowsContainer,
            Some(ContainerStorage {
                layers,
                sandbox_folder,
                utility_vm_path: None,
                host_os_build: None,
                image_os_build: win_meta.os_build,
                clone_template_id: None,
                process_isolated: false,
                create_sandbox: false,
            }),
            None,
        ),
        (Backend::WindowsHyperv, BootClone::Hyperv { boot_vhdx }) => (
            Mode::WindowsHyperv,
            None,
            Some(HypervStorage {
                boot_vhdx,
                secure_boot_template: win_meta.secure_boot_template,
                enable_vtpm: win_meta.enable_vtpm,
                mac_address: addr.guest_mac,
                enable_ui: win_meta.enable_ui,
            }),
        ),
        (backend, clone) => bail!("mismatched backend {backend:?} and boot clone {clone:?}"),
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
            kernel: match config.backend {
                Backend::WindowsContainer => "windows-container".into(),
                _ => "windows-hyperv".into(),
            },
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(fresh_entropy_seed()?),
        utc_unix_secs: None,
    };

    // A container's files follow its config on arrowslit's stdin; a VM's
    // follow the job on its control channel.
    let (container_process, files) = if mode == Mode::WindowsContainer {
        (Some(build_hcs_process_params(&job)?), files_tar_len)
    } else {
        (None, 0)
    };

    let exec_cfg = ExecutorConfig {
        mode,
        vm_id,
        cpus: validated.vcpus,
        memory_mib: validated.memory_mib,
        hns_endpoint_id,
        hns_network_id,
        container,
        hyperv,
        cache_vhdx: None,
        volume_vhdxs,
        save_state: None,
        restore_state: None,
        hot_attach_vhdxs: Vec::new(),
        container_process,
        files,
    };
    exec_cfg.validate()?;

    Ok((exec_cfg, job))
}

/// Pipe a `windows-container` `arrowslit -` child's stdin/stdout/stderr
/// through `RunIo`, its stdin opening with `head`, the config and files it
/// reads before anything it relays, returning stdout/stderr pump handles to
/// join on exit.
pub fn relay_process_io(child: &mut Child, head: Vec<u8>, mut io: RunIo) -> Vec<JoinHandle<()>> {
    if let Some(mut child_stdin) = child.stdin.take() {
        let rx = io.stdin.take();
        thread::spawn(move || {
            if child_stdin.write_all(&head).is_err() {
                return;
            }
            if let Some(rx) = rx {
                while let Ok(item) = rx.recv() {
                    match item {
                        StdinInput::Data(bytes) => {
                            if child_stdin.write_all(&bytes).is_err()
                                || child_stdin.flush().is_err()
                            {
                                break;
                            }
                        }
                        StdinInput::Eof => break,
                    }
                }
            }
            drop(child_stdin);
        });
    }
    let mut joins = Vec::new();
    if let Some(mut child_stdout) = child.stdout.take() {
        let mut on_stdout = io.on_stdout;
        joins.push(thread::spawn(move || {
            let mut buf = vec![0u8; MAX_FRAME];
            while let Ok(n) = child_stdout.read(&mut buf) {
                if n == 0 {
                    break;
                }
                on_stdout(&buf[..n]);
            }
        }));
    }
    if let Some(mut child_stderr) = child.stderr.take() {
        let mut on_stderr = io.on_stderr;
        joins.push(thread::spawn(move || {
            let mut buf = vec![0u8; MAX_FRAME];
            while let Ok(n) = child_stderr.read(&mut buf) {
                if n == 0 {
                    break;
                }
                on_stderr(&buf[..n]);
            }
        }));
    }
    joins
}

/// Relay framed `StdioFrame` messages between a host `RunIo` and a guest
/// `AF_HYPERV` `STDIO_PORT` stream, returning the guest `Exit` code if seen.
// [spec:ars:req:arrowslit.sandbox.io]
pub fn relay_hv_stdio<R, W>(mut reader: R, mut writer: W, mut io: RunIo) -> Result<Option<i32>>
where
    R: Read,
    W: Write + Send + 'static,
{
    let rx = io.stdin.take();
    thread::spawn(move || {
        if let Some(rx) = rx {
            while let Ok(item) = rx.recv() {
                match item {
                    StdinInput::Data(bytes) => {
                        if write_frame(&mut writer, &StdioFrame::Stdin(bytes)).is_err() {
                            break;
                        }
                    }
                    StdinInput::Eof => {
                        let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
                        return;
                    }
                }
            }
        }
        let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
    });

    let mut exit_code = None;
    while let Some(frame) = read_frame(&mut reader)? {
        match frame {
            StdioFrame::Stdout(bytes) => (io.on_stdout)(&bytes),
            StdioFrame::Stderr(bytes) => (io.on_stderr)(&bytes),
            StdioFrame::Exit(code) => {
                exit_code = Some(code);
                break;
            }
            StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
        }
    }
    Ok(exit_code)
}

#[cfg(windows)]
fn spawn_hv_bridges(
    vm_id: &str,
    bindings: &[HvBridgeBinding],
    done: Arc<AtomicBool>,
) -> Result<Vec<JoinHandle<()>>> {
    use std::io;
    use std::net::{Shutdown, TcpStream};

    use crate::config::HostEndpoint;
    use crate::windows::hv_socket::{HvAddr, HvListener};

    let mut handles = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let host_port = match &binding.bridge.host {
            HostEndpoint::Tcp { port } => *port,
            HostEndpoint::Unix { path } => {
                bail!(
                    "Windows bridge {:?} target {} requires TCP host endpoint",
                    binding.bridge.name,
                    path.display()
                );
            }
        };
        let listener = HvListener::bind(&HvAddr::new(vm_id, binding.port)?)?;
        listener.set_nonblocking(true)?;
        let done = done.clone();
        handles.push(thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok(hv) => {
                        thread::spawn(move || {
                            let Ok(mut host_w) = TcpStream::connect(("127.0.0.1", host_port))
                            else {
                                return;
                            };
                            let Ok(mut host_r) = host_w.try_clone() else {
                                return;
                            };
                            let mut hv_r = hv.clone();
                            let mut hv_w = hv;
                            let up = thread::spawn(move || {
                                let _ = io::copy(&mut hv_r, &mut host_w);
                                let _ = host_w.shutdown(Shutdown::Write);
                            });
                            let _ = io::copy(&mut host_r, &mut hv_w);
                            hv_w.shutdown_both();
                            let _ = up.join();
                        });
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            }
        }));
    }
    Ok(handles)
}

/// Execute one ephemeral on-demand Windows sandbox run.
// [spec:ars:req:arrowslit.sandbox.io]
pub fn run(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    config.backend.check_host()?;
    let image = validated.image_version()?.clone();

    let boot_dir = slot.boot_dir(config);
    let vm_id = fresh_vm_uuid()?;
    reset_boot_dir(&boot_dir, &vm_id)?;

    let result = (|| -> Result<RunOutcome> {
        let win_meta = image.meta.windows.clone().unwrap_or_default();
        let clone =
            images::windows::prepare_boot_clone(config.backend, &image.dir, &win_meta, &boot_dir)?;
        // Configured files first, so that a run's inline file at the same
        // path wins, as on the other backends.
        let mut file_entries = read_shared_files(&config.files)?;
        file_entries.extend(
            validated
                .files
                .iter()
                .map(|f| (f.guest_path.clone(), f.data.clone())),
        );
        let files_tar = pack_files_tar(&file_entries)?;

        #[cfg(windows)]
        let (hns_ids, _hns_lease) = {
            let addr = config.network.subnet.slot(slot.index)?;
            let net_id =
                crate::windows::network::hns_network_id(crate::windows::network::HNS_NETWORK_NAME);
            let ep_id = fresh_vm_uuid()?;
            let host_ips = crate::windows::network::host_ipv4_addresses();
            let lease = crate::windows::network::allocate_hns_endpoint(
                &net_id,
                crate::windows::network::HNS_NETWORK_NAME,
                &ep_id,
                &format!("arsonist-{}", slot.name),
                &addr,
                config.network.subnet,
                &host_ips,
                &config.network.dns,
                &validated.network,
            )?;
            let ids = lease
                .as_ref()
                .map(|l| (l.endpoint_id.clone(), Some(l.network_id.clone())));
            (ids, lease)
        };
        #[cfg(not(windows))]
        let hns_ids = None;

        let vol_tuples: Vec<(PathBuf, String, String)> = volumes
            .iter()
            .map(|(lease, guest_path)| {
                (lease.path.clone(), lease.label.clone(), guest_path.clone())
            })
            .collect();
        let (cold_cfg, mut job) = build_sandbox_plan(
            config,
            slot,
            &image,
            validated,
            &vol_tuples,
            SandboxTarget {
                vm_id: vm_id.clone(),
                clone,
                hns: hns_ids,
                files_tar_len: files_tar.len() as u64,
            },
        )?;
        let addr = config.network.subnet.slot(slot.index)?;
        let snap_key = snapshot::snapshot_key(&SnapshotKeyInput {
            mode: cold_cfg.mode,
            image_digest: &image.meta.image,
            cpus: cold_cfg.cpus,
            memory_mib: cold_cfg.memory_mib,
            mac_address: &addr.guest_mac,
            windows_build: snapshot::host_windows_build(),
        });
        let (mut exec_cfg, restored_dir) = if let Some(prepared) = snapshot::try_prepare_restore(
            config,
            &slot.name,
            &snap_key,
            &cold_cfg,
            None,
            &cold_cfg.volume_vhdxs,
            &boot_dir,
        ) {
            job.entropy_seed = Some(prepared.plan.entropy_seed);
            (prepared.plan.executor_config, Some(prepared.snapshot_dir))
        } else {
            (cold_cfg.clone(), None)
        };
        if exec_cfg.mode == Mode::WindowsContainer {
            exec_cfg.container_process = Some(build_hcs_process_params(&job)?);
            exec_cfg.files = files_tar.len() as u64;
            exec_cfg.validate()?;
            return run_container_sandbox(config, &exec_cfg, &files_tar, validated, io, cancel);
        }
        let config_path = boot_dir.join(arrowslit::CONFIG_FILE);
        fs::write(&config_path, serde_json::to_vec_pretty(&exec_cfg)?)?;
        run_hyperv_sandbox(
            config,
            &boot_dir,
            &image,
            &config_path,
            &cold_cfg,
            restored_dir,
            &vm_id,
            validated,
            &job,
            &files_tar,
            io,
            cancel,
        )
    })();

    let _ = dispose_boot_dir(&boot_dir);
    result
}

/// Run a `windows-container` sandbox, whose configuration carries the run's
/// environment in its process parameters and so goes to `arrowslit` over
/// stdin, never through the boot directory, as do the run's files, which
/// `arrowslit` unpacks into the container before the process starts.
// [spec:ars:req:arrowslit.container.files]
fn run_container_sandbox(
    config: &Config,
    exec_cfg: &ExecutorConfig,
    files_tar: &[u8],
    validated: &ValidatedRun,
    io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    let head = arrowslit::config_stdin(exec_cfg, files_tar)?;
    let mut cmd = Command::new(&config.arrowslit.executable);
    cmd.arg(arrowslit::CONFIG_FROM_STDIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("starting {}", config.arrowslit.executable.display()))?;
    let io_joins = relay_process_io(&mut child, head, io);

    let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DISPOSE_GRACE);
    let exit_code = loop {
        if let Some(status) = child.try_wait()? {
            break crate::sandbox::io::status_code(status);
        }
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                #[cfg(windows)]
                let _ = arrowslit::job::send_ctrl_break(child.id());
                #[cfg(not(windows))]
                let _ = child.kill();
            }
            StopAction::Force => {
                let _ = child.kill();
            }
            StopAction::None => {}
        }
        thread::sleep(Duration::from_millis(25));
    };
    for h in io_joins {
        let _ = h.join();
    }
    Ok(RunOutcome {
        exit_code,
        timed_out: stop_ctrl.timed_out(),
        cancelled: stop_ctrl.cancelled(),
    })
}

#[allow(clippy::too_many_arguments)]
fn run_hyperv_sandbox(
    config: &Config,
    boot_dir: &Path,
    image: &Version,
    config_path: &Path,
    cold_cfg: &ExecutorConfig,
    restored_dir: Option<PathBuf>,
    vm_id: &str,
    validated: &ValidatedRun,
    job: &Job,
    files_tar: &[u8],
    io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    let done = Arc::new(AtomicBool::new(false));
    let bindings = plan_hv_bridges(&validated.bridges);

    #[cfg(windows)]
    let bridge_threads = spawn_hv_bridges(vm_id, &bindings, done.clone())?;
    #[cfg(windows)]
    let stdio_listener = if validated.stdio {
        let listener = crate::windows::hv_socket::HvListener::bind(
            &crate::windows::hv_socket::HvAddr::new(vm_id, crate::windows::protocol::STDIO_PORT)?,
        )?;
        listener.set_nonblocking(true)?;
        Some(listener)
    } else {
        None
    };

    #[cfg(not(windows))]
    let _ = (
        boot_dir,
        image,
        cold_cfg,
        restored_dir,
        vm_id,
        &bindings,
        job,
        files_tar,
        io,
    );

    let spawn_executor = |cfg_path: &Path| -> Result<Child> {
        let mut cmd = Command::new(&config.arrowslit.executable);
        cmd.arg(cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        cmd.spawn()
            .with_context(|| format!("starting {}", config.arrowslit.executable.display()))
    };

    let mut child = spawn_executor(config_path)?;
    let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DISPOSE_GRACE);

    #[cfg(windows)]
    let (control_handle, events_rx, stdio_thread) = {
        let connect_deadline =
            Instant::now() + validated.timeout.min(crate::windows::runtime::BOOT_TIMEOUT);
        let hv = match crate::windows::runtime::dial_hv_control(vm_id, connect_deadline, &done) {
            Ok(hv) => hv,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(dir) = restored_dir {
                    // Snapshot restore failed before control connect; discard and cold-boot.
                    let _ = snapshot::discard_snapshot(&dir);
                    let win_meta = image.meta.windows.clone().unwrap_or_default();
                    let _ = images::windows::prepare_boot_clone(
                        config.backend,
                        &image.dir,
                        &win_meta,
                        boot_dir,
                    )?;
                    fs::write(config_path, serde_json::to_vec_pretty(cold_cfg)?)?;
                    child = spawn_executor(config_path)?;
                    crate::windows::runtime::dial_hv_control(vm_id, connect_deadline, &done)?
                } else {
                    return Err(err);
                }
            }
        };
        let stdio_thread = if let Some(listener) = stdio_listener {
            let done_c = done.clone();
            Some(thread::spawn(move || {
                while !done_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok(hv) => return relay_hv_stdio(hv.clone(), hv, io),
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                }
                Ok(None)
            }))
        } else {
            drop(io);
            None
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let (handle, _reader) = crate::windows::runtime::start_host_control_session(
            hv.clone(),
            hv,
            job,
            files_tar,
            tx,
        )?;
        (Some(handle), Some(rx), stdio_thread)
    };
    #[cfg(not(windows))]
    let (control_handle, events_rx): (
        Option<crate::windows::runtime::ControlHandle>,
        Option<std::sync::mpsc::Receiver<crate::windows::runtime::HostEvent>>,
    ) = (None, None);

    let mut reported: Option<i32> = None;
    let executor = loop {
        if let Some(rx) = &events_rx {
            while let Ok(ev) = rx.try_recv() {
                reported = reported.or(ev.exit_code());
            }
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if reported.is_some() {
            let _ = child.kill();
            break child.wait()?;
        }
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                if let Some(handle) = &control_handle {
                    let _ = handle.send_drain();
                } else {
                    let _ = child.kill();
                }
            }
            StopAction::Force => {
                let _ = child.kill();
            }
            StopAction::None => {}
        }
        thread::sleep(Duration::from_millis(25));
    };

    // The guest's report may still be on its way when the VM is gone.
    if let Some(rx) = &events_rx {
        let until = Instant::now() + REPORT_GRACE;
        while reported.is_none()
            && let Some(left) = until.checked_duration_since(Instant::now())
            && let Ok(ev) = rx.recv_timeout(left)
        {
            reported = ev.exit_code();
        }
    }

    done.store(true, Ordering::Release);
    #[cfg(windows)]
    {
        if let Some(t) = stdio_thread {
            let _ = t.join();
        }
        for t in bridge_threads {
            let _ = t.join();
        }
    }
    let ended = format!("the VM stopped (arrowslit exited with {executor})");
    Ok(RunOutcome {
        exit_code: run_exit_code(reported, &stop_ctrl, &ended)?,
        timed_out: stop_ctrl.timed_out(),
        cancelled: stop_ctrl.cancelled(),
    })
}

/// How long the host waits, once the VM is gone, for the guest's report
/// still on its way over the control stream.
const REPORT_GRACE: Duration = Duration::from_secs(2);

/// The process's exit code as the guest reported it, or else what stopping
/// the run stands for. A run that `ended` unreported with nothing stopping
/// it is an error: its process may never have run, so the VM's own clean
/// end is no success.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(crate) fn run_exit_code(
    reported: Option<i32>,
    stop: &StopController,
    ended: &str,
) -> Result<i32> {
    match reported {
        Some(code) => Ok(code),
        None if stop.forced() => Ok(137),
        None if stop.cancelled() || stop.timed_out() => Ok(143),
        None => bail!("{ended} before the guest reported an exit status"),
    }
}

pub fn volume_disk_extension() -> &'static str {
    if cfg!(windows) { ".vhdx" } else { ".img" }
}

pub fn is_windows_volume_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("vhdx")
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Mutex, mpsc};

    use super::*;
    use crate::{
        config::HostEndpoint,
        images::{Meta, windows::Metadata as WinMeta},
        sandbox::{network::ResolvedNetwork, runtime::SlotAllocator},
    };

    // [spec:ars:req:arrowslit.sandbox.io/test]
    // [spec:ars:req:arrowslit.container.files/test]
    #[test]
    fn sandbox_plan_maps_volumes_and_hv_bridges() {
        let cfg = Config::parse(
            include_str!("../../config.windows.example.toml"),
            Path::new(r"C:\ProgramData\arsonist\config.toml"),
            8,
        )
        .unwrap();
        let alloc = SlotAllocator::new(cfg.slots.len() as u32, 2);
        let lease = alloc.acquire().unwrap();
        let image = Version {
            dir: PathBuf::from(r"C:\ProgramData\arsonist\state\images\win\abc"),
            meta: Meta {
                image: "mcr.microsoft.com/windows/servercore@sha256:abc".into(),
                entrypoint: vec!["cmd.exe".into()],
                cmd: vec!["/C".into(), "echo ok".into()],
                working_dir: Some(r"C:\app".into()),
                windows: Some(WinMeta {
                    os_build: Some(20348),
                    layers: vec!["layers/layer-000".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        let validated = ValidatedRun {
            image: image.meta.image.clone(),
            platform: crate::registry::Platform::WindowsAmd64,
            command: None,
            env: vec![("TENANT".into(), "a".into())],
            files: vec![],
            volumes: vec![],
            bridges: vec![ResolvedBridge {
                name: "mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
                host: HostEndpoint::Tcp { port: 4400 },
            }],
            network: ResolvedNetwork::None,
            stdio: true,
            vcpus: 2,
            memory_mib: 2048,
            timeout: Duration::from_secs(60),
            scratch_bytes: 16 << 30,
            io_engine: crate::config::IoEngine::Sync,
            labels: Default::default(),
            ssh_agent: false,
            boot_image: None,
            boot_kernel: None,
        };
        let clone = BootClone::Container {
            layers: vec![PathBuf::from(r"C:\layers\0")],
            sandbox_folder: PathBuf::from(r"C:\boot\sandbox"),
        };
        let vols = vec![(
            PathBuf::from(r"C:\ProgramData\arsonist\state\volumes\tenant_a.vhdx"),
            "av-0000000000001".into(),
            r"C:\tenant".into(),
        )];
        let (exec, job) = build_sandbox_plan(
            &cfg,
            &lease,
            &image,
            &validated,
            &vols,
            SandboxTarget {
                vm_id: "11111111-2222-4333-8444-555555555555".into(),
                clone,
                hns: None,
                files_tar_len: 512,
            },
        )
        .unwrap();
        assert_eq!(exec.mode, Mode::WindowsContainer);
        assert!(exec.hns_endpoint_id.is_none());
        assert!(exec.container_process.is_some());
        assert_eq!(exec.files, 512);
        assert_eq!(exec.volume_vhdxs.len(), 1);
        assert_eq!(exec.volume_vhdxs[0].lun, 2);
        assert_eq!(job.command, ["cmd.exe", "/C", "echo ok"]);
        assert_eq!(job.files, 512);
        assert_eq!(job.volumes.len(), 1);
        assert_eq!(job.bridges, vec![GuestEndpoint::Tcp { port: 4400 }]);

        let bindings = plan_hv_bridges(&validated.bridges);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].port, BRIDGE_PORT_BASE);
        assert!(is_windows_volume_file(&vols[0].0));
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn unreported_exits_fail_unless_the_run_was_stopped() {
        use crate::sandbox::runtime::CancelToken;

        let ended = "the VM stopped (arrowslit exited with exit code: 0)";
        let running = StopController::new(Instant::now() + Duration::from_secs(60), DISPOSE_GRACE);
        assert_eq!(run_exit_code(Some(3), &running, ended).unwrap(), 3);
        assert_eq!(run_exit_code(Some(0), &running, ended).unwrap(), 0);
        let err = run_exit_code(None, &running, ended).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "the VM stopped (arrowslit exited with exit code: 0) before the guest reported an exit status"
        );

        let mut timed_out = StopController::new(Instant::now(), DISPOSE_GRACE);
        let token = CancelToken::default();
        timed_out.step(Instant::now(), &token);
        assert!(timed_out.timed_out());
        assert_eq!(run_exit_code(None, &timed_out, ended).unwrap(), 143);
        token.cancel(true);
        timed_out.step(Instant::now(), &token);
        assert_eq!(run_exit_code(None, &timed_out, ended).unwrap(), 137);

        let mut cancelled =
            StopController::new(Instant::now() + Duration::from_secs(60), DISPOSE_GRACE);
        let token = CancelToken::default();
        token.cancel(false);
        cancelled.step(Instant::now(), &token);
        assert!(cancelled.cancelled() && !cancelled.timed_out());
        assert_eq!(run_exit_code(None, &cancelled, ended).unwrap(), 143);
        assert_eq!(run_exit_code(Some(0), &cancelled, ended).unwrap(), 0);
    }

    #[test]
    fn exited_events_carry_the_status() {
        use crate::windows::runtime::HostEvent;

        let exited = |success, code| HostEvent::Exited { success, code };
        assert_eq!(exited(false, Some(127)).exit_code(), Some(127));
        assert_eq!(exited(true, None).exit_code(), Some(0));
        assert_eq!(exited(false, None).exit_code(), Some(1));
        assert_eq!(HostEvent::Started.exit_code(), None);
        assert_eq!(HostEvent::Disconnected("gone".into()).exit_code(), None);
    }

    #[test]
    fn host_stdio_relays_process_and_framed_streams() {
        let (tx, rx) = mpsc::channel();
        tx.send(StdinInput::Data(b"hi-proc".to_vec())).unwrap();
        tx.send(StdinInput::Eof).unwrap();
        let stdout = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_c = stdout.clone();

        #[cfg(unix)]
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        #[cfg(windows)]
        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Out.Write([Console]::In.ReadToEnd())",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let joins = relay_process_io(
            &mut child,
            b"{\"config\":1}\n".to_vec(),
            RunIo {
                stdin: Some(rx),
                on_stdout: Box::new(move |b| out_c.lock().unwrap().extend_from_slice(b)),
                on_stderr: Box::new(|_| {}),
            },
        );
        assert!(child.wait().unwrap().success());
        for j in joins {
            j.join().unwrap();
        }
        assert_eq!(*stdout.lock().unwrap(), b"{\"config\":1}\nhi-proc");

        // Verify framed HV stdio relay over loopback TCP.
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let guest = thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            assert_eq!(
                read_frame(&mut s).unwrap(),
                Some(StdioFrame::Stdin(b"abc".to_vec()))
            );
            assert_eq!(read_frame(&mut s).unwrap(), Some(StdioFrame::StdinEof));
            write_frame(&mut s, &StdioFrame::Stdout(b"out".to_vec())).unwrap();
            write_frame(&mut s, &StdioFrame::Stderr(b"err".to_vec())).unwrap();
            write_frame(&mut s, &StdioFrame::Exit(42)).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        let (tx2, rx2) = mpsc::channel();
        tx2.send(StdinInput::Data(b"abc".to_vec())).unwrap();
        tx2.send(StdinInput::Eof).unwrap();
        let out2 = Arc::new(Mutex::new(Vec::<u8>::new()));
        let err2 = Arc::new(Mutex::new(Vec::<u8>::new()));
        let o2 = out2.clone();
        let e2 = err2.clone();
        let code = relay_hv_stdio(
            stream.try_clone().unwrap(),
            stream,
            RunIo {
                stdin: Some(rx2),
                on_stdout: Box::new(move |b| o2.lock().unwrap().extend_from_slice(b)),
                on_stderr: Box::new(move |b| e2.lock().unwrap().extend_from_slice(b)),
            },
        )
        .unwrap();
        assert_eq!(code, Some(42));
        assert_eq!(*out2.lock().unwrap(), b"out");
        assert_eq!(*err2.lock().unwrap(), b"err");
        guest.join().unwrap();
    }
}
