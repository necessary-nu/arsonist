//! Windows CI slot runtime (`windows-container` and `windows-hyperv`) driven
//! by `src/slot/supervisor.rs`, including `AF_HYPERV` host control sessions,
//! HNS endpoint lifecycle, per-boot OpenBao SSH agent piping, and file packing.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use arrowslit::{Config as ExecutorConfig, ContainerStorage, HypervStorage, Mode};
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    backend::Backend,
    config::{Config, SharedFile, Slot},
    images::{self, Version, windows::BootClone},
    info,
    protocol::VmInfo,
    slot::{
        prepare,
        supervisor::{Boot as SupervisorBoot, Runtime as SupervisorRuntime},
    },
    ssh_agent::SshAgents,
    warn,
    windows::{
        cache,
        protocol::{self, Cache, Job, ToGuest, ToHost},
        snapshot::{self, SnapshotKeyInput},
    },
};

pub const BOOT_TIMEOUT: Duration = Duration::from_secs(300);
pub const DISPOSE_GRACE: Duration = Duration::from_secs(30);

/// Write each line the executor writes to `pipe` to the slot's log, which
/// a service has no console for: the Event Log, and this process's own
/// output. A line longer than an event holds is split.
// [spec:ars:req:arrowslit.host.service]
fn relay_lines(pipe: impl Read + Send + 'static, is_stderr: bool) {
    const LONGEST: u64 = 16 << 10;
    thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut line = Vec::new();
        while matches!((&mut reader).take(LONGEST).read_until(b'\n', &mut line), Ok(n) if n > 0) {
            let text = String::from_utf8_lossy(&line);
            crate::log::write_guest_line(is_stderr, text.trim_end_matches(['\r', '\n']));
            line.clear();
        }
    });
}

/// Generate a fresh RFC 4122 version 4 UUID string for one boot.
pub fn fresh_vm_uuid() -> Result<String> {
    let seed = protocol::fresh_entropy_seed()?;
    let mut b = STANDARD.decode(seed)?;
    ensure!(b.len() >= 16, "entropy seed too short");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

pub fn boot_dir_for(config: &Config, slot_name: &str) -> PathBuf {
    config.state_dir.join("boots").join(slot_name)
}

/// Remove any leftover boot directory and create a clean one for a fresh
/// boot, on Windows under boot `vm_id`'s own DACL.
// [spec:ars:req:arrowslit.isolation.freshness]
// [spec:ars:req:arrowslit.lifecycle.recovery]
// [spec:ars:req:arrowslit.confinement.identity+1]
pub fn reset_boot_dir(dir: &Path, vm_id: &str) -> Result<()> {
    if dir.exists() {
        #[cfg(windows)]
        if dir.join("sandbox").is_dir() {
            let _ = arrowslit::layer::destroy_layer(dir, "sandbox");
        }
        fs::remove_dir_all(dir)
            .with_context(|| format!("clearing previous boot dir {}", dir.display()))?;
    }
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        arrowslit::confinement::create_boot_dir(dir, vm_id)
    }
    #[cfg(not(windows))]
    {
        let _ = vm_id;
        fs::create_dir_all(dir).with_context(|| format!("creating boot dir {}", dir.display()))
    }
}

/// Pack `(guest_path, bytes)` entries into an in-memory tar stream whose
/// relative paths unpack cleanly under `C:\` inside a Windows guest. Each
/// file's directories come before it as entries of their own: the
/// `tar.exe` that unpacks a container's files cannot make a missing
/// directory at the drive's root for a file beneath it.
// [spec:ars:req:arrowslit.container.files]
pub fn pack_files_tar(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut builder = tar::Builder::new(Vec::new());
    let mut dirs = std::collections::HashSet::new();
    for (guest_path, data) in entries {
        let rel = normalize_guest_tar_path(guest_path)?;
        for (end, _) in rel.match_indices('/') {
            let dir = &rel[..end];
            if dirs.insert(dir.to_owned()) {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
                header.set_cksum();
                builder
                    .append_data(&mut header, dir, io::empty())
                    .with_context(|| format!("packing directory {dir:?} of {guest_path:?}"))?;
            }
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, &rel, &data[..])
            .with_context(|| format!("packing guest file {guest_path:?}"))?;
    }
    builder.into_inner().context("finalizing job files tar")
}

/// Read configured host-shared files as `(guest_path, bytes)` entries for
/// [`pack_files_tar`], each freshly from the host at every boot.
pub fn read_shared_files(files: &[SharedFile]) -> Result<Vec<(String, Vec<u8>)>> {
    files
        .iter()
        .map(|file| {
            let data = fs::read(&file.host)
                .with_context(|| format!("reading shared file {}", file.host.display()))?;
            Ok((file.guest.clone(), data))
        })
        .collect()
}

fn normalize_guest_tar_path(guest_path: &str) -> Result<String> {
    let mut rest = guest_path.replace('\\', "/");
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        rest = rest[2..].to_owned();
    }
    let mut parts = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => continue,
            ".." => bail!("guest file path {guest_path:?} contains parent traversal"),
            other => parts.push(other),
        }
    }
    ensure!(!parts.is_empty(), "guest file path {guest_path:?} is empty");
    Ok(parts.join("/"))
}

/// Events emitted by the host-side `AF_HYPERV` control channel reader thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    Started,
    Exited { success: bool, code: Option<i32> },
    Disconnected(String),
}

impl HostEvent {
    /// The status an `Exited` event reports: its code, or else 0 or 1 as
    /// it succeeded.
    pub fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Exited { code, success } => Some(code.unwrap_or(if *success { 0 } else { 1 })),
            _ => None,
        }
    }
}

/// Shared control-channel writer allowing the supervisor or sandbox runner to
/// deliver `ToGuest::Drain` asynchronously while the guest job executes.
pub struct ControlHandle {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl ControlHandle {
    pub fn send_drain(&self) -> Result<()> {
        let line = serde_json::to_string(&ToGuest::Drain)?;
        let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        writeln!(guard, "{line}")?;
        guard.flush().context("flushing ToGuest::Drain")
    }
}

/// Send `ToGuest::Job` plus `files_tar` over a connected control stream and
/// spawn a background reader emitting `HostEvent`s until the guest exits.
// [spec:ars:req:arrowslit.guest.protocol]
pub fn start_host_control_session<R, W>(
    reader: R,
    mut writer: W,
    job: &Job,
    files_tar: &[u8],
    events: Sender<HostEvent>,
) -> Result<(ControlHandle, JoinHandle<()>)>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    ensure!(
        job.files == files_tar.len() as u64,
        "job.files ({}) does not match tar length ({})",
        job.files,
        files_tar.len()
    );
    let wire = serde_json::to_string(&ToGuest::Job(Box::new(job.clone())))?;
    writeln!(writer, "{wire}")?;
    if !files_tar.is_empty() {
        writer.write_all(files_tar)?;
    }
    writer.flush().context("flushing ToGuest::Job")?;

    let handle = ControlHandle {
        writer: Arc::new(Mutex::new(Box::new(writer))),
    };

    let reader_thread = thread::spawn(move || {
        let mut br = BufReader::new(reader);
        loop {
            let mut line = String::new();
            match br.read_line(&mut line) {
                Ok(0) => {
                    let _ = events.send(HostEvent::Disconnected(
                        "guest closed control stream".into(),
                    ));
                    break;
                }
                Ok(_) => match serde_json::from_str::<ToHost>(line.trim()) {
                    Ok(ToHost::Started) => {
                        let _ = events.send(HostEvent::Started);
                    }
                    Ok(ToHost::Exited { success, code }) => {
                        let _ = events.send(HostEvent::Exited { success, code });
                        break;
                    }
                    Ok(ToHost::SshAgent | ToHost::Bridge { .. }) => {}
                    Err(err) => {
                        let _ = events.send(HostEvent::Disconnected(format!(
                            "invalid ToHost frame: {err}"
                        )));
                        break;
                    }
                },
                Err(err) => {
                    let _ = events.send(HostEvent::Disconnected(format!(
                        "reading control stream: {err}"
                    )));
                    break;
                }
            }
        }
    });

    Ok((handle, reader_thread))
}

#[cfg(windows)]
pub fn dial_hv_control(
    vm_id: &str,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<crate::windows::hv_socket::HvStream> {
    let addr = crate::windows::hv_socket::HvAddr::new(vm_id, protocol::CONTROL_PORT)?;
    loop {
        if stop.load(Ordering::Acquire) {
            bail!("cancelled while waiting for guest AF_HYPERV control connection");
        }
        match crate::windows::hv_socket::HvStream::connect(&addr) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(err)
                        .context("timed out connecting to guest AF_HYPERV control port");
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(windows)]
fn spawn_hv_ssh_listener(
    vm_id: &str,
    pipe_name: String,
    done: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    let listener = crate::windows::hv_socket::HvListener::bind(
        &crate::windows::hv_socket::HvAddr::new(vm_id, protocol::SSH_AGENT_PORT)?,
    )?;
    listener.set_nonblocking(true)?;
    Ok(thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            match listener.accept() {
                Ok(hv) => {
                    let pipe = pipe_name.clone();
                    thread::spawn(move || {
                        let Ok(mut agent_r) =
                            arsonist_client::pipe::open_pipe(Path::new(&pipe), 5_000)
                        else {
                            return;
                        };
                        let Ok(mut agent_w) = agent_r.try_clone() else {
                            return;
                        };
                        let mut hv_r = hv.clone();
                        let mut hv_w = hv;
                        let up = thread::spawn(move || {
                            let _ = io::copy(&mut hv_r, &mut agent_w);
                        });
                        let _ = io::copy(&mut agent_r, &mut hv_w);
                        hv_w.shutdown_both();
                        let _ = up.join();
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    Continue,
    SendDrain,
    PowerOff,
    Completed(bool),
}

/// Deterministic lifecycle controller for one Windows boot: handles 5-minute
/// startup timeout, drain vs immediate power-off before job start, and second
/// stop force-termination.
// [spec:ars:req:arrowslit.lifecycle.drain]
// [spec:ars:req:arrowslit.lifecycle.recovery]
#[derive(Debug, Clone)]
pub struct BootLifecycle {
    started_at: Instant,
    job_started: bool,
    draining: bool,
    forced: bool,
    finished: Option<bool>,
}

impl BootLifecycle {
    pub fn new(now: Instant) -> Self {
        Self {
            started_at: now,
            job_started: false,
            draining: false,
            forced: false,
            finished: None,
        }
    }

    pub fn on_job_started(&mut self) {
        self.job_started = true;
    }

    pub fn job_started(&self) -> bool {
        self.job_started
    }

    pub fn on_job_exited(&mut self, success: bool) {
        self.finished = Some(success);
    }

    pub fn on_disconnect(&mut self) {
        if self.finished.is_none() {
            self.finished = Some(false);
        }
    }

    /// First stop: drain a running job, or power off immediately if no job has started.
    // [spec:ars:req:arrowslit.lifecycle.drain]
    pub fn on_drain(&mut self) -> LifecycleAction {
        if self.finished.is_some() || self.forced {
            return LifecycleAction::Continue;
        }
        if !self.job_started {
            self.forced = true;
            self.finished = Some(false);
            return LifecycleAction::PowerOff;
        }
        if !self.draining {
            self.draining = true;
            return LifecycleAction::SendDrain;
        }
        LifecycleAction::Continue
    }

    /// Second stop: force immediate termination without waiting.
    // [spec:ars:req:arrowslit.lifecycle.drain]
    pub fn on_force(&mut self) -> LifecycleAction {
        self.forced = true;
        self.finished = Some(false);
        LifecycleAction::PowerOff
    }

    /// Check completion or 5-minute startup timeout.
    // [spec:ars:req:arrowslit.lifecycle.recovery]
    pub fn poll(&mut self, now: Instant) -> LifecycleAction {
        if let Some(success) = self.finished {
            return LifecycleAction::Completed(success);
        }
        if !self.job_started && now.saturating_duration_since(self.started_at) >= BOOT_TIMEOUT {
            self.forced = true;
            self.finished = Some(false);
            return LifecycleAction::PowerOff;
        }
        LifecycleAction::Continue
    }
}

/// Build the guest `Job` payload for one static CI slot boot.
pub fn build_slot_job(
    config: &Config,
    slot: &Slot,
    image: &Version,
    resolved: &prepare::ResolvedRunner,
    files_tar_len: u64,
    ssh_agent: bool,
) -> Result<Job> {
    let cache = if config.cache.paths.is_empty() {
        None
    } else {
        Some(Cache {
            paths: config.cache.paths.clone(),
            reset_usage: config.cache.reset_usage,
        })
    };
    Ok(Job {
        env: resolved.env.clone(),
        command: resolved.command.clone(),
        working_dir: image.meta.working_dir.clone(),
        cache,
        files: files_tar_len,
        ssh_agent,
        stdio: false,
        bridges: Vec::new(),
        volumes: Vec::new(),
        info: Some(VmInfo {
            slot: slot.name.clone(),
            host: crate::vm::host_name(),
            image: image.meta.image.clone(),
            kernel: match config.backend {
                Backend::WindowsContainer => "windows-container".into(),
                _ => "windows-hyperv".into(),
            },
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(protocol::fresh_entropy_seed()?),
        utc_unix_secs: None,
    })
}

/// Build the validated `arrowslit::Config` for one static CI slot boot.
pub fn build_slot_executor_config(
    config: &Config,
    slot: &Slot,
    image: &Version,
    clone: BootClone,
    vm_id: String,
    cache_vhdx: Option<PathBuf>,
    hns: Option<(String, Option<String>)>,
) -> Result<ExecutorConfig> {
    let pool = config.pool(slot);
    let addr = config.network.subnet.slot(slot.index)?;
    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let (hns_endpoint_id, hns_network_id) = match hns {
        Some((ep, net)) => (Some(ep), net),
        None => (None, None),
    };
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
    let exec_cfg = ExecutorConfig {
        mode,
        vm_id,
        cpus: pool.vcpus(),
        memory_mib: pool.memory_mib(),
        hns_endpoint_id,
        hns_network_id,
        container,
        hyperv,
        cache_vhdx,
        volume_vhdxs: Vec::new(),
        save_state: None,
        restore_state: None,
        hot_attach_vhdxs: Vec::new(),
        container_process: None,
        files: 0,
    };
    exec_cfg.validate()?;
    Ok(exec_cfg)
}

#[derive(Default)]
pub struct WindowsRuntime {
    ssh_agents: SshAgents,
}

/// Where `arrowslit` reads a boot's configuration.
enum ExecutorInput {
    /// A `windows-hyperv` configuration, which names only disks and IDs,
    /// in the boot directory.
    File(PathBuf),
    /// A `windows-container` configuration, whose process parameters carry
    /// the job's environment, as the line `arrowslit -` reads from stdin so
    /// that the environment is never on disk, followed there by the job's
    /// files, which it unpacks into the container.
    Stdin(Vec<u8>),
}

pub struct WindowsBoot {
    backend: Backend,
    slot_name: String,
    vm_id: String,
    boot_dir: PathBuf,
    executor: PathBuf,
    executor_input: ExecutorInput,
    job: Job,
    files_tar: Vec<u8>,
    child: Option<Child>,
    lifecycle: BootLifecycle,
    done: Arc<AtomicBool>,
    control: Arc<Mutex<Option<ControlHandle>>>,
    events_rx: Option<Receiver<HostEvent>>,
    restored_snapshot: Option<PathBuf>,
    #[cfg(windows)]
    ssh_pipe_name: Option<String>,
    #[cfg(windows)]
    ssh_serving: Option<bao_ssh_agent::Serving>,
    #[cfg(windows)]
    hns_lease: Option<crate::windows::network::HnsEndpointLease>,
}

impl SupervisorRuntime for WindowsRuntime {
    type Boot = WindowsBoot;

    // [spec:ars:req:arrowslit.isolation.freshness]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Self::Boot>> {
        let Some(image) = images::current_image(
            config,
            &config.pool(slot).image,
            crate::registry::Platform::WindowsAmd64,
        )?
        else {
            return Ok(None);
        };
        let boot_dir = boot_dir_for(config, &slot.name);
        let vm_id = fresh_vm_uuid()?;
        reset_boot_dir(&boot_dir, &vm_id)?;

        let hostname = crate::vm::guest_hostname(&crate::vm::host_name(), &slot.name);
        let resolved = prepare::resolve(config, slot, &image, &hostname)?;
        let files_tar = pack_files_tar(&read_shared_files(&config.files)?)?;
        let ssh = self.ssh_agents.agent(config, slot)?;
        let ssh_enabled = ssh.is_some();

        let mut job = build_slot_job(
            config,
            slot,
            &image,
            &resolved,
            files_tar.len() as u64,
            ssh_enabled,
        )?;

        #[cfg(windows)]
        let (ssh_pipe_name, ssh_serving) = match ssh {
            Some((bg, agent)) => {
                let pipe = format!(r"\\.\pipe\arsonist-ssh-{vm_id}");
                let serving = bg.serve_pipe(pipe.clone(), agent)?;
                (Some(pipe), Some(serving))
            }
            None => (None, None),
        };
        #[cfg(not(windows))]
        let _ = ssh;

        #[cfg(windows)]
        let (hns_ids, hns_lease) = {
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
                &crate::sandbox::network::ResolvedNetwork::Egress,
            )?;
            let ids = lease
                .as_ref()
                .map(|l| (l.endpoint_id.clone(), Some(l.network_id.clone())));
            (ids, lease)
        };
        #[cfg(not(windows))]
        let hns_ids = None;

        let win_meta = image.meta.windows.clone().unwrap_or_default();
        let clone =
            images::windows::prepare_boot_clone(config.backend, &image.dir, &win_meta, &boot_dir)?;
        let cache_vhdx = if config.cache.paths.is_empty() {
            None
        } else {
            Some(cache::ensure_cache(config, slot, &image.meta.image)?)
        };

        let mut exec_cfg = build_slot_executor_config(
            config,
            slot,
            &image,
            clone,
            vm_id.clone(),
            cache_vhdx.clone(),
            hns_ids,
        )?;
        let addr = config.network.subnet.slot(slot.index)?;
        let snap_key = snapshot::snapshot_key(&SnapshotKeyInput {
            mode: exec_cfg.mode,
            image_digest: &image.meta.image,
            cpus: exec_cfg.cpus,
            memory_mib: exec_cfg.memory_mib,
            mac_address: &addr.guest_mac,
            windows_build: snapshot::host_windows_build(),
        });
        let restored_snapshot = if let Some(prepared) = snapshot::try_prepare_restore(
            config,
            &slot.name,
            &snap_key,
            &exec_cfg,
            cache_vhdx,
            &[],
            &boot_dir,
        ) {
            info!("{}: restoring warm snapshot {snap_key}", slot.name);
            exec_cfg = prepared.plan.executor_config;
            job.entropy_seed = Some(prepared.plan.entropy_seed);
            Some(prepared.snapshot_dir)
        } else {
            None
        };
        let executor_input = if exec_cfg.mode == Mode::WindowsContainer {
            exec_cfg.container_process = Some(protocol::build_hcs_process_params(&job)?);
            exec_cfg.files = files_tar.len() as u64;
            exec_cfg.validate()?;
            // [spec:ars:req:arrowslit.container.files]
            ExecutorInput::Stdin(arrowslit::config_stdin(&exec_cfg, &files_tar)?)
        } else {
            let path = boot_dir.join(arrowslit::CONFIG_FILE);
            fs::write(&path, serde_json::to_vec_pretty(&exec_cfg)?)?;
            ExecutorInput::File(path)
        };

        Ok(Some(WindowsBoot {
            backend: config.backend,
            slot_name: slot.name.clone(),
            vm_id,
            boot_dir,
            executor: config.arrowslit.executable.clone(),
            executor_input,
            job,
            files_tar,
            child: None,
            lifecycle: BootLifecycle::new(Instant::now()),
            done: Arc::new(AtomicBool::new(false)),
            control: Arc::new(Mutex::new(None)),
            events_rx: None,
            restored_snapshot,
            #[cfg(windows)]
            ssh_pipe_name,
            #[cfg(windows)]
            ssh_serving,
            #[cfg(windows)]
            hns_lease,
        }))
    }
}

impl SupervisorBoot for WindowsBoot {
    fn start(&mut self) -> Result<()> {
        ensure!(self.child.is_none(), "boot already started");
        self.lifecycle = BootLifecycle::new(Instant::now());

        let mut cmd = Command::new(&self.executor);
        match &self.executor_input {
            ExecutorInput::File(path) => cmd.arg(path).stdin(Stdio::null()),
            ExecutorInput::Stdin(_) => cmd.arg(arrowslit::CONFIG_FROM_STDIN).stdin(Stdio::piped()),
        };
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("starting {}", self.executor.display()))?;
        if let Some(stdout) = child.stdout.take() {
            relay_lines(stdout, false);
        }
        if let Some(stderr) = child.stderr.take() {
            relay_lines(stderr, true);
        }
        if let ExecutorInput::Stdin(head) = &self.executor_input
            && let Some(mut stdin) = child.stdin.take()
        {
            // Off the supervisor's thread: an executor that never reads
            // would block the write once the pipe's buffer is full.
            let head = head.clone();
            thread::spawn(move || {
                let _ = stdin.write_all(&head);
            });
        }
        self.child = Some(child);

        if self.backend == Backend::WindowsContainer {
            self.lifecycle.on_job_started();
            return Ok(());
        }

        let (tx, rx) = mpsc::channel();
        self.events_rx = Some(rx);
        #[cfg(windows)]
        {
            if let Some(pipe_name) = &self.ssh_pipe_name {
                let _ = spawn_hv_ssh_listener(&self.vm_id, pipe_name.clone(), self.done.clone())?;
            }
            let vm_id = self.vm_id.clone();
            let job = self.job.clone();
            let files_tar = self.files_tar.clone();
            let done = self.done.clone();
            let control_slot = self.control.clone();
            thread::spawn(move || {
                let deadline = Instant::now() + BOOT_TIMEOUT;
                match dial_hv_control(&vm_id, deadline, &done) {
                    Ok(hv) => {
                        match start_host_control_session(
                            hv.clone(),
                            hv,
                            &job,
                            &files_tar,
                            tx.clone(),
                        ) {
                            Ok((handle, _reader)) => {
                                *control_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some(handle);
                            }
                            Err(err) => {
                                let _ = tx.send(HostEvent::Disconnected(format!("{err:#}")));
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(HostEvent::Disconnected(format!("{err:#}")));
                    }
                }
            });
        }
        #[cfg(not(windows))]
        {
            let _ = (&self.vm_id, &self.job, &self.files_tar, tx);
        }
        Ok(())
    }

    // [spec:ars:req:arrowslit.lifecycle.recovery]
    fn poll(&mut self) -> Result<Option<bool>> {
        if let Some(rx) = &self.events_rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    HostEvent::Started => self.lifecycle.on_job_started(),
                    HostEvent::Exited { success, .. } => self.lifecycle.on_job_exited(success),
                    HostEvent::Disconnected(reason) => {
                        warn!("{}: guest control channel closed: {reason}", self.slot_name);
                        if !self.lifecycle.job_started()
                            && let Some(dir) = self.restored_snapshot.take()
                        {
                            warn!(
                                "{}: discarding failed warm snapshot for cold-boot fallback",
                                self.slot_name
                            );
                            let _ = snapshot::discard_snapshot(&dir);
                        }
                        self.lifecycle.on_disconnect();
                    }
                }
            }
        }
        if let Some(child) = self.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            self.child = None;
            if !status.success()
                && !self.lifecycle.job_started()
                && let Some(dir) = self.restored_snapshot.take()
            {
                let _ = snapshot::discard_snapshot(&dir);
            }
            self.lifecycle.on_job_exited(status.success());
            return Ok(Some(status.success()));
        }
        match self.lifecycle.poll(Instant::now()) {
            LifecycleAction::Completed(ok) => Ok(Some(ok)),
            LifecycleAction::PowerOff => {
                if !self.lifecycle.job_started()
                    && let Some(dir) = self.restored_snapshot.take()
                {
                    let _ = snapshot::discard_snapshot(&dir);
                }
                warn!(
                    "{}: boot timed out after {}s; terminating",
                    self.slot_name,
                    BOOT_TIMEOUT.as_secs()
                );
                self.force()?;
                Ok(Some(false))
            }
            LifecycleAction::Continue | LifecycleAction::SendDrain => Ok(None),
        }
    }

    // [spec:ars:req:arrowslit.lifecycle.drain]
    fn drain(&mut self) -> Result<()> {
        match self.lifecycle.on_drain() {
            LifecycleAction::PowerOff => self.force(),
            LifecycleAction::SendDrain => {
                info!("{}: draining guest job", self.slot_name);
                if let Some(handle) = self
                    .control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    let _ = handle.send_drain();
                }
                #[cfg(windows)]
                if self.backend == Backend::WindowsContainer
                    && let Some(child) = self.child.as_ref()
                {
                    let _ = arrowslit::job::send_ctrl_break(child.id());
                }
                Ok(())
            }
            LifecycleAction::Continue | LifecycleAction::Completed(_) => Ok(()),
        }
    }

    // [spec:ars:req:arrowslit.lifecycle.drain]
    fn force(&mut self) -> Result<()> {
        let _ = self.lifecycle.on_force();
        self.done.store(true, Ordering::Release);
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
        }
        Ok(())
    }

    // [spec:ars:req:arrowslit.lifecycle.dispose]
    fn dispose(&mut self) -> Result<()> {
        self.done.store(true, Ordering::Release);
        self.control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        #[cfg(windows)]
        {
            self.ssh_serving.take();
            self.hns_lease.take();
        }
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + DISPOSE_GRACE;
            let exited = loop {
                if child.try_wait()?.is_some() {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                thread::sleep(Duration::from_millis(50));
            };
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        dispose_boot_dir(&self.boot_dir)
    }

    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(250))
    }
}

/// Remove a boot directory during disposal, treating an already-absent
/// directory as clean and propagating removal failures so the slot stops.
// [spec:ars:req:arrowslit.lifecycle.dispose]
pub fn dispose_boot_dir(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    if dir.join("sandbox").is_dir() {
        let _ = arrowslit::layer::destroy_layer(dir, "sandbox");
    }
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing boot dir {}", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use super::*;
    use crate::windows::guest::{SessionOutcome, run_control_session, unpack_job_files};

    // [spec:ars:req:arrowslit.lifecycle.drain/test]
    // [spec:ars:req:arrowslit.lifecycle.recovery/test]
    #[test]
    fn lifecycle_drains_and_recovers_stalled_boots() {
        let t0 = Instant::now();

        let mut early = BootLifecycle::new(t0);
        assert_eq!(early.on_drain(), LifecycleAction::PowerOff);
        assert_eq!(early.poll(t0), LifecycleAction::Completed(false));

        let mut running = BootLifecycle::new(t0);
        running.on_job_started();
        assert_eq!(running.on_drain(), LifecycleAction::SendDrain);
        assert_eq!(running.on_drain(), LifecycleAction::Continue);
        assert_eq!(running.on_force(), LifecycleAction::PowerOff);
        assert_eq!(running.poll(t0), LifecycleAction::Completed(false));

        let mut stalled = BootLifecycle::new(t0);
        assert_eq!(
            stalled.poll(t0 + Duration::from_secs(299)),
            LifecycleAction::Continue
        );
        assert_eq!(stalled.poll(t0 + BOOT_TIMEOUT), LifecycleAction::PowerOff);

        let mut crashed = BootLifecycle::new(t0);
        crashed.on_job_started();
        crashed.on_disconnect();
        assert_eq!(crashed.poll(t0), LifecycleAction::Completed(false));
    }

    // [spec:ars:req:arrowslit.isolation.freshness/test]
    // [spec:ars:req:arrowslit.lifecycle.dispose/test]
    #[test]
    fn boot_dir_resets_and_disposes_cleanly() {
        let dir = std::env::temp_dir().join(format!("arsonist-wboot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stale.txt"), b"old").unwrap();

        let u1 = fresh_vm_uuid().unwrap();
        let u2 = fresh_vm_uuid().unwrap();
        reset_boot_dir(&dir, &u1).unwrap();
        assert!(dir.is_dir());
        assert!(!dir.join("stale.txt").exists());

        assert_ne!(u1, u2);
        arrowslit::validate_uuid(&u1).unwrap();

        dispose_boot_dir(&dir).unwrap();
        assert!(!dir.exists());
        dispose_boot_dir(&dir).unwrap();
    }

    // [spec:ars:req:arrowslit.container.files/test]
    #[test]
    fn files_tar_lists_directories_before_their_files() {
        let tar_bytes = pack_files_tar(&[
            (r"C:\data\nested\a.txt".into(), b"a".to_vec()),
            (r"C:/data/b.txt".into(), b"b".to_vec()),
            (r"C:\top.txt".into(), b"t".to_vec()),
        ])
        .unwrap();
        let listed: Vec<(String, bool)> = tar::Archive::new(&tar_bytes[..])
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                (path, entry.header().entry_type().is_dir())
            })
            .collect();
        let expected = [
            ("data", true),
            ("data/nested", true),
            ("data/nested/a.txt", false),
            ("data/b.txt", false),
            ("top.txt", false),
        ]
        .map(|(path, dir)| (path.to_owned(), dir));
        assert_eq!(listed, expected);
    }

    #[test]
    fn files_tar_packs_and_unpacks_with_guest_session() {
        let tar_bytes = pack_files_tar(&[(
            r"C:\ProgramData\app\secret.txt".into(),
            b"token-42".to_vec(),
        )])
        .unwrap();
        assert!(pack_files_tar(&[(r"C:\..\escape.txt".into(), b"x".to_vec())]).is_err());

        let dir = std::env::temp_dir().join(format!("arsonist-whost-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        unpack_job_files(&tar_bytes[..], tar_bytes.len() as u64, &dir).unwrap();
        assert_eq!(
            fs::read(dir.join("ProgramData/app/secret.txt")).unwrap(),
            b"token-42"
        );

        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let guest_dir = dir.join("guest-root");
        fs::create_dir_all(&guest_dir).unwrap();
        let guest_dir_c = guest_dir.clone();

        let guest = thread::spawn(move || {
            let (conn, _) = srv.accept().unwrap();
            let r = conn.try_clone().unwrap();
            run_control_session(r, conn, &guest_dir_c, &guest_dir_c.join("vm.json")).unwrap()
        });

        let client = TcpStream::connect(addr).unwrap();
        #[cfg(unix)]
        let command = vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()];
        #[cfg(windows)]
        let command = vec!["cmd.exe".into(), "/C".into(), "timeout /T 30".into()];

        let job = Job {
            env: vec![],
            command,
            working_dir: None,
            cache: None,
            files: tar_bytes.len() as u64,
            ssh_agent: false,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: None,
            entropy_seed: None,
            utc_unix_secs: None,
        };
        let (tx, rx) = mpsc::channel();
        let (handle, reader) =
            start_host_control_session(client.try_clone().unwrap(), client, &job, &tar_bytes, tx)
                .unwrap();

        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            HostEvent::Started
        );
        assert_eq!(
            fs::read(guest_dir.join("ProgramData/app/secret.txt")).unwrap(),
            b"token-42"
        );
        handle.send_drain().unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            HostEvent::Exited { .. }
        ));
        reader.join().unwrap();
        assert!(matches!(
            guest.join().unwrap(),
            SessionOutcome::Completed { .. }
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
