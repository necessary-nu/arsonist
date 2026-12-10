//! On-demand ephemeral sandbox execution across Firecracker (Linux) and
//! Crabapple (macOS) with dynamic slot leasing, volume locking, scoped
//! host-service bridges, per-run network policy, and graceful termination.

#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{self, BufWriter};
#[cfg(unix)]
use std::os::unix::{
    fs::{PermissionsExt, chown},
    net::UnixListener,
};
#[cfg(unix)]
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::Receiver,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use crate::sandbox::io::{
    BRIDGE_VSOCK_BASE, HostBridgeSet, STDIO_VSOCK_PORT, StdioFrame, read_frame, write_frame,
};
#[cfg(unix)]
use crate::sandbox::network::{apply_slot_allowlist, remove_slot_allowlist};
#[cfg(unix)]
use crate::sandbox::volumes::GuestVolume;
#[cfg(unix)]
use crate::sandbox::volumes::VolumeLease;
use crate::{
    backend::Backend,
    config::{Config, IoEngine, check_guest_path, validate_vm_memory_mib, validate_vm_vcpus},
    sandbox::{
        io::{BridgeSpec, ResolvedBridge, resolve_bridges},
        network::{NetworkMode, ResolvedNetwork},
        trust::{Scope, Tenant},
        volumes::{VolumeMount, VolumeStore, validate_name},
    },
};
#[cfg(unix)]
use crate::{
    console, elf, firecracker,
    images::{self, KERNEL_FILE, ROOTFS_FILE},
    info, initramfs,
    net::{self, SlotAddress},
    protocol::{GuestConfig, GuestFile, SCRATCH_LABEL, SSH_AGENT_PORT, SSH_AUTH_SOCK, VmInfo},
    signals, slot,
    vm::{self, MachineSpec, jail},
};

#[cfg(unix)]
const DRAIN_GRACE: Duration = Duration::from_secs(15);

/// Allocates non-overlapping dynamic slot indices above configured static pools.
// [spec:ars:req:sandbox.run]
#[derive(Debug, Clone)]
pub struct SlotAllocator {
    base_index: u32,
    max_concurrent: u32,
    active: Arc<Mutex<BTreeSet<u32>>>,
}

impl SlotAllocator {
    pub fn new(base_index: u32, max_concurrent: u32) -> Self {
        Self {
            base_index,
            max_concurrent,
            active: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    pub fn acquire(&self) -> Result<SlotLease> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        for offset in 0..self.max_concurrent {
            if active.insert(offset) {
                return Ok(SlotLease {
                    index: self.base_index + offset,
                    offset,
                    name: format!("sandbox-{}", offset + 1),
                    active: self.active.clone(),
                });
            }
        }
        bail!("all {} sandbox slots are busy", self.max_concurrent)
    }
}

// [spec:ars:req:sandbox.run]
#[derive(Debug)]
pub struct SlotLease {
    pub index: u32,
    offset: u32,
    pub name: String,
    active: Arc<Mutex<BTreeSet<u32>>>,
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.offset);
    }
}

/// Where sandbox runs keep every path their lease name chooses. A pool may
/// be called `sandbox`, so a lease name can equal a slot name; this
/// directory, which no slot path enters, is what keeps a run's jail, boot
/// directory and sockets off a slot's.
// [spec:ars:req:sandbox.jails]
fn lease_root(config: &Config) -> PathBuf {
    config.state_dir.join("sandbox")
}

impl SlotLease {
    // [spec:ars:req:sandbox.jails]
    #[cfg(unix)]
    pub(crate) fn jail(&self, config: &Config) -> slot::JailPaths {
        slot::jail_paths_under(lease_root(config).join("jail"), config, &self.name)
    }

    /// The run's boot directory on the Windows backends.
    // [spec:ars:req:sandbox.jails]
    pub(crate) fn boot_dir(&self, config: &Config) -> PathBuf {
        lease_root(config).join("boots").join(&self.name)
    }

    // [spec:ars:req:sandbox.jails]
    #[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
    pub(crate) fn ssh_agent_socket(&self, config: &Config) -> PathBuf {
        lease_root(config)
            .join("run")
            .join(format!("{}.ssh-agent.sock", self.name))
    }
}

// [spec:ars:req:sandbox.run]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineFile {
    pub guest_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    #[serde(default = "default_file_mode")]
    pub mode: u32,
}

fn default_file_mode() -> u32 {
    0o644
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFile {
    pub guest_path: String,
    pub data: Vec<u8>,
    pub mode: u32,
}

impl InlineFile {
    pub fn decode(&self) -> Result<DecodedFile> {
        self.decode_for(Backend::Firecracker)
    }

    pub fn decode_for(&self, backend: Backend) -> Result<DecodedFile> {
        check_guest_path(backend, &self.guest_path, "files.guest_path")?;
        let data = match (&self.content, &self.content_base64) {
            (Some(text), None) => text.as_bytes().to_vec(),
            (None, Some(b64)) => STANDARD
                .decode(b64)
                .with_context(|| format!("decoding base64 content for {}", self.guest_path))?,
            (Some(_), Some(_)) => {
                bail!(
                    "file {:?}: set content or content_base64, not both",
                    self.guest_path
                )
            }
            (None, None) => {
                bail!(
                    "file {:?}: content or content_base64 is required",
                    self.guest_path
                )
            }
        };
        Ok(DecodedFile {
            guest_path: self.guest_path.clone(),
            data,
            mode: self.mode & 0o7777,
        })
    }
}

// [spec:ars:req:sandbox.run]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub env: IndexMap<String, String>,
    #[serde(default)]
    pub files: Vec<InlineFile>,
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    #[serde(default)]
    pub bridges: Vec<BridgeSpec>,
    #[serde(default)]
    pub network: NetworkMode,
    #[serde(default = "default_stdio")]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

fn default_stdio() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdinInput {
    Data(Vec<u8>),
    Eof,
}

pub type OutputSink = Box<dyn FnMut(&[u8]) + Send>;

pub struct RunIo {
    pub stdin: Option<Receiver<StdinInput>>,
    pub on_stdout: OutputSink,
    pub on_stderr: OutputSink,
}

impl RunIo {
    pub fn discard() -> Self {
        Self {
            stdin: None,
            on_stdout: Box::new(|_| {}),
            on_stderr: Box::new(|_| {}),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    graceful: Arc<AtomicBool>,
    force: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn cancel(&self, force: bool) {
        self.graceful.store(true, Ordering::Release);
        if force {
            self.force.store(true, Ordering::Release);
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.graceful.load(Ordering::Acquire)
    }

    pub fn is_forced(&self) -> bool {
        self.force.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub timed_out: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRunInfo {
    pub id: String,
    pub image: String,
    pub slot: String,
    pub started_at_unix: u64,
    /// The daemon peer that started the run, unless a system principal or
    /// trusted peer did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Tenant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopAction {
    None,
    Drain,
    Force,
}

/// Ensures one graceful SIGTERM drain precedes forced power-off on cancel or
/// timeout unless the caller explicitly requests immediate force.
// [spec:ars:req:sandbox.run]
#[derive(Debug)]
pub struct StopController {
    deadline: Instant,
    grace: Duration,
    drain_sent: Option<Instant>,
    timed_out: bool,
    cancelled: bool,
    forced: bool,
}

impl StopController {
    pub fn new(deadline: Instant, grace: Duration) -> Self {
        Self {
            deadline,
            grace,
            drain_sent: None,
            timed_out: false,
            cancelled: false,
            forced: false,
        }
    }

    pub fn step(&mut self, now: Instant, token: &CancelToken) -> StopAction {
        if token.is_forced() {
            self.cancelled = true;
            if !self.forced {
                self.forced = true;
                return StopAction::Force;
            }
            return StopAction::None;
        }
        if self.drain_sent.is_none() {
            if token.is_cancelled() {
                self.cancelled = true;
                self.drain_sent = Some(now);
                return StopAction::Drain;
            }
            if now >= self.deadline {
                self.timed_out = true;
                self.drain_sent = Some(now);
                return StopAction::Drain;
            }
        }
        if let Some(since) = self.drain_sent
            && !self.forced
            && now.duration_since(since) >= self.grace
        {
            self.forced = true;
            return StopAction::Force;
        }
        StopAction::None
    }

    pub fn timed_out(&self) -> bool {
        self.timed_out
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled
    }

    pub fn forced(&self) -> bool {
        self.forced
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedRun {
    pub image: String,
    pub command: Option<Vec<String>>,
    pub env: Vec<(String, String)>,
    pub files: Vec<DecodedFile>,
    pub volumes: Vec<VolumeMount>,
    pub bridges: Vec<ResolvedBridge>,
    pub network: ResolvedNetwork,
    pub stdio: bool,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub timeout: Duration,
    pub scratch_bytes: u64,
    pub io_engine: IoEngine,
}

// [spec:ars:req:sandbox.run]
pub fn validate_request(config: &Config, request: &RunRequest) -> Result<ValidatedRun> {
    let sandbox = config
        .sandbox
        .as_ref()
        .context("no [sandbox] table in config")?;
    ensure!(!request.image.trim().is_empty(), "image must be nonempty");
    if let Some(command) = &request.command {
        ensure!(
            !command.is_empty() && !command[0].is_empty(),
            "command must be nonempty when set"
        );
    } else if matches!(
        config.backend,
        Backend::Crabapple | Backend::WindowsHyperv | Backend::WindowsKvm
    ) && config.windows_kvm.uvm_image.is_none()
    {
        bail!(
            "{:?} sandbox runs require an explicit command",
            config.backend
        );
    }

    let vcpus = match request.vcpus {
        Some(v) => validate_vm_vcpus(config.backend, Some(v), v, "run")?,
        None => sandbox.vcpus(),
    };
    let memory_mib = match request.memory_mib {
        Some(m) => {
            validate_vm_memory_mib(config.backend, m, "run")?;
            m
        }
        None => sandbox.memory_mib(),
    };
    let timeout_secs = request.timeout_secs.unwrap_or(sandbox.timeout_secs);
    ensure!(timeout_secs >= 1, "timeout_secs must be at least 1");

    let mut seen_files = HashSet::new();
    let mut files = Vec::with_capacity(request.files.len());
    for f in &request.files {
        let decoded = f.decode_for(config.backend)?;
        ensure!(
            seen_files.insert(decoded.guest_path.clone()),
            "duplicate inline file path {:?}",
            decoded.guest_path
        );
        files.push(decoded);
    }

    let mut seen_vol_names = HashSet::new();
    let mut seen_vol_paths = HashSet::new();
    let mut volumes = request.volumes.clone();
    for v in &volumes {
        validate_name(&v.name)?;
        check_guest_path(config.backend, &v.guest_path, "volumes.guest_path")?;
        ensure!(
            v.size_mib >= 16,
            "volume {:?}: size_mib must be at least 16",
            v.name
        );
        ensure!(
            seen_vol_names.insert(v.name.clone()),
            "duplicate volume name {:?}",
            v.name
        );
        ensure!(
            seen_vol_paths.insert(v.guest_path.clone()),
            "duplicate volume mount path {:?}",
            v.guest_path
        );
    }
    // Acquire locks in canonical order so concurrent multi-volume runs cannot deadlock.
    volumes.sort_by(|a, b| a.name.cmp(&b.name));

    let bridges = resolve_bridges(&request.bridges, &sandbox.bridges)?;
    let network = ResolvedNetwork::resolve(&request.network)?;

    Ok(ValidatedRun {
        image: request.image.clone(),
        command: request.command.clone(),
        env: request
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        files,
        volumes,
        bridges,
        network,
        stdio: request.stdio,
        vcpus,
        memory_mib,
        timeout: Duration::from_secs(timeout_secs),
        scratch_bytes: sandbox.scratch.0,
        io_engine: sandbox.io_engine,
    })
}

struct ActiveRun {
    cancel: CancelToken,
    info: ActiveRunInfo,
}

/// Manages concurrent on-demand sandboxes, dynamic slot leases, volume locks,
/// and active run cancellation tokens.
// [spec:ars:req:sandbox.run]
pub struct SandboxManager {
    config: Arc<Config>,
    slots: SlotAllocator,
    volumes: VolumeStore,
    active: Mutex<HashMap<String, ActiveRun>>,
    #[cfg(unix)]
    linux_init_path: Option<PathBuf>,
    #[cfg(unix)]
    linux_init: Mutex<Option<Arc<Vec<u8>>>>,
    #[cfg(unix)]
    ssh_agents: Mutex<slot::SshAgents>,
    next_id: AtomicU64,
}

struct ActiveRunGuard<'a> {
    active: &'a Mutex<HashMap<String, ActiveRun>>,
    id: String,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

impl SandboxManager {
    // [spec:ars:req:host.config.uid-accounts]
    pub fn new(config: Arc<Config>) -> Result<Self> {
        let sandbox = config
            .sandbox
            .as_ref()
            .context("no [sandbox] table in config")?;
        #[cfg(target_os = "linux")]
        config.check_host_accounts()?;
        let slots = SlotAllocator::new(config.slots.len() as u32, sandbox.max_concurrent);
        let volumes = VolumeStore::new(&config.state_dir);
        #[cfg(unix)]
        let linux_init_path = config.firecracker.init.clone();
        Ok(Self {
            config,
            slots,
            volumes,
            active: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            linux_init_path,
            #[cfg(unix)]
            linux_init: Mutex::new(None),
            #[cfg(unix)]
            ssh_agents: Mutex::new(slot::SshAgents::default()),
            next_id: AtomicU64::new(1),
        })
    }

    /// Set an explicit static Linux guest init binary path for library embedders.
    #[cfg(unix)]
    pub fn with_linux_init(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.linux_init_path = Some(path.into());
        *self.linux_init.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self
    }

    /// Ignores `path`: non-Unix hosts never build a Linux guest initramfs.
    #[cfg(not(unix))]
    pub fn with_linux_init(self, path: impl Into<std::path::PathBuf>) -> Self {
        let _ = path.into();
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The shared volumes, which runs started with `Scope::All` mount.
    pub fn volumes(&self) -> &VolumeStore {
        &self.volumes
    }

    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn volumes_in(&self, scope: &Scope) -> VolumeStore {
        match scope.tenant() {
            Some(tenant) => self.volumes.for_tenant(tenant),
            None => self.volumes.clone(),
        }
    }

    pub fn cancel(&self, id: &str, force: bool) -> bool {
        self.cancel_in(&Scope::All, id, force)
    }

    /// Cancel a run the scope reaches; any other run is reported missing,
    /// so a peer learns nothing of runs it does not own.
    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn cancel_in(&self, scope: &Scope, id: &str, force: bool) -> bool {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(id) {
            Some(run) if scope.reaches(run.info.owner.as_ref()) => {
                run.cancel.cancel(force);
                true
            }
            _ => false,
        }
    }

    pub fn cancel_all(&self, force: bool) {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        for run in guard.values() {
            run.cancel.cancel(force);
        }
    }

    pub fn list_runs(&self) -> Vec<ActiveRunInfo> {
        self.list_runs_in(&Scope::All)
    }

    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn list_runs_in(&self, scope: &Scope) -> Vec<ActiveRunInfo> {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let mut runs: Vec<ActiveRunInfo> = guard
            .values()
            .filter(|r| scope.reaches(r.info.owner.as_ref()))
            .map(|r| r.info.clone())
            .collect();
        runs.sort_by(|a, b| a.id.cmp(&b.id));
        runs
    }

    #[cfg(unix)]
    fn load_linux_init(&self) -> Result<Arc<Vec<u8>>> {
        let mut guard = self.linux_init.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(init) = guard.as_ref() {
            return Ok(init.clone());
        }
        let path = self
            .linux_init_path
            .as_deref()
            .unwrap_or(std::path::Path::new("/proc/self/exe"));
        let init = fs::read(path)
            .with_context(|| format!("reading guest init binary {}", path.display()))?;
        elf::check_static(&init)?;
        let init = Arc::new(init);
        *guard = Some(init.clone());
        Ok(init)
    }

    // [spec:ars:req:sandbox.run]
    pub fn run_ephemeral(
        &self,
        request: &RunRequest,
        io: RunIo,
        on_started: impl FnOnce(&str),
    ) -> Result<RunOutcome> {
        self.run_ephemeral_in(&Scope::All, request, io, on_started)
    }

    /// Run on behalf of a scope: the run belongs to its tenant, if any, and
    /// mounts that tenant's volumes.
    // [spec:ars:req:sandbox.run]
    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn run_ephemeral_in(
        &self,
        scope: &Scope,
        request: &RunRequest,
        io: RunIo,
        on_started: impl FnOnce(&str),
    ) -> Result<RunOutcome> {
        let validated = validate_request(&self.config, request)?;
        let slot_lease = self.slots.acquire()?;

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let run_id = format!("run-{seq}-{}", slot_lease.name);
        let cancel = CancelToken::default();
        let started_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        {
            self.active
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    run_id.clone(),
                    ActiveRun {
                        cancel: cancel.clone(),
                        info: ActiveRunInfo {
                            id: run_id.clone(),
                            image: validated.image.clone(),
                            slot: slot_lease.name.clone(),
                            started_at_unix,
                            owner: scope.tenant().cloned(),
                        },
                    },
                );
        }
        let _active_guard = ActiveRunGuard {
            active: &self.active,
            id: run_id.clone(),
        };

        let volumes = self.volumes_in(scope);
        let mut volume_leases = Vec::with_capacity(validated.volumes.len());
        for mount in &validated.volumes {
            let lease = if self.config.backend == Backend::WindowsKvm {
                volumes.acquire_ntfs(
                    &mount.name,
                    mount.size_mib,
                    &self.config.windows_kvm.mkfs_ntfs,
                )?
            } else {
                volumes.acquire(&mount.name, mount.size_mib)?
            };
            volume_leases.push((lease, mount.guest_path.clone()));
        }

        on_started(&run_id);

        let result = match self.config.backend {
            Backend::Crabapple => {
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                {
                    crate::apple::sandbox::run(
                        &self.config,
                        &slot_lease,
                        &validated,
                        &volume_leases,
                        &self.ssh_agents,
                        io,
                        &cancel,
                    )
                }
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                {
                    let _ = (io, &cancel);
                    bail!("crabapple backend is only supported on Apple silicon macOS")
                }
            }
            Backend::Firecracker => {
                #[cfg(unix)]
                {
                    Backend::Firecracker.check_host()?;
                    let init = self.load_linux_init()?;
                    run_firecracker(
                        &self.config,
                        &slot_lease,
                        &validated,
                        &volume_leases,
                        &init,
                        &self.ssh_agents,
                        io,
                        &cancel,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = (io, &cancel);
                    bail!("firecracker backend is only supported on x86_64 Linux")
                }
            }
            Backend::WindowsContainer | Backend::WindowsHyperv => crate::windows::sandbox::run(
                &self.config,
                &slot_lease,
                &validated,
                &volume_leases,
                io,
                &cancel,
            ),
            Backend::WindowsKvm => crate::windows_kvm::sandbox::run(
                &self.config,
                &slot_lease,
                &validated,
                &volume_leases,
                io,
                &cancel,
            ),
        };

        // Release volume locks before releasing the slot lease.
        drop(volume_leases);
        drop(_active_guard);
        drop(slot_lease);
        result
    }
}

#[cfg(unix)]
struct FirecrackerCleanup {
    child: Option<Child>,
    bridges: Option<HostBridgeSet>,
    ssh_agent: Option<bao_ssh_agent::Serving>,
    ssh_agent_socket: Option<PathBuf>,
    stdio_socket: Option<PathBuf>,
    allowlist_tap: Option<String>,
    tap_addr: Option<SlotAddress>,
    jail_id_dir: PathBuf,
}

#[cfg(unix)]
impl FirecrackerCleanup {
    fn dispose(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            if child.try_wait()?.is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        if let Some(bridges) = self.bridges.take() {
            bridges.revoke();
        }
        drop(self.ssh_agent.take());
        if let Some(sock) = self.ssh_agent_socket.take() {
            let _ = fs::remove_file(sock);
        }
        if let Some(sock) = self.stdio_socket.take() {
            let _ = fs::remove_file(sock);
        }
        if let Some(tap) = self.allowlist_tap.take() {
            let _ = remove_slot_allowlist(&tap);
        }
        if let Some(addr) = self.tap_addr.take() {
            net::tap_down(&addr)?;
        }
        match fs::remove_dir_all(&self.jail_id_dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(unix)]
impl Drop for FirecrackerCleanup {
    fn drop(&mut self) {
        let _ = self.dispose();
    }
}

/// Wire `SSH_AUTH_SOCK` into the guest environment when host-side
/// `bao-ssh-agent` signing is enabled, replacing any caller-supplied value so
/// guest SSH clients always reach the host-bridged OpenBao Transit agent.
#[cfg(unix)]
fn inject_ssh_agent_env(env: &mut Vec<(String, String)>, enabled: bool) {
    if !enabled {
        return;
    }
    env.retain(|(k, _)| k != "SSH_AUTH_SOCK");
    env.push(("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()));
}

// [spec:ars:req:sandbox.run]
// [spec:ars:req:runtime.guest.ssh-agent]
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_firecracker(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    init: &[u8],
    ssh_agents: &Mutex<slot::SshAgents>,
    mut io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    let kernel = images::current_kernel(config)?.context("kernel image is not installed")?;
    let image = images::current_image(config, &validated.image)?
        .with_context(|| format!("image {} is not installed", validated.image))?;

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

    let uid = config.uid_base + slot.index;
    let addr = config.network.subnet.slot(slot.index)?;
    let hostname = vm::guest_hostname(&slot::host_name(), &slot.name);
    let jail = slot.jail(config);

    let mut cleanup = FirecrackerCleanup {
        child: None,
        bridges: None,
        ssh_agent: None,
        ssh_agent_socket: None,
        stdio_socket: None,
        allowlist_tap: None,
        tap_addr: None,
        jail_id_dir: jail.id_dir.clone(),
    };

    let _ = fs::remove_dir_all(&jail.id_dir);
    fs::create_dir_all(&jail.root)?;
    let in_jail = |name: &str| jail.root.join(name);

    let link = |from: PathBuf, to: PathBuf| {
        fs::hard_link(&from, &to).with_context(|| {
            format!(
                "could not hard-link {} into the jail; {} must be one filesystem",
                from.display(),
                config.state_dir.display()
            )
        })
    };
    link(kernel.dir.join(KERNEL_FILE), in_jail(jail::KERNEL))?;
    link(image.dir.join(ROOTFS_FILE), in_jail(jail::ROOTFS))?;

    slot::make_ext4(
        &in_jail(jail::SCRATCH),
        validated.scratch_bytes,
        SCRATCH_LABEL,
    )?;
    chown(in_jail(jail::SCRATCH), Some(uid), Some(uid))?;

    let mut volume_jail_paths = Vec::with_capacity(volumes.len());
    let mut guest_volumes = Vec::with_capacity(volumes.len());
    for (i, (lease, guest_path)) in volumes.iter().enumerate() {
        let name = format!("vol-{i:02}.img");
        chown(&lease.path, Some(uid), Some(uid))?;
        link(lease.path.clone(), in_jail(&name))?;
        volume_jail_paths.push(name);
        guest_volumes.push(GuestVolume {
            label: lease.label.clone(),
            guest_path: guest_path.clone(),
            root: None,
        });
    }

    let dns = match &validated.network {
        ResolvedNetwork::None => vec![],
        ResolvedNetwork::Egress | ResolvedNetwork::Allowlist(_) => {
            if config.network.dns.is_empty() {
                net::host_resolvers()?
            } else {
                config.network.dns.clone()
            }
        }
    };

    let ssh_agent_enabled = config.ssh_agent.is_some();
    let mut env = image.meta.env.clone();
    env.extend(validated.env.iter().cloned());
    inject_ssh_agent_env(&mut env, ssh_agent_enabled);

    let mut guest_files: Vec<GuestFile> = config
        .files
        .iter()
        .map(|f| f.guest.clone().into())
        .collect();
    let mut file_sources: Vec<initramfs::FileSource<'_>> = config
        .files
        .iter()
        .map(|f| initramfs::FileSource::Host(f.host.as_path()))
        .collect();
    for f in &validated.files {
        guest_files.push(f.guest_path.clone().into());
        file_sources.push(initramfs::FileSource::Inline {
            data: &f.data,
            mode: f.mode,
        });
    }

    let guest = GuestConfig {
        hostname: hostname.clone(),
        dns: dns.clone(),
        env,
        agent: command,
        cache_paths: vec![],
        cache_drive: false,
        files: guest_files,
        discard: validated.io_engine == IoEngine::Sync,
        ssh_agent: ssh_agent_enabled,
        user: image.meta.user.clone(),
        working_dir: image.meta.working_dir.clone(),
        // Always enable vsock stdio for ephemeral runs so the guest reports
        // its exact exit code and resets immediately without FAIL_DELAY.
        stdio: true,
        bridges: validated.bridges.iter().map(|b| b.guest.clone()).collect(),
        volumes: guest_volumes,
        info: VmInfo {
            slot: slot.name.clone(),
            host: slot::host_name(),
            image: image.meta.image.clone(),
            kernel: kernel.meta.image.clone(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        },
        unit: None,
    };

    let initrd = in_jail(jail::INITRD);
    {
        let out = BufWriter::new(File::create(&initrd)?);
        initramfs::write(out, init, &guest, &file_sources)?;
    }
    chown(&initrd, Some(uid), Some(uid))?;
    fs::set_permissions(&initrd, fs::Permissions::from_mode(0o400))?;

    let nic_addr = match &validated.network {
        ResolvedNetwork::None => None,
        ResolvedNetwork::Egress | ResolvedNetwork::Allowlist(_) => Some(&addr),
    };
    let boot_args = vm::boot_args(nic_addr, &hostname, &dns, &config.kernel.args);
    let vm_config = vm::firecracker_machine(&MachineSpec {
        vcpus: validated.vcpus,
        memory_mib: validated.memory_mib,
        io_engine: validated.io_engine,
        addr: nic_addr,
        boot_args: &boot_args,
        cache_drive: false,
        volumes: &volume_jail_paths,
        vsock: true,
    });
    fs::write(
        in_jail(jail::VM_CONFIG),
        serde_json::to_vec_pretty(&vm_config)?,
    )?;

    let stdio_path = in_jail(&jail::vsock_listener(STDIO_VSOCK_PORT));
    let _ = fs::remove_file(&stdio_path);
    let stdio_listener = UnixListener::bind(&stdio_path)
        .with_context(|| format!("listening at {}", stdio_path.display()))?;
    chown(&stdio_path, Some(uid), Some(uid))?;
    fs::set_permissions(&stdio_path, fs::Permissions::from_mode(0o600))?;
    stdio_listener.set_nonblocking(true)?;
    cleanup.stdio_socket = Some(stdio_path);

    if ssh_agent_enabled {
        let mut agents = ssh_agents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((background, agent)) = agents.agent_for_name(config, &slot.name)? {
            let ssh_path = in_jail(&jail::vsock_listener(SSH_AGENT_PORT));
            let _ = fs::remove_file(&ssh_path);
            let ssh_listener = UnixListener::bind(&ssh_path)
                .with_context(|| format!("listening at {}", ssh_path.display()))?;
            chown(&ssh_path, Some(uid), Some(uid))?;
            fs::set_permissions(&ssh_path, fs::Permissions::from_mode(0o600))?;
            cleanup.ssh_agent = Some(background.serve(ssh_listener, agent)?);
            cleanup.ssh_agent_socket = Some(ssh_path);
        }
    }

    let bridge_entries: Vec<(PathBuf, _)> = validated
        .bridges
        .iter()
        .enumerate()
        .map(|(i, b)| {
            (
                in_jail(&jail::vsock_listener(BRIDGE_VSOCK_BASE + i as u32)),
                b.host.clone(),
            )
        })
        .collect();
    if !bridge_entries.is_empty() {
        cleanup.bridges = Some(HostBridgeSet::bind_unix_relays(
            &bridge_entries,
            Some((uid, uid)),
        )?);
    }

    if nic_addr.is_some() {
        net::tap_up(&addr, uid)?;
        cleanup.tap_addr = Some(addr.clone());
        if let ResolvedNetwork::Allowlist(cidrs) = &validated.network {
            apply_slot_allowlist(&addr.tap, cidrs, &dns)?;
            cleanup.allowlist_tap = Some(addr.tap.clone());
        }
    }

    let vm_done = Arc::new(AtomicBool::new(false));
    let stdio_exit = Arc::new(Mutex::new(None::<i32>));
    let stdin_rx = io.stdin.take();
    let mut on_stdout = std::mem::replace(&mut io.on_stdout, Box::new(|_| {}));
    let mut on_stderr = std::mem::replace(&mut io.on_stderr, Box::new(|_| {}));
    let forward_stdio = validated.stdio;

    let vm_done_bg = vm_done.clone();
    let stdio_exit_bg = stdio_exit.clone();
    let stdio_thread: JoinHandle<()> = thread::spawn(move || {
        let stream = loop {
            if vm_done_bg.load(Ordering::Acquire) {
                return;
            }
            match stdio_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        };
        let _ = stream.set_nonblocking(false);
        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        let mut reader = stream;
        let stdin_handle = thread::spawn(move || {
            if forward_stdio && let Some(rx) = stdin_rx {
                while let Ok(input) = rx.recv() {
                    let frame = match input {
                        StdinInput::Data(bytes) => StdioFrame::Stdin(bytes),
                        StdinInput::Eof => StdioFrame::StdinEof,
                    };
                    let is_eof = matches!(frame, StdioFrame::StdinEof);
                    if write_frame(&mut writer, &frame).is_err() || is_eof {
                        return;
                    }
                }
            }
            let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
        });
        while let Ok(Some(frame)) = read_frame(&mut reader) {
            match frame {
                StdioFrame::Stdout(bytes) if forward_stdio => on_stdout(&bytes),
                StdioFrame::Stderr(bytes) if forward_stdio => on_stderr(&bytes),
                StdioFrame::Exit(code) => {
                    *stdio_exit_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                    break;
                }
                _ => {}
            }
        }
        drop(stdin_handle);
    });

    let args = slot::jailer_args(config, &slot.name, uid, &jail);
    // Standard output is the guest's console, which a run does not keep.
    let mut child = signals::unblocked(&mut Command::new(&config.firecracker.jailer))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", config.firecracker.jailer.display()))?;
    let stderr = child.stderr.take().map(console::tail);
    cleanup.child = Some(child);
    info!("sandbox {}: booted {}", slot.name, image.meta.image);

    let api_sock = in_jail(jail::API_SOCKET);
    let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DRAIN_GRACE);
    let mut drain_pending = false;
    let vm_status = loop {
        if let Some(child) = cleanup.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            break status;
        }
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                drain_pending = !firecracker::send_ctrl_alt_del(&api_sock);
            }
            StopAction::Force => {
                if let Some(child) = cleanup.child.as_mut() {
                    let _ = child.kill();
                }
            }
            StopAction::None => {
                if drain_pending && firecracker::send_ctrl_alt_del(&api_sock) {
                    drain_pending = false;
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    };

    vm_done.store(true, Ordering::Release);
    cleanup.dispose()?;
    let _ = stdio_thread.join();
    let stderr = stderr.and_then(|t| t.join().ok()).unwrap_or_default();

    let reported = *stdio_exit.lock().unwrap_or_else(|e| e.into_inner());
    Ok(RunOutcome {
        exit_code: run_exit_code(reported, &stop_ctrl, vm_status, &stderr)?,
        timed_out: stop_ctrl.timed_out(),
        cancelled: stop_ctrl.cancelled(),
    })
}

/// The guest's exit code, as it reported it, or else what stopping the VM
/// stands for. A run that ended unreported with nothing stopping it is an
/// error, which quotes Firecracker's standard error: its process may never
/// have run, so a clean exit of Firecracker's, a guest reset, is no success.
// [spec:ars:req:sandbox.run]
// [spec:ars:req:sandbox.run.unreported-exit]
#[cfg(unix)]
fn run_exit_code(
    reported: Option<i32>,
    stop: &StopController,
    vm: ExitStatus,
    stderr: &str,
) -> Result<i32> {
    let why = match reported {
        Some(code) => return Ok(code),
        None if stop.forced() => return Ok(137),
        None if stop.cancelled() || stop.timed_out() => return Ok(143),
        None if vm.success() => "the VM reset".to_string(),
        None => format!("Firecracker exited with {vm}"),
    };
    if stderr.is_empty() {
        bail!("{why} before the guest reported an exit status")
    }
    bail!("{why} before the guest reported an exit status: {stderr}")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::sandbox::io::GuestEndpoint;

    fn sample_config() -> Config {
        Config::parse(
            r#"
[runner]
command = ["/bin/true"]

[sandbox]
max_concurrent = 2
timeout_secs = 60

[sandbox.bridges.doop-mcp]
kind = "tcp"
port = 4400

[pools.linux]
image = "ghcr.io/example/worker:latest"
count = 3
memory = "2G"
"#,
            Path::new("c.toml"),
            8,
        )
        .unwrap()
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn slot_allocator_isolates_and_reuses_slots() {
        let cfg = sample_config();
        let alloc = SlotAllocator::new(cfg.slots.len() as u32, 2);

        let a = alloc.acquire().unwrap();
        let b = alloc.acquire().unwrap();
        assert_eq!(a.index, 3);
        assert_eq!(b.index, 4);
        assert_eq!(a.name, "sandbox-1");
        assert_eq!(b.name, "sandbox-2");
        assert!(alloc.acquire().is_err());

        drop(a);
        let c = alloc.acquire().unwrap();
        assert_eq!(c.index, 3);
        assert_eq!(c.name, "sandbox-1");
    }

    // [spec:ars:req:sandbox.jails/test]
    #[test]
    fn lease_paths_avoid_a_pool_named_sandbox() {
        let cfg = Config::parse(
            r#"
[runner]
command = ["/bin/true"]

[sandbox]
max_concurrent = 2

[pools.sandbox]
image = "ghcr.io/example/worker:latest"
count = 2
memory = "2G"
"#,
            Path::new("c.toml"),
            8,
        )
        .unwrap();
        let alloc = SlotAllocator::new(cfg.slots.len() as u32, 2);
        let leases = [alloc.acquire().unwrap(), alloc.acquire().unwrap()];
        assert!(
            leases
                .iter()
                .all(|l| cfg.slots.iter().any(|s| s.name == l.name)),
            "the leases reuse the slots' names, so only their paths can keep them apart"
        );

        let apart = |slot: &Path, lease: &Path| {
            assert!(
                !slot.starts_with(lease) && !lease.starts_with(slot),
                "{} and {} overlap",
                slot.display(),
                lease.display()
            );
        };
        for slot in &cfg.slots {
            for lease in &leases {
                #[cfg(unix)]
                {
                    let slot_jail = slot::jail_paths_for_name(&cfg, &slot.name);
                    let lease_jail = lease.jail(&cfg);
                    apart(&slot_jail.id_dir, &lease_jail.id_dir);
                    apart(&slot_jail.base, &lease_jail.base);
                }
                apart(
                    &crate::windows::runtime::boot_dir_for(&cfg, &slot.name),
                    &lease.boot_dir(&cfg),
                );
                apart(
                    &crate::windows_kvm::runtime::boot_dir_for_slot(&cfg, &slot.name),
                    &lease.boot_dir(&cfg),
                );
                apart(
                    &crate::slot::ssh_agent_socket(&cfg, &slot.name),
                    &lease.ssh_agent_socket(&cfg),
                );
            }
        }
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn request_validation_checks_sandbox_limits() {
        let cfg = sample_config();
        let valid = RunRequest {
            image: "ghcr.io/example/worker:latest".into(),
            command: Some(vec!["/bin/sh".into(), "-c".into(), "echo hi".into()]),
            env: IndexMap::from([("A".into(), "1".into())]),
            files: vec![
                InlineFile {
                    guest_path: "/tmp/a.txt".into(),
                    content: Some("hello".into()),
                    content_base64: None,
                    mode: 0o600,
                },
                InlineFile {
                    guest_path: "/tmp/b.bin".into(),
                    content: None,
                    content_base64: Some(STANDARD.encode(b"\x00\xff")),
                    mode: 0o644,
                },
            ],
            volumes: vec![
                VolumeMount {
                    name: "tenant_z".into(),
                    guest_path: "/home/z".into(),
                    size_mib: 64,
                },
                VolumeMount {
                    name: "tenant_a".into(),
                    guest_path: "/home/a".into(),
                    size_mib: 64,
                },
            ],
            bridges: vec![BridgeSpec {
                name: "doop-mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
            }],
            network: NetworkMode::None,
            stdio: true,
            vcpus: Some(2),
            memory_mib: Some(512),
            timeout_secs: Some(30),
        };
        let out = validate_request(&cfg, &valid).unwrap();
        assert_eq!(out.files[0].data, b"hello");
        assert_eq!(out.files[1].data, b"\x00\xff");
        assert_eq!(out.volumes[0].name, "tenant_a");
        assert_eq!(out.volumes[1].name, "tenant_z");
        assert_eq!(out.network, ResolvedNetwork::None);

        let mut bad_file = valid.clone();
        bad_file.files[0].guest_path = "../escape".into();
        assert!(validate_request(&cfg, &bad_file).is_err());

        let mut bad_bridge = valid.clone();
        bad_bridge.bridges[0].name = "disallowed".into();
        assert!(validate_request(&cfg, &bad_bridge).is_err());

        let mut bad_vcpus = valid.clone();
        bad_vcpus.vcpus = Some(3);
        assert!(validate_request(&cfg, &bad_vcpus).is_err());

        let mut dup_vol = valid.clone();
        dup_vol.volumes[1].name = "tenant_z".into();
        assert!(validate_request(&cfg, &dup_vol).is_err());
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn stop_controller_drains_once_before_forcing() {
        let start = Instant::now();
        let grace = Duration::from_secs(10);
        let token = CancelToken::default();

        let mut on_timeout = StopController::new(start + Duration::from_secs(5), grace);
        assert_eq!(
            on_timeout.step(start + Duration::from_secs(4), &token),
            StopAction::None
        );
        assert_eq!(
            on_timeout.step(start + Duration::from_secs(5), &token),
            StopAction::Drain
        );
        assert!(on_timeout.timed_out());
        assert!(!on_timeout.cancelled());
        assert_eq!(
            on_timeout.step(start + Duration::from_secs(14), &token),
            StopAction::None
        );
        assert_eq!(
            on_timeout.step(start + Duration::from_secs(15), &token),
            StopAction::Force
        );
        assert!(on_timeout.forced());

        let mut on_cancel = StopController::new(start + Duration::from_secs(60), grace);
        token.cancel(false);
        assert_eq!(
            on_cancel.step(start + Duration::from_secs(1), &token),
            StopAction::Drain
        );
        assert!(on_cancel.cancelled());
        assert!(!on_cancel.timed_out());
        assert_eq!(
            on_cancel.step(start + Duration::from_secs(2), &token),
            StopAction::None
        );
        token.cancel(true);
        assert_eq!(
            on_cancel.step(start + Duration::from_secs(3), &token),
            StopAction::Force
        );
        assert_eq!(
            on_cancel.step(start + Duration::from_secs(4), &token),
            StopAction::None
        );
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[cfg(unix)]
    #[test]
    fn unreported_exits_fail_unless_the_run_was_stopped() {
        use std::os::unix::process::ExitStatusExt;

        let (failed, clean) = (ExitStatus::from_raw(1 << 8), ExitStatus::from_raw(0));
        let running = StopController::new(Instant::now() + Duration::from_secs(60), DRAIN_GRACE);
        let said = "Jailer error: no cgroup";
        assert_eq!(run_exit_code(Some(3), &running, failed, said).unwrap(), 3);
        assert_eq!(run_exit_code(Some(0), &running, failed, said).unwrap(), 0);
        let err = run_exit_code(None, &running, clean, "").unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "the VM reset before the guest reported an exit status"
        );
        let err = run_exit_code(None, &running, clean, said).unwrap_err();
        assert!(format!("{err:#}").ends_with(said), "{err:#}");
        let err = run_exit_code(None, &running, failed, said).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "Firecracker exited with exit status: 1 before the guest reported an exit status: \
             Jailer error: no cgroup"
        );
        let err = run_exit_code(None, &running, failed, "").unwrap_err();
        assert!(
            format!("{err:#}").ends_with("reported an exit status"),
            "{err:#}"
        );

        let mut timed_out = StopController::new(Instant::now(), DRAIN_GRACE);
        let token = CancelToken::default();
        timed_out.step(Instant::now(), &token);
        assert!(timed_out.timed_out());
        assert_eq!(run_exit_code(None, &timed_out, clean, "").unwrap(), 143);
        assert_eq!(run_exit_code(None, &timed_out, failed, said).unwrap(), 143);
        token.cancel(true);
        timed_out.step(Instant::now(), &token);
        assert_eq!(run_exit_code(None, &timed_out, failed, said).unwrap(), 137);

        let mut cancelled =
            StopController::new(Instant::now() + Duration::from_secs(60), DRAIN_GRACE);
        let token = CancelToken::default();
        token.cancel(false);
        cancelled.step(Instant::now(), &token);
        assert!(cancelled.cancelled() && !cancelled.timed_out());
        assert_eq!(run_exit_code(None, &cancelled, clean, "").unwrap(), 143);
        assert_eq!(run_exit_code(Some(0), &cancelled, clean, "").unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn linux_init_override_reads_configured_static_elf() {
        let mut elf = vec![0u8; 120];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());

        let dir = std::env::temp_dir().join(format!("arsonist-init-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let init_path = dir.join("static-init");
        fs::write(&init_path, &elf).unwrap();

        let cfg = Arc::new(sample_config());
        let mgr = SandboxManager::new(cfg)
            .unwrap()
            .with_linux_init(&init_path);
        let loaded = mgr.load_linux_init().unwrap();
        assert_eq!(&*loaded, &elf);

        let parsed = Config::parse(
            &format!(
                r#"
[firecracker]
init = {:?}

[sandbox]
max_concurrent = 1

[pools.linux]
image = "ghcr.io/example/worker:latest"
count = 0
memory = "1G"
"#,
                init_path
            ),
            Path::new("c.toml"),
            4,
        )
        .unwrap();
        assert_eq!(
            parsed.firecracker.init.as_deref(),
            Some(init_path.as_path())
        );
        let mgr2 = SandboxManager::new(Arc::new(parsed)).unwrap();
        assert_eq!(&*mgr2.load_linux_init().unwrap(), &elf);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ephemeral_ssh_agent_env_injection() {
        let mut env = vec![("EXISTING".into(), "1".into())];
        inject_ssh_agent_env(&mut env, false);
        assert_eq!(env, vec![("EXISTING".into(), "1".into())]);

        env.push(("SSH_AUTH_SOCK".into(), "/tmp/stale.sock".into()));
        inject_ssh_agent_env(&mut env, true);
        assert_eq!(
            env,
            vec![
                ("EXISTING".into(), "1".into()),
                ("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()),
            ]
        );
    }

    // [spec:ars:req:sandbox.daemon.trust-domain/test]
    #[test]
    fn tenants_reach_only_their_own_runs_and_volumes() {
        let dir = std::env::temp_dir().join(format!("arsonist-tenants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = sample_config();
        cfg.state_dir = dir.clone();
        let manager = SandboxManager::new(Arc::new(cfg)).unwrap();
        let (a, b) = (Tenant::uid(1000), Tenant::uid(1001));
        let (as_a, as_b) = (Scope::Tenant(a.clone()), Scope::Tenant(b.clone()));

        let mut tokens = HashMap::new();
        for (id, owner) in [("run-a", Some(&a)), ("run-b", Some(&b)), ("run-root", None)] {
            let cancel = CancelToken::default();
            tokens.insert(id, cancel.clone());
            let info = ActiveRunInfo {
                id: id.into(),
                image: "img".into(),
                slot: "sandbox-1".into(),
                started_at_unix: 0,
                owner: owner.cloned(),
            };
            manager
                .active
                .lock()
                .unwrap()
                .insert(id.into(), ActiveRun { cancel, info });
        }
        let ids = |scope: &Scope| -> Vec<String> {
            manager
                .list_runs_in(scope)
                .into_iter()
                .map(|r| r.id)
                .collect()
        };
        assert_eq!(ids(&as_a), ["run-a"]);
        assert_eq!(ids(&Scope::All), ["run-a", "run-b", "run-root"]);
        assert!(!manager.cancel_in(&as_b, "run-a", true));
        assert!(!manager.cancel_in(&as_b, "run-root", true));
        assert!(!tokens["run-a"].is_cancelled() && !tokens["run-root"].is_cancelled());
        assert!(manager.cancel_in(&as_a, "run-a", false));
        assert!(
            manager.cancel("run-b", false),
            "in-process callers reach every run"
        );
        assert!(tokens["run-a"].is_cancelled() && tokens["run-b"].is_cancelled());

        let lease = manager
            .volumes_in(&as_a)
            .acquire_with("data", "av-test", |p| Ok(std::fs::write(p, b"a")?))
            .unwrap();
        drop(lease);
        let names = |scope: &Scope| -> Vec<String> {
            let volumes = manager.volumes_in(scope).list().unwrap();
            volumes.into_iter().map(|v| v.name).collect()
        };
        assert_eq!(names(&as_a), ["data"]);
        assert!(names(&as_b).is_empty() && names(&Scope::All).is_empty());
        assert!(!manager.volumes_in(&as_b).delete("data").unwrap());
        assert!(manager.volumes_in(&as_a).delete("data").unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
