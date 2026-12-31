//! The host's config file: what pools of slots it runs, and how.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use arsonist_base::net::Subnet;
use arsonist_oci::registry::Platform;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::backend::{Arrowslit, Backend, WindowsKvm};

pub mod backend;
mod bridge;
mod host_dirs;
pub mod mesh;
pub mod port;
mod proxmox;
mod remote;
pub mod server_name;
mod socket_group;
pub mod stacks;
mod uids;

pub use arsonist_base::names::{MAX_POOL_NAME, valid_pool_name};
pub use arsonist_mesh::config::{EndpointId, Mesh, Named, NetworkDefinition, RelayUrl, Transport};
pub use bridge::{HostEndpoint, validate_host_endpoint};
#[cfg(windows)]
pub use host_dirs::{check_host_dirs, ensure_host_dir};
pub use host_dirs::{default_config_dir, is_default_config_dir};
pub use proxmox::{PbsConfig, ProxmoxConfig};
pub use remote::{RemoteConfig, RemoteHttpsConfig, RemoteIrohConfig};
pub use socket_group::SocketGroup;
pub use stacks::{StackGrant, Stacks};

#[cfg(unix)]
pub const DEFAULT_CONFIG_PATH: &str = "/etc/arsonist/config.toml";
#[cfg(windows)]
pub const DEFAULT_CONFIG_PATH: &str = r"C:\ProgramData\arsonist\config.toml";
pub const KERNEL_IMAGE: &str = "ghcr.io/necessary-nu/arsonist-kernel:latest";

const MAX_VCPUS: u32 = 32;

// [spec:ars:req:host.config+1]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub backend: Backend,
    /// Optional guest platform override (`os/arch`); defaults to the backend's
    /// default platform when omitted.
    // [spec:ars:def:macos-linux.platform.matrix]
    #[serde(default)]
    pub platform: Option<Platform>,
    #[serde(default)]
    pub crabapple: Crabapple,
    #[serde(default)]
    pub arrowslit: Arrowslit,
    #[serde(default)]
    pub windows_kvm: WindowsKvm,
    #[serde(skip)]
    pub path: PathBuf,
    /// Images, kernels, cache disks and jails. One filesystem, because VMs
    /// boot from hard links into their jails.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Slot n runs as uid and gid `uid_base + n`.
    #[serde(default = "default_uid_base")]
    pub uid_base: u32,
    #[serde(default)]
    pub firecracker: Firecracker,
    #[serde(default)]
    pub runner: Runner,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub kernel: Kernel,
    #[serde(default)]
    pub images: Images,
    #[serde(default)]
    pub tools: Tools,
    #[serde(default)]
    pub cache: Cache,
    #[serde(default)]
    pub files: Vec<SharedFile>,
    /// Unset: guests get no ssh agent.
    #[serde(default)]
    pub ssh_agent: Option<SshAgent>,
    #[serde(default)]
    pub sandbox: Option<Sandbox>,
    #[serde(default)]
    pub remote: Option<RemoteConfig>,
    #[serde(default)]
    pub proxmox: Option<ProxmoxConfig>,
    #[serde(default)]
    pub stacks: Option<Stacks>,
    /// Unset: the host is on no mesh and carries no stack networks.
    #[serde(default)]
    pub mesh: Option<Mesh>,
    #[serde(default)]
    pub networks: IndexMap<String, NetworkDefinition>,
    #[serde(default)]
    pub pools: IndexMap<String, Pool>,
    #[serde(skip)]
    pub slots: Vec<Slot>,
}

fn default_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/arsonist")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData\arsonist\state")
    }
}

fn default_uid_base() -> u32 {
    900_000
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Crabapple {
    /// The executable in the Crabapple.app that crates/crabapple/package.sh
    /// signs.
    pub executable: PathBuf,
}

impl Default for Crabapple {
    fn default() -> Self {
        Crabapple {
            executable: PathBuf::from("/Applications/Crabapple.app/Contents/MacOS/crabapple"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Firecracker {
    pub firecracker: PathBuf,
    pub jailer: PathBuf,
    /// The Linux guests' init, a static `arsonist-init` speaking this
    /// arsonist's boot protocol. Unset: `arsonist-init` beside the running
    /// executable.
    pub init: Option<PathBuf>,
}

impl Default for Firecracker {
    fn default() -> Self {
        Firecracker {
            firecracker: PathBuf::from("/usr/local/bin/firecracker"),
            jailer: PathBuf::from("/usr/local/bin/jailer"),
            init: None,
        }
    }
}

/// Default workload settings inherited by every pool unless overridden.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Runner {
    /// Guest argv for one job.
    pub command: Vec<String>,
    pub env: IndexMap<String, String>,
    /// Host files read fresh and trimmed on every boot into guest env vars.
    pub env_files: IndexMap<String, PathBuf>,
    /// Host command run before each boot to supply per-boot command/env JSON.
    pub prepare: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Network {
    pub subnet: Subnet,
    /// Empty: the host's own upstream resolvers, read at every boot.
    pub dns: Vec<Ipv4Addr>,
    /// The interface guests reach the internet through. Unset: the default
    /// route's, when `network up` runs.
    pub uplink: Option<String>,
}

impl Default for Network {
    fn default() -> Self {
        Network {
            subnet: "172.30.0.0/16".parse().expect("a valid subnet"),
            dns: vec![],
            uplink: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Kernel {
    pub image: String,
    /// Appended to the kernel command line.
    pub args: String,
    /// Path to the static `arsonist-init` binary for Linux guests. Unset:
    /// falls back to `firecracker.init` or `arsonist-init` beside `arsonist`.
    pub init: Option<PathBuf>,
}

impl Default for Kernel {
    fn default() -> Self {
        Kernel {
            image: KERNEL_IMAGE.into(),
            args: "quiet".into(),
            init: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Images {
    /// `mkfs.erofs -z`, or "none".
    pub compression: String,
    /// Registry credentials, in the format of Docker's `config.json`.
    pub auth_file: PathBuf,
}

impl Default for Images {
    fn default() -> Self {
        #[cfg(unix)]
        let auth_file = PathBuf::from("/etc/arsonist/auth.json");
        #[cfg(windows)]
        let auth_file = PathBuf::from(r"C:\ProgramData\arsonist\auth.json");
        Images {
            compression: "lz4".into(),
            auth_file,
        }
    }
}

/// Optional host tool path overrides for Linux EROFS/ext4 tooling (used on
/// macOS when Homebrew tools are in non-standard locations, or on Linux).
// [spec:ars:req:macos-linux.images.host-tools]
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tools {
    pub mkfs_erofs: Option<PathBuf>,
    pub fsck_erofs: Option<PathBuf>,
    pub mkfs_ext4: Option<PathBuf>,
    pub e2fsck: Option<PathBuf>,
    pub dumpe2fs: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Cache {
    /// Guest paths kept on the slot's cache disk from one job to the next.
    pub paths: Vec<String>,
    pub reset_on_image_change: bool,
    /// Start the disk over at boot once it is this full.
    pub reset_usage: f64,
}

impl Default for Cache {
    fn default() -> Self {
        Cache {
            paths: vec![],
            reset_on_image_change: true,
            reset_usage: 0.9,
        }
    }
}

/// The ssh agent each guest gets. Its one key is an Ed25519 key in
/// OpenBao's transit engine, and the host signs with it for the guest, so
/// neither the key nor any OpenBao credential is ever in a VM.
// [spec:ars:def:host.config.ssh-agent]
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAgent {
    /// Such as `https://vault.example`.
    pub openbao: String,
    /// The transit key's name.
    pub key: String,
    #[serde(default = "default_transit_mount")]
    pub transit_mount: String,
    #[serde(default = "default_approle_mount")]
    pub approle_mount: String,
    /// `{"role_id": "…", "secret_id": "…"}`, read at every login, so a new
    /// secret id needs no restart.
    #[serde(default = "default_approle_file")]
    pub approle_file: PathBuf,
}

impl SshAgent {
    pub fn transit(&self) -> Result<bao_ssh_agent::Transit> {
        let login = bao_ssh_agent::Login::AppRole {
            mount: self.approle_mount.clone(),
            file: self.approle_file.clone(),
        };
        let openbao = bao_ssh_agent::OpenBao::new(&self.openbao, login)?;
        Ok(bao_ssh_agent::Transit::new(
            openbao,
            &self.transit_mount,
            &self.key,
        ))
    }
}

fn default_transit_mount() -> String {
    "transit".into()
}

fn default_approle_mount() -> String {
    "approle".into()
}

fn default_approle_file() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/arsonist/openbao-approle.json")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData\arsonist\openbao-approle.json")
    }
}

/// A host file or directory copied into every guest's memory and bound at
/// `guest`, read at every boot.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFile {
    pub host: PathBuf,
    pub guest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum IoEngine {
    Sync,
    Async,
}

/// What a peer of `arsonist serve` reaches besides its own runs and volumes.
// [spec:ars:req:sandbox.daemon.trust-domain]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonTrust {
    /// Nothing: each peer reaches only the runs it started and its own
    /// volumes, however many peers are allowed.
    #[default]
    PerPeer,
    /// Everything: the configuration declares every allowed peer a mutually
    /// trusted administrator of every run and the shared volumes.
    Shared,
}

/// On-demand ephemeral sandbox settings (`arsonist run` and `arsonist serve`).
// [spec:ars:req:sandbox.run]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sandbox {
    /// Default guest platform for sandbox runs; inherits top-level `platform`
    /// or the backend default when unset.
    // [spec:ars:def:macos-linux.platform.matrix]
    pub platform: Option<Platform>,
    pub socket: PathBuf,
    /// The group that owns the socket, which stays mode 0660. Unset: the
    /// group the socket is created with.
    // [spec:ars:req:sandbox.daemon.socket-group]
    pub socket_group: Option<SocketGroup>,
    pub max_concurrent: u32,
    pub allowed_uids: Vec<u32>,
    /// Peer UIDs whose runs get the host's SSH signing agent, besides root
    /// and the daemon's own UID. Empty: no other peer's.
    // [spec:ars:req:sandbox.run.ssh-agent-grant]
    pub ssh_agent_peers: Vec<u32>,
    /// Peer UIDs permitted to execute image build steps through the daemon,
    /// besides root and the daemon's own UID.
    // [spec:ars:req:build.step.isolation]
    pub build_peers: Vec<u32>,
    /// Canonical references, `*` for any run of characters, that runs and
    /// pulls are limited to; empty: runs of any installed image, and pulls
    /// by system principals and trusted peers only.
    // [spec:ars:req:sandbox.daemon.images]
    pub images: Vec<String>,
    /// Allowed client Windows SIDs (for example `S-1-5-21-...` or `BA`) on the
    /// named-pipe listener.
    pub allowed_sids: Vec<String>,
    pub bridges: IndexMap<String, HostEndpoint>,
    /// A run's vCPUs and memory unless it asks for others.
    pub vcpus: Option<u32>,
    pub memory: Option<Size>,
    /// The most vCPUs and memory a run may ask for; `vcpus` and `memory`
    /// unless set.
    pub max_vcpus: Option<u32>,
    pub max_memory: Option<Size>,
    pub scratch: Size,
    pub io_engine: IoEngine,
    pub timeout_secs: u64,
    /// Connections `arsonist serve` reads, refuses or answers at once.
    pub max_requests: u32,
    /// Runs `arsonist serve` streams at once; twice `max_concurrent` unless
    /// set, so a caller starting its next run while the last one's handler
    /// is still closing is not turned away.
    pub max_streams: Option<u32>,
    /// Seconds a peer has to send its request line, headers and body.
    pub request_timeout_secs: u64,
    pub trust: DaemonTrust,
}

impl Default for Sandbox {
    fn default() -> Self {
        #[cfg(unix)]
        let socket = PathBuf::from("/run/arsonist/daemon.sock");
        #[cfg(windows)]
        let socket = PathBuf::from(r"\\.\pipe\arsonist");
        Self {
            platform: None,
            socket,
            socket_group: None,
            max_concurrent: 4,
            allowed_uids: Vec::new(),
            ssh_agent_peers: Vec::new(),
            build_peers: Vec::new(),
            images: Vec::new(),
            allowed_sids: Vec::new(),
            bridges: IndexMap::new(),
            vcpus: None,
            memory: None,
            max_vcpus: None,
            max_memory: None,
            scratch: Size(16 << 30),
            io_engine: IoEngine::Sync,
            timeout_secs: 1800,
            max_requests: 32,
            max_streams: None,
            request_timeout_secs: 10,
            trust: DaemonTrust::PerPeer,
        }
    }
}

/// Patterns are canonical references in which `*` stands for any run of
/// characters, `/` and `:` included.
// [spec:ars:req:sandbox.daemon.images]
pub fn validate_patterns(patterns: &[String]) -> Result<()> {
    for pattern in patterns {
        ensure!(
            !pattern.is_empty() && !pattern.chars().any(|c| c.is_control() || c.is_whitespace()),
            "sandbox.images: {pattern:?} is not a reference pattern"
        );
    }
    Ok(())
}

impl Sandbox {
    pub fn vcpus(&self) -> u32 {
        self.vcpus.expect("filled in by Config::parse")
    }

    pub fn memory_mib(&self) -> u64 {
        self.memory.expect("filled in by Config::parse").0 >> 20
    }

    // [spec:ars:req:sandbox.daemon.readiness]
    pub fn max_vcpus(&self) -> u32 {
        self.max_vcpus.expect("filled in by Config::parse")
    }

    // [spec:ars:req:sandbox.daemon.readiness]
    pub fn max_memory_mib(&self) -> u64 {
        self.max_memory.expect("filled in by Config::parse").0 >> 20
    }
}

// [spec:ars:syn:host.config.pool-table+3]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    #[serde(skip)]
    pub name: String,
    /// Optional guest platform for this pool; inherits top-level `platform` or
    /// the backend default when unset.
    // [spec:ars:def:macos-linux.platform.matrix]
    #[serde(default)]
    pub platform: Option<Platform>,
    pub image: String,
    pub count: u32,
    /// Defaults to the host's CPU count, capped and made even.
    pub vcpus: Option<u32>,
    pub memory: Size,
    #[serde(default = "default_scratch")]
    pub scratch: Size,
    #[serde(default = "default_cache")]
    pub cache: Size,
    #[serde(default = "default_io_engine")]
    pub io_engine: IoEngine,
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub env: IndexMap<String, String>,
    #[serde(default)]
    pub env_files: IndexMap<String, PathBuf>,
    pub prepare: Option<Vec<String>>,
}

fn default_scratch() -> Size {
    Size(64 << 30)
}

fn default_cache() -> Size {
    Size(200 << 30)
}

fn default_io_engine() -> IoEngine {
    IoEngine::Sync
}

impl Pool {
    pub fn vcpus(&self) -> u32 {
        self.vcpus.expect("filled in by Config::parse")
    }

    pub fn memory_mib(&self) -> u64 {
        self.memory.0 >> 20
    }
}

#[derive(Debug, Clone)]
pub struct Slot {
    /// `<pool>-<n>`, n from 1: the jailer id and the systemd instance.
    pub name: String,
    /// The slot's pool, as an index into `Config::pools`.
    pub pool: usize,
    /// Position across every pool, in file order. It picks the slot's
    /// addresses, tap and uid, so new pools go at the end.
    pub index: u32,
}

/// Bytes, written as `"24G"` (binary units) or a plain integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SizeRepr")]
pub struct Size(pub u64);

#[derive(Deserialize)]
#[serde(untagged, expecting = r#"a size like "24G", or bytes"#)]
enum SizeRepr {
    Bytes(i64),
    Text(String),
}

impl TryFrom<SizeRepr> for Size {
    type Error = String;

    fn try_from(repr: SizeRepr) -> Result<Size, String> {
        match repr {
            SizeRepr::Bytes(bytes) => u64::try_from(bytes)
                .ok()
                .filter(|&b| b > 0)
                .map(Size)
                .ok_or_else(|| "size must be positive".into()),
            SizeRepr::Text(text) => Size::parse(&text).map_err(|e| format!("{e:#}")),
        }
    }
}

impl Size {
    pub fn parse(text: &str) -> Result<Size> {
        let t = text.trim().to_ascii_uppercase();
        let t = t
            .strip_suffix("IB")
            .or_else(|| t.strip_suffix('B'))
            .unwrap_or(&t);
        let (num, shift) = match t.chars().last() {
            Some('K') => (&t[..t.len() - 1], 10),
            Some('M') => (&t[..t.len() - 1], 20),
            Some('G') => (&t[..t.len() - 1], 30),
            Some('T') => (&t[..t.len() - 1], 40),
            _ => (t, 0),
        };
        let value: f64 = num
            .trim()
            .parse()
            .with_context(|| format!("cannot read size {text:?}"))?;
        let bytes = (value * (1u64 << shift) as f64) as u64;
        if !(value.is_finite() && bytes > 0) {
            bail!("size {text:?} must be positive");
        }
        Ok(Size(bytes))
    }
}

/// Firecracker takes 1 or an even number of vCPUs, at most 32.
// [spec:ars:req:host.config.vm-size]
pub fn default_vcpus(host_cpus: u32) -> u32 {
    let n = host_cpus.min(MAX_VCPUS);
    if n <= 1 { 1 } else { n - n % 2 }
}

// [spec:ars:syn:host.config.guest-path]
// [spec:ars:req:windows-kvm.host.platform]
// [spec:ars:req:macos-linux.platform.validation]
pub fn check_guest_path(platform: Platform, path: &str, what: &str) -> Result<()> {
    if !platform.is_windows() {
        if !path.starts_with('/') || path == "/" || path.split('/').any(|c| c == ".." || c == ".") {
            bail!("{what}: {path:?} must be an absolute path below /, without . or ..");
        }
        return Ok(());
    }
    let bytes = path.as_bytes();
    let valid_prefix = bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !valid_prefix
        || path[3..].trim_matches(['\\', '/']).is_empty()
        || path[3..].split(['\\', '/']).any(|c| c == ".." || c == ".")
    {
        bail!(
            "{what}: {path:?} must be an absolute Windows drive path below root, without . or .."
        );
    }
    Ok(())
}

// [spec:ars:req:macos-linux.platform.validation]
pub fn validate_vm_vcpus(
    backend: Backend,
    platform: Platform,
    vcpus: Option<u32>,
    host_cpus: u32,
    field: &str,
) -> Result<u32> {
    match (backend, platform) {
        (Backend::Firecracker, _) => {
            let vcpus = vcpus.unwrap_or_else(|| default_vcpus(host_cpus));
            if vcpus == 0 || vcpus > MAX_VCPUS || (vcpus > 1 && !vcpus.is_multiple_of(2)) {
                bail!("{field}.vcpus: Firecracker takes 1 or an even number up to {MAX_VCPUS}");
            }
            Ok(vcpus)
        }
        (Backend::Crabapple, Platform::MacosArm64) => {
            let vcpus = vcpus.unwrap_or(host_cpus.max(2));
            if vcpus < 2 || vcpus > u16::MAX as u32 {
                bail!("{field}.vcpus: macOS guests require at least 2 CPUs");
            }
            Ok(vcpus)
        }
        (Backend::Crabapple, _) => {
            let vcpus = vcpus.unwrap_or(host_cpus.clamp(1, MAX_VCPUS));
            if vcpus == 0 || vcpus > u16::MAX as u32 {
                bail!("{field}.vcpus: Linux guests on Crabapple require at least 1 CPU");
            }
            Ok(vcpus)
        }
        (Backend::WindowsContainer, _) => {
            let vcpus = vcpus.unwrap_or(host_cpus.clamp(1, MAX_VCPUS));
            if vcpus == 0 || vcpus > 64 {
                bail!("{field}.vcpus: Windows containers take 1..=64 CPUs");
            }
            Ok(vcpus)
        }
        (Backend::WindowsHyperv, _) => {
            let vcpus = vcpus.unwrap_or(host_cpus.clamp(2, MAX_VCPUS));
            if !(2..=64).contains(&vcpus) {
                bail!("{field}.vcpus: Windows Hyper-V VMs require 2..=64 CPUs");
            }
            Ok(vcpus)
        }
        (Backend::WindowsKvm, _) => {
            let vcpus = vcpus.unwrap_or(host_cpus.clamp(2, MAX_VCPUS));
            if !(2..=64).contains(&vcpus) {
                bail!("{field}.vcpus: Windows KVM VMs require 2..=64 CPUs");
            }
            Ok(vcpus)
        }
    }
}

// [spec:ars:req:macos-linux.platform.validation]
pub fn validate_vm_memory_mib(
    backend: Backend,
    platform: Platform,
    memory_mib: u64,
    field: &str,
) -> Result<()> {
    if memory_mib < 128 {
        bail!("{field}.memory: at least 128M");
    }
    match (backend, platform) {
        (Backend::Crabapple, Platform::MacosArm64) if memory_mib < 4096 => {
            bail!("{field}.memory: macOS guests require at least 4G");
        }
        (Backend::WindowsContainer, _) if memory_mib < 512 => {
            bail!("{field}.memory: Windows containers require at least 512M");
        }
        (Backend::WindowsHyperv, _) if memory_mib < 2048 => {
            bail!("{field}.memory: Windows Hyper-V VMs require at least 2G");
        }
        (Backend::WindowsKvm, _) if memory_mib < 1024 => {
            bail!("{field}.memory: Windows KVM VMs require at least 1G");
        }
        _ => {}
    }
    Ok(())
}

impl Config {
    pub fn parse(text: &str, path: &Path, host_cpus: u32) -> Result<Config> {
        let mut config: Config =
            toml::from_str(text).with_context(|| format!("{}", path.display()))?;
        config.path = path.to_path_buf();
        config
            .validate(host_cpus)
            .with_context(|| format!("{}", path.display()))?;
        Ok(config)
    }

    // [spec:ars:req:host.config.uid-accounts]
    pub fn load(path: &Path) -> Result<Config> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
                "{} does not exist; `arsonist setup` writes an example",
                path.display()
            ),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
        let mut config = Config::parse(&text, path, cpus)?;
        config.path = std::path::absolute(path)?;
        #[cfg(target_os = "linux")]
        config
            .check_host_accounts()
            .with_context(|| format!("{}", path.display()))?;
        config.backend.check_host()?;
        Ok(config)
    }

    // [spec:ars:syn:host.config.pool-table+3]
    // [spec:ars:def:host.config.slot-identity]
    // [spec:ars:req:host.config.capacity]
    // [spec:ars:req:host.config.vm-size]
    // [spec:ars:req:stack.host+1]
    // [spec:ars:req:macos-linux.platform.validation]
    fn validate(&mut self, host_cpus: u32) -> Result<()> {
        if self.pools.is_empty() && self.stacks.is_none() && self.sandbox.is_none() {
            bail!("no [pools.<name>], [stacks] or [sandbox] tables");
        }
        if let Some(platform) = self.platform {
            self.backend
                .check_guest_platform(platform)
                .context("platform")?;
        }
        let default_platform = self.default_platform();
        if self.runner.command.first().is_some_and(String::is_empty) {
            bail!("runner.command: first element must be nonempty");
        }
        if self.runner.prepare.first().is_some_and(String::is_empty) {
            bail!("runner.prepare: first element must be nonempty");
        }
        if !(self.cache.reset_usage > 0.0 && self.cache.reset_usage <= 1.0) {
            bail!("cache.reset_usage: a fraction above 0, at most 1");
        }
        if self.images.compression.is_empty() {
            bail!("images.compression: a mkfs.erofs -z algorithm, or \"none\"");
        }
        for p in &self.cache.paths {
            check_guest_path(default_platform, p, "cache.paths")?;
        }
        for f in &self.files {
            check_guest_path(default_platform, &f.guest, "files.guest")?;
        }
        if let Some(agent) = &self.ssh_agent {
            bao_ssh_agent::openbao::check_address(&agent.openbao).context("ssh_agent.openbao")?;
            if agent.key.is_empty() {
                bail!("ssh_agent.key: the transit key's name");
            }
        }
        if let Some(remote) = &self.remote {
            remote.validate().context("remote")?;
        }
        if let Some(proxmox) = &self.proxmox {
            proxmox.validate().context("proxmox")?;
        }

        for (name, pool) in self.pools.iter_mut() {
            let field = format!("pools.{name}");
            if !valid_pool_name(name) {
                bail!(
                    "{field}: pool names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
                );
            }
            let pool_platform = pool.platform.unwrap_or(default_platform);
            self.backend
                .check_guest_platform(pool_platform)
                .with_context(|| format!("{field}.platform"))?;
            pool.name = name.clone();
            pool.vcpus = Some(validate_vm_vcpus(
                self.backend,
                pool_platform,
                pool.vcpus,
                host_cpus,
                &field,
            )?);
            validate_vm_memory_mib(self.backend, pool_platform, pool.memory_mib(), &field)?;
            if let Some(command) = &pool.command
                && (command.is_empty() || command[0].is_empty())
            {
                bail!("{field}.command: must be nonempty when set");
            }
            if let Some(prepare) = &pool.prepare
                && prepare.first().is_some_and(String::is_empty)
            {
                bail!("{field}.prepare: first element must be nonempty");
            }
            let effective_command = pool.command.as_deref().unwrap_or(&self.runner.command);
            let effective_prepare = pool.prepare.as_deref().unwrap_or(&self.runner.prepare);
            let needs_explicit_command = !pool_platform.is_linux()
                && (matches!(self.backend, Backend::Crabapple | Backend::WindowsHyperv)
                    || (self.backend == Backend::WindowsKvm
                        && self.windows_kvm.uvm_image.is_none()));
            if needs_explicit_command
                && effective_command.is_empty()
                && effective_prepare.is_empty()
            {
                bail!(
                    "{field}: set command or prepare (here or under [runner]) for {:?} pools",
                    self.backend
                );
            }
        }

        self.slots.clear();
        for (pool_index, pool) in self.pools.values().enumerate() {
            for n in 1..=pool.count {
                let index = self.slots.len() as u32;
                self.slots.push(Slot {
                    name: format!("{}-{n}", pool.name),
                    pool: pool_index,
                    index,
                });
            }
        }
        if let Some(sandbox) = self.sandbox.as_mut() {
            let sandbox_platform = sandbox.platform.unwrap_or(default_platform);
            self.backend
                .check_guest_platform(sandbox_platform)
                .context("sandbox.platform")?;
            if sandbox.max_concurrent == 0 {
                bail!("sandbox.max_concurrent: must be at least 1");
            }
            if sandbox.timeout_secs == 0 {
                bail!("sandbox.timeout_secs: must be at least 1");
            }
            // [spec:ars:req:sandbox.daemon.admission]
            if sandbox.max_requests == 0 {
                bail!("sandbox.max_requests: must be at least 1");
            }
            if sandbox.max_streams == Some(0) {
                bail!("sandbox.max_streams: must be at least 1");
            }
            if sandbox.request_timeout_secs == 0 {
                bail!("sandbox.request_timeout_secs: must be at least 1");
            }
            socket_group::validate(sandbox.socket_group.as_ref(), cfg!(unix))?;
            sandbox.vcpus = Some(validate_vm_vcpus(
                self.backend,
                sandbox_platform,
                sandbox.vcpus,
                host_cpus,
                "sandbox",
            )?);
            let default_mem = match (self.backend, sandbox_platform) {
                (_, p) if p.is_linux() => Size(2 << 30),
                (Backend::WindowsContainer, _) => Size(2 << 30),
                _ => Size(4 << 30),
            };
            let memory = sandbox.memory.unwrap_or(default_mem);
            validate_vm_memory_mib(self.backend, sandbox_platform, memory.0 >> 20, "sandbox")?;
            sandbox.memory = Some(memory);
            // [spec:ars:req:sandbox.daemon.readiness]
            let max_vcpus = match sandbox.max_vcpus {
                Some(max) => validate_vm_vcpus(
                    self.backend,
                    sandbox_platform,
                    Some(max),
                    host_cpus,
                    "sandbox.max",
                )?,
                None => sandbox.vcpus(),
            };
            ensure!(
                max_vcpus >= sandbox.vcpus(),
                "sandbox.max_vcpus: {max_vcpus} is fewer than sandbox.vcpus, {}",
                sandbox.vcpus()
            );
            sandbox.max_vcpus = Some(max_vcpus);
            let max_memory = sandbox.max_memory.unwrap_or(memory);
            ensure!(
                max_memory.0 >= memory.0,
                "sandbox.max_memory: less than sandbox.memory"
            );
            sandbox.max_memory = Some(max_memory);
            for (name, endpoint) in &sandbox.bridges {
                validate_host_endpoint(name, endpoint)?;
            }
            validate_patterns(&sandbox.images)?;
        }

        let sandbox_slots = self.sandbox.as_ref().map_or(0, |s| s.max_concurrent);
        let total_slots = (self.slots.len() as u32)
            .checked_add(sandbox_slots)
            .context("total slots overflow u32")?;
        if total_slots > 0 {
            let last_index = total_slots - 1;
            self.network
                .subnet
                .slot(last_index)
                .context("network.subnet")?;
            self.uid_base
                .checked_add(last_index)
                .context("uid_base leaves no room for the slots")?;
        }
        let mut taken = vec![("network.subnet", self.network.subnet)];
        if let Some(stacks) = &self.stacks {
            let first = u64::from(self.uid_base);
            stacks.validate(
                self.backend,
                self.network.subnet,
                first..first + u64::from(total_slots),
                &self.networks,
            )?;
            taken.push(("stacks.subnet", stacks.subnet));
        }
        arsonist_mesh::config::validate(self.mesh.as_ref(), &self.networks, &taken)?;
        self.refuse_root_uid()
    }

    // [spec:ars:req:stack.host+1]
    pub fn stacks(&self) -> Result<&Stacks> {
        self.stacks.as_ref().with_context(|| {
            format!(
                "{} has no [stacks] table, so this host runs no stacks",
                self.path.display()
            )
        })
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn default_platform(&self) -> Platform {
        self.platform
            .unwrap_or_else(|| self.backend.default_platform())
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn pool_platform(&self, pool: &Pool) -> Platform {
        pool.platform.unwrap_or_else(|| self.default_platform())
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn sandbox_platform(&self) -> Platform {
        self.sandbox
            .as_ref()
            .and_then(|s| s.platform)
            .unwrap_or_else(|| self.default_platform())
    }

    /// Configured path to the static `arsonist-init` binary (`kernel.init`,
    /// falling back to `firecracker.init` for compatibility).
    pub fn linux_init_path(&self) -> Option<&Path> {
        self.kernel
            .init
            .as_deref()
            .or(self.firecracker.init.as_deref())
    }

    pub fn pool(&self, slot: &Slot) -> &Pool {
        &self.pools[slot.pool]
    }

    pub fn pool_command<'a>(&'a self, pool: &'a Pool) -> &'a [String] {
        pool.command.as_deref().unwrap_or(&self.runner.command)
    }

    pub fn pool_prepare<'a>(&'a self, pool: &'a Pool) -> &'a [String] {
        pool.prepare.as_deref().unwrap_or(&self.runner.prepare)
    }

    pub fn find_slot(&self, name: &str) -> Result<&Slot> {
        self.slots.iter().find(|s| s.name == name).with_context(|| {
            let names: Vec<_> = self.slots.iter().map(|s| s.name.as_str()).collect();
            format!(
                "no slot {name} in {}; slots: {}",
                self.path.display(),
                names.join(", ")
            )
        })
    }

    // [spec:ars:def:host.config.slot-identity]
    pub fn slot_uid(&self, slot: &Slot) -> u32 {
        self.uid_base + slot.index
    }

    /// The image refs the pools boot, each once.
    pub fn pool_images(&self) -> Vec<&str> {
        let mut images: Vec<&str> = vec![];
        for pool in self.pools.values() {
            if !images.contains(&pool.image.as_str()) {
                images.push(&pool.image);
            }
        }
        images
    }

    /// Distinct `(image, platform)` pairs across all configured pools.
    pub fn pool_image_platforms(&self) -> Vec<(&str, Platform)> {
        let mut out: Vec<(&str, Platform)> = vec![];
        for pool in self.pools.values() {
            let pair = (pool.image.as_str(), self.pool_platform(pool));
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        out
    }

    /// Distinct Linux guest platforms configured across pools, `[sandbox]`, or
    /// the top-level default.
    pub fn linux_platforms(&self) -> Vec<Platform> {
        let mut out = vec![];
        let mut push = |p: Platform| {
            if p.is_linux() && !out.contains(&p) {
                out.push(p);
            }
        };
        push(self.default_platform());
        for pool in self.pools.values() {
            push(self.pool_platform(pool));
        }
        if self.sandbox.is_some() {
            push(self.sandbox_platform());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new("c.toml"), 16)
    }

    const MINIMAL: &str = r#"
[runner]
command = ["buildkite-agent", "start", "--disconnect-after-job", "--no-pty"]

[pools.linux]
image = "ghcr.io/divvun/divvun-actions:ubuntu-latest"
count = 2
memory = "24G"

[pools.linux-large]
image = "ghcr.io/divvun/divvun-actions:ubuntu-latest"
count = 1
vcpus = 8
memory = "32G"
cache = "500G"
"#;

    // [spec:ars:def:host.config.slot-identity/test]
    #[test]
    fn slots_number_across_pools_in_file_order() {
        let c = parse(MINIMAL).unwrap();
        let slots: Vec<_> = c.slots.iter().map(|s| (s.name.as_str(), s.index)).collect();
        assert_eq!(
            slots,
            [("linux-1", 0), ("linux-2", 1), ("linux-large-1", 2)]
        );
        assert_eq!(c.pool(&c.slots[2]).name, "linux-large");
        assert_eq!(c.slot_uid(&c.slots[2]), 900_002);
        assert_eq!(
            c.pool_images(),
            ["ghcr.io/divvun/divvun-actions:ubuntu-latest"]
        );
    }

    // [spec:ars:req:host.config+1/test]
    #[test]
    fn defaults_fill_everything_outside_the_pools() {
        let c = parse(MINIMAL).unwrap();
        assert_eq!(c.backend, Backend::Firecracker);
        let linux = &c.pools["linux"];
        assert_eq!(linux.vcpus(), 16);
        assert_eq!(linux.memory_mib(), 24 * 1024);
        assert_eq!(linux.scratch, Size(64 << 30));
        assert_eq!(c.pools["linux-large"].cache, Size(500 << 30));
        assert_eq!(c.state_dir, default_state_dir());
        assert_eq!(c.kernel.image, KERNEL_IMAGE);
        assert_eq!(
            c.pool_command(linux),
            [
                "buildkite-agent",
                "start",
                "--disconnect-after-job",
                "--no-pty"
            ]
        );
        assert!(c.cache.reset_on_image_change);
        let oci_default = parse("[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n").unwrap();
        assert!(oci_default.pool_command(&oci_default.pools["a"]).is_empty());
    }

    // [spec:ars:req:crabapple.host.platform+1/test]
    #[test]
    fn macos_pools_are_sized_for_macos() {
        assert!(parse(&format!("backend = \"unknown\"\n{MINIMAL}")).is_err());
        let text = format!("backend = \"crabapple\"\n{MINIMAL}");
        let config = parse(&text).unwrap();
        assert_eq!(config.backend, Backend::Crabapple);
        assert_eq!(
            config.crabapple.executable,
            Path::new("/Applications/Crabapple.app/Contents/MacOS/crabapple")
        );
        assert!(parse(&text.replace("24G", "2G")).is_err());
        assert!(parse(&text.replace("vcpus = 8", "vcpus = 1")).is_err());
        assert!(parse(&text.replace("vcpus = 8", "vcpus = 7")).is_ok());
        assert!(
            parse(
                "backend = \"crabapple\"\n[pools.m]\nimage = \"x\"\ncount = 1\nmemory = \"8G\"\n"
            )
            .is_err()
        );
        assert_eq!(parse(&text).unwrap().slots.len(), 3);
    }

    #[test]
    fn the_example_config_is_valid() {
        let c = Config::parse(
            include_str!("../../../config.example.toml"),
            Path::new("example.toml"),
            16,
        )
        .unwrap();
        assert_eq!(c.slots.len(), 4);
        assert!(c.cache.paths.contains(&"/var/lib/docker".to_string()));
        assert_eq!(c.files[0].guest, "/buildkite/hooks");
    }

    #[test]
    fn sizes() {
        assert_eq!(Size::parse("24G").unwrap(), Size(24 << 30));
        assert_eq!(Size::parse("1.5GiB").unwrap(), Size(3 << 29));
        assert_eq!(Size::parse("512m").unwrap(), Size(512 << 20));
        assert_eq!(Size::parse("4096").unwrap(), Size(4096));
        assert!(Size::parse("0G").is_err());
        assert!(Size::parse("lots").is_err());

        let toml_size = |v: &str| {
            toml::from_str::<IndexMap<String, Size>>(&format!("s = {v}"))
                .map(|m| m["s"])
                .map_err(|e| e.to_string())
        };
        assert_eq!(toml_size("\"2G\""), Ok(Size(2 << 30)));
        assert_eq!(toml_size("4096"), Ok(Size(4096)));
        assert!(
            toml_size("0")
                .unwrap_err()
                .contains("size must be positive")
        );
        assert!(
            toml_size("-1")
                .unwrap_err()
                .contains("size must be positive")
        );
        assert!(
            toml_size("\"lots\"")
                .unwrap_err()
                .contains("cannot read size \"lots\"")
        );
        assert!(
            toml_size("true")
                .unwrap_err()
                .contains(r#"a size like "24G", or bytes"#)
        );
        let json = serde_json::to_string(&Size(1 << 40)).unwrap();
        assert_eq!(json, "1099511627776");
        assert_eq!(serde_json::from_str::<Size>(&json).unwrap(), Size(1 << 40));
    }

    // [spec:ars:req:host.config.vm-size/test]
    #[test]
    fn vcpus_must_suit_firecracker() {
        assert_eq!(default_vcpus(1), 1);
        assert_eq!(default_vcpus(7), 6);
        assert_eq!(default_vcpus(128), 32);
        let odd = MINIMAL.replace("vcpus = 8", "vcpus = 7");
        assert!(format!("{:#}", parse(&odd).unwrap_err()).contains("even number"));
    }

    // [spec:ars:syn:host.config.pool-table+3/test]
    // [spec:ars:req:host.config.capacity/test]
    // [spec:ars:syn:host.config.guest-path/test]
    #[test]
    fn mistakes_are_refused() {
        let typo = MINIMAL.replace("count = 2", "count = 2\ncuont = 3");
        assert!(format!("{:#}", parse(&typo).unwrap_err()).contains("cuont"));
        let bad_name = MINIMAL.replace("[pools.linux]", "[pools.Linux_1]");
        assert!(format!("{:#}", parse(&bad_name).unwrap_err()).contains("pool names"));
        let empty_cmd = MINIMAL.replace("count = 2", "count = 2\ncommand = []");
        assert!(format!("{:#}", parse(&empty_cmd).unwrap_err()).contains("nonempty"));
        let relative = format!("[cache]\npaths = [\"var/lib/docker\"]\n{MINIMAL}");
        assert!(format!("{:#}", parse(&relative).unwrap_err()).contains("absolute"));
        let small_subnet = format!("[network]\nsubnet = \"10.0.0.0/29\"\n{MINIMAL}");
        assert!(format!("{:#}", parse(&small_subnet).unwrap_err()).contains("room for 2 slots"));
    }

    // [spec:ars:def:host.config.ssh-agent/test]
    #[test]
    fn the_ssh_agent_is_off_until_configured() {
        assert!(parse(MINIMAL).unwrap().ssh_agent.is_none());
        let on = format!(
            "[ssh_agent]\nopenbao = \"https://vault.example\"\nkey = \"ci-ssh\"\n{MINIMAL}"
        );
        let agent = parse(&on).unwrap().ssh_agent.unwrap();
        assert_eq!(agent.transit_mount, "transit");
        assert_eq!(agent.approle_mount, "approle");
        assert_eq!(agent.approle_file, default_approle_file());
    }

    // [spec:ars:req:arrowslit.host.platform/test]
    // [spec:ars:req:windows-kvm.host.platform/test]
    #[test]
    fn windows_backends_parse_and_validate_windows_guest_paths() {
        let container_cfg = r#"
backend = "windows-container"

[cache]
paths = ['C:\cache\cargo']

[pools.win]
image = "mcr.microsoft.com/windows/servercore:ltsc2025"
count = 1
memory = "2G"
"#;
        let parsed = parse(container_cfg).unwrap();
        assert_eq!(parsed.backend, Backend::WindowsContainer);
        assert_eq!(parsed.pools["win"].vcpus(), 16);

        let hyperv_cfg = r#"
backend = "windows-hyperv"

[runner]
command = ['C:\runner\run.exe']

[pools.winvm]
image = "ghcr.io/example/win11-vm:latest"
count = 1
memory = "4G"
"#;
        let parsed = parse(hyperv_cfg).unwrap();
        assert_eq!(parsed.backend, Backend::WindowsHyperv);
        assert_eq!(parsed.pools["winvm"].vcpus(), 16);

        let bad_path = container_cfg.replace(r"C:\cache\cargo", r"C:\");
        assert!(parse(&bad_path).is_err());

        let missing_cmd = hyperv_cfg.replace("command = ['C:\\runner\\run.exe']", "");
        assert!(parse(&missing_cmd).is_err());

        let example = Config::parse(
            include_str!("../../../config.windows-kvm.example.toml"),
            Path::new("/etc/arsonist/config.toml"),
            8,
        )
        .unwrap();
        assert_eq!(example.backend, Backend::WindowsKvm);
        assert_eq!(example.windows_kvm.snapshot_settle_secs, 90);
        assert_eq!(example.pools["win"].vcpus(), 4);
        assert_eq!(example.pools["win"].memory_mib(), 4096);

        let uvm_cfg = r#"
backend = "windows-kvm"

[windows_kvm]
uvm_image = "ghcr.io/example/win2025-uvm:latest"
snapshot_settle_secs = 0

[cache]
paths = ['C:\cache\cargo']

[pools.win]
image = "mcr.microsoft.com/windows/nanoserver:ltsc2025"
count = 1
memory = "2G"
"#;
        let parsed = parse(uvm_cfg).unwrap();
        assert_eq!(parsed.backend, Backend::WindowsKvm);
        assert_eq!(parsed.windows_kvm.snapshot_settle_secs, 0);
        assert_eq!(
            parsed.windows_kvm.uvm_image.as_deref(),
            Some("ghcr.io/example/win2025-uvm:latest")
        );

        let bad_unix_path = uvm_cfg.replace(r"C:\cache\cargo", "/cache/cargo");
        assert!(parse(&bad_unix_path).is_err());

        let too_small_mem = uvm_cfg.replace(r#"memory = "2G""#, r#"memory = "512M""#);
        assert!(parse(&too_small_mem).is_err());
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn sandbox_config_reserves_non_overlapping_slot_capacity() {
        let with_sandbox = format!(
            "{MINIMAL}\n[sandbox]\nmax_concurrent = 3\n\n[sandbox.bridges.mcp]\nkind = \"tcp\"\nport = 4400\n"
        );
        let cfg = parse(&with_sandbox).unwrap();
        let sb = cfg.sandbox.as_ref().unwrap();
        assert_eq!(sb.max_concurrent, 3);
        assert_eq!(sb.vcpus(), 16);
        assert_eq!(sb.memory_mib(), 2048);
        assert_eq!(sb.timeout_secs, 1800);
        assert_eq!(cfg.slots.len(), 3);

        let too_small = format!("[network]\nsubnet = \"10.0.0.0/28\"\n{with_sandbox}");
        assert!(parse(&too_small).is_err());

        let bad_bridge =
            format!("{MINIMAL}\n[sandbox]\n[sandbox.bridges.bad]\nkind = \"tcp\"\nport = 0\n");
        assert!(parse(&bad_bridge).is_err());
    }

    // [spec:ars:def:macos-linux.platform.matrix/test]
    // [spec:ars:req:macos-linux.platform.validation/test]
    #[test]
    fn crabapple_supports_mixed_macos_and_linux_guest_platforms() -> Result<()> {
        struct Observed {
            mixed_platforms: [Platform; 4],
            init_path: Option<PathBuf>,
            top_platforms: [Platform; 3],
            bad_macos_mem_err: bool,
            bad_pair_err: String,
            bad_fc_pair_err: String,
        }
        fn produce() -> Observed {
            let mixed = r#"
backend = "crabapple"

[kernel]
init = "/opt/arsonist/arsonist-init"

[firecracker]
init = "/old/arsonist-init"

[pools.macos]
image = "ghcr.io/example/macos:latest"
count = 1
vcpus = 4
memory = "8G"
command = ["/usr/local/bin/agent"]

[pools.linux]
platform = "linux/arm64"
image = "ghcr.io/example/ubuntu:latest"
count = 2
vcpus = 1
memory = "256M"

[sandbox]
platform = "linux/arm64"
vcpus = 1
memory = "128M"
"#;
            let cfg = parse(mixed).unwrap();
            let top_linux = r#"
backend = "crabapple"
platform = "linux/arm64"

[pools.ci]
image = "ghcr.io/example/ubuntu:latest"
count = 1
vcpus = 1
memory = "128M"
"#;
            let top = parse(top_linux).unwrap();
            let bad_macos_mem = r#"
backend = "crabapple"

[pools.macos]
image = "ghcr.io/example/macos:latest"
count = 1
vcpus = 2
memory = "2G"
command = ["/bin/true"]
"#;
            let bad_pair = "backend = \"crabapple\"\nplatform = \"linux/amd64\"\n[sandbox]\n";
            let bad_fc = "backend = \"firecracker\"\nplatform = \"linux/arm64\"\n[sandbox]\n";
            Observed {
                mixed_platforms: [
                    cfg.default_platform(),
                    cfg.pool_platform(&cfg.pools["macos"]),
                    cfg.pool_platform(&cfg.pools["linux"]),
                    cfg.sandbox_platform(),
                ],
                init_path: cfg.linux_init_path().map(Path::to_path_buf),
                top_platforms: [
                    top.default_platform(),
                    top.pool_platform(&top.pools["ci"]),
                    top.sandbox_platform(),
                ],
                bad_macos_mem_err: parse(bad_macos_mem).is_err(),
                bad_pair_err: format!("{:#}", parse(bad_pair).unwrap_err()),
                bad_fc_pair_err: format!("{:#}", parse(bad_fc).unwrap_err()),
            }
        }
        fn check(
            Observed {
                mixed_platforms,
                init_path,
                top_platforms,
                bad_macos_mem_err,
                bad_pair_err,
                bad_fc_pair_err,
            }: Observed,
        ) -> Result<()> {
            ensure!(
                mixed_platforms
                    == [
                        Platform::MacosArm64,
                        Platform::MacosArm64,
                        Platform::LinuxArm64,
                        Platform::LinuxArm64,
                    ],
                "{mixed_platforms:?}"
            );
            ensure!(
                init_path.as_deref() == Some(Path::new("/opt/arsonist/arsonist-init")),
                "{init_path:?}"
            );
            ensure!(
                top_platforms == [Platform::LinuxArm64; 3],
                "{top_platforms:?}"
            );
            ensure!(bad_macos_mem_err);
            ensure!(bad_pair_err.contains("does not support"), "{bad_pair_err}");
            ensure!(
                bad_fc_pair_err.contains("does not support"),
                "{bad_fc_pair_err}"
            );
            Ok(())
        }
        check(produce())
    }
}
