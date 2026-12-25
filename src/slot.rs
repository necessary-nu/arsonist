//! A slot: boot a VM, let it run one job, throw it away, boot the next.

use std::fs;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::BufWriter;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, chown};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::{Child, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
#[cfg(unix)]
use bao_ssh_agent::Serving;
use bao_ssh_agent::{Agent, Background, KeyStore, Transit};

use crate::cmd::Cmd;
#[cfg(unix)]
use crate::config::IoEngine;
use crate::config::{Config, Slot, SshAgent};
#[cfg(unix)]
use crate::console;
#[cfg(any(unix, test))]
use crate::images::Version;
#[cfg(unix)]
use crate::images::{self, KERNEL_FILE, ROOTFS_FILE};
use crate::info;
#[cfg(unix)]
use crate::net::{self, SlotAddress};
#[cfg(unix)]
use crate::protocol::{
    CACHE_LABEL, GuestConfig, SCRATCH_LABEL, SSH_AGENT_PORT, SSH_AUTH_SOCK, VmInfo,
};
#[cfg(unix)]
use crate::signals;
#[cfg(unix)]
use crate::vm::{self, jail};
#[cfg(unix)]
use crate::{elf, firecracker, initramfs};

pub mod cache;
pub(crate) mod executable;
pub mod prepare;
pub mod supervisor;

pub struct CachePaths {
    pub disk: PathBuf,
    /// The image the disk was made under, for `reset_on_image_change`.
    pub marker: PathBuf,
}

pub fn cache_paths(config: &Config, slot: &Slot) -> CachePaths {
    let dir = config.state_dir.join("cache");
    CachePaths {
        disk: dir.join(format!("{}.ext4", slot.name)),
        marker: dir.join(format!("{}.image", slot.name)),
    }
}

/// `<chroot-base>/<exec-file-name>/<id>/root`, as the jailer lays it out.
#[cfg(unix)]
pub(crate) struct JailPaths {
    pub(crate) base: PathBuf,
    pub(crate) id_dir: PathBuf,
    pub(crate) root: PathBuf,
}

/// Slots only: a sandbox lease can carry a slot's name, so it takes
/// `SlotLease::jail` instead.
#[cfg(unix)]
pub(crate) fn jail_paths_for_name(config: &Config, name: &str) -> JailPaths {
    jail_paths_under(config.state_dir.join("jail"), config, name)
}

#[cfg(unix)]
pub(crate) fn jail_paths_under(base: PathBuf, config: &Config, name: &str) -> JailPaths {
    let exec_name = config
        .firecracker
        .firecracker
        .file_name()
        .expect("the firecracker path names a file");
    let id_dir = base.join(exec_name).join(name);
    JailPaths {
        root: id_dir.join("root"),
        id_dir,
        base,
    }
}

/// Slots only: a sandbox lease can carry a slot's name, so it takes
/// `SlotLease::ssh_agent_socket` instead.
#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), test))]
pub(crate) fn ssh_agent_socket(config: &Config, name: &str) -> PathBuf {
    config
        .state_dir
        .join("run")
        .join(format!("{name}.ssh-agent.sock"))
}

/// Runs Firecracker as `uid` and its gid, chrooted at `jail`, booting the
/// machine from the jail's config.
// [spec:ars:req:runtime.slots.jail]
// [spec:ars:req:stack.lifecycle]
#[cfg(unix)]
pub(crate) fn jailer_args(config: &Config, id: &str, uid: u32, jail: &JailPaths) -> Vec<String> {
    // cgroup v2 and no --cgroup: the jailer leaves Firecracker in this
    // unit's cgroup rather than making one outside it.
    [
        "--id",
        id,
        "--exec-file",
        &config.firecracker.firecracker.to_string_lossy(),
        "--uid",
        &uid.to_string(),
        "--gid",
        &uid.to_string(),
        "--chroot-base-dir",
        &jail.base.to_string_lossy(),
        "--cgroup-version",
        "2",
        "--",
        "--level",
        "Warning",
        "--config-file",
        &format!("/{}", jail::VM_CONFIG),
        "--api-sock",
        &format!("/{}", jail::API_SOCKET),
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(unix)]
pub(crate) fn make_ext4(file: &Path, bytes: u64, label: &str) -> Result<()> {
    let mkfs = crate::images::tools::HostTool::MkfsExt4.resolve(&crate::config::Tools::default())?;
    let f = File::create(file).with_context(|| format!("{}", file.display()))?;
    f.set_len(bytes)?;
    drop(f);
    Cmd::new(mkfs)
        .args(["-q", "-F", "-m", "0", "-L", label])
        .args(["-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard"])
        .arg(file)
        .run()?;
    Ok(())
}

/// How full an ext4 image is, from its superblock.
pub fn ext4_usage(file: &Path) -> Result<(u64, u64)> {
    let dumpe2fs =
        crate::images::tools::HostTool::Dumpe2fs.resolve(&crate::config::Tools::default())?;
    let out = Cmd::new(dumpe2fs).arg("-h").arg(file).run()?.stdout;
    let field = |name: &str| -> Result<u64> {
        out.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(str::trim))
            .and_then(|v| v.parse().ok())
            .with_context(|| format!("dumpe2fs -h {} has no {name:?}", file.display()))
    };
    let block_size = field("Block size")?;
    let total = field("Block count")?;
    let free = field("Free blocks")?;
    Ok(((total - free) * block_size, total * block_size))
}

/// Why the slot's cache disk has to be made afresh, or None to keep it.
// [spec:ars:sem:runtime.slots.cache]
#[cfg(unix)]
fn cache_reset_reason(config: &Config, slot: &Slot, image: &Version) -> Result<Option<String>> {
    let paths = cache_paths(config, slot);
    let policy = cache::Policy::new(config, slot, &image.meta.image);
    let existing_bytes = fs::metadata(&paths.disk).ok().map(|meta| meta.len());
    let made_for = if existing_bytes == Some(policy.bytes) && config.cache.reset_on_image_change {
        fs::read_to_string(&paths.marker).unwrap_or_default()
    } else {
        String::new()
    };
    if let Some(reason) = policy.identity(existing_bytes, &made_for) {
        return Ok(Some(reason));
    }
    let e2fsck = crate::images::tools::HostTool::E2fsck.resolve(&config.tools)?;
    // 1 and 2 mean e2fsck repaired the filesystem.
    let fsck = Cmd::new(e2fsck)
        .arg("-p")
        .arg(&paths.disk)
        .ok_codes(&[1, 2, 4, 8])
        .run()?;
    if fsck.code >= 4 {
        return Ok(Some(format!(
            "e2fsck could not repair it: {}",
            fsck.stdout.trim()
        )));
    }
    let (used, total) = ext4_usage(&paths.disk)?;
    Ok(policy.usage(used, total))
}

#[cfg(unix)]
fn prepare_cache(config: &Config, slot: &Slot, image: &Version) -> Result<()> {
    let paths = cache_paths(config, slot);
    fs::create_dir_all(paths.disk.parent().expect("in the cache dir"))?;
    if let Some(reason) = cache_reset_reason(config, slot, image)? {
        info!("making a new cache disk for {}: {reason}", slot.name);
        let _ = fs::remove_file(&paths.disk);
        crate::images::tools::format_ext4(
            &config.tools,
            &paths.disk,
            config.pool(slot).cache.0,
            CACHE_LABEL,
        )?;
        fs::write(&paths.marker, format!("{}\n", image.meta.image))?;
    }
    Ok(())
}

// [spec:ars:sem:runtime.slots.cache]
pub fn reset_cache(config: &Config, slot: &Slot) -> Result<()> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if config.backend == crate::backend::Backend::Crabapple {
        return crate::apple::reset_cache(config, slot);
    }
    if config.backend.is_windows() {
        return crate::windows::cache::reset_cache(config, slot);
    }
    if config.backend == crate::backend::Backend::WindowsKvm {
        return crate::windows_kvm::cache::reset_cache(config, slot);
    }
    let paths = cache_paths(config, slot);
    match fs::remove_file(&paths.disk) {
        Ok(()) => info!(
            "removed {}; {} starts a new one at its next boot",
            paths.disk.display(),
            slot.name
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!("{} has no cache disk", slot.name)
        }
        Err(e) => return Err(e).with_context(|| format!("{}", paths.disk.display())),
    }
    Ok(())
}

/// Command used by `arsonist slot logs`: `journalctl` on Linux, Apple's
/// unified `log` tool (`os_log`) on macOS.
pub fn logs_command(
    backend: crate::backend::Backend,
    slot_name: &str,
    follow: bool,
    last: &str,
) -> (String, Vec<String>) {
    match backend {
        crate::backend::Backend::Firecracker | crate::backend::Backend::WindowsKvm => {
            let mut args = vec!["-u".into(), crate::systemd::slot_unit(slot_name)];
            if follow {
                args.push("-f".into());
            } else {
                args.push("--since".into());
                args.push(format!("-{last}"));
            }
            ("journalctl".into(), args)
        }
        crate::backend::Backend::Crabapple => {
            let predicate = crate::log::macos_log_predicate(&crate::log::slot_category(slot_name));
            let mut args = if follow {
                vec!["stream".into()]
            } else {
                vec!["show".into(), "--last".into(), last.into()]
            };
            args.extend([
                "--style".into(),
                "compact".into(),
                "--predicate".into(),
                predicate,
            ]);
            ("/usr/bin/log".into(), args)
        }
        crate::backend::Backend::WindowsContainer | crate::backend::Backend::WindowsHyperv => {
            let query = format!(
                "Get-WinEvent -FilterHashtable @{{LogName='Application'; ProviderName='Arsonist'}} | Where-Object {{ $_.Message -like '*{slot_name}*' }}"
            );
            (
                "powershell.exe".into(),
                vec!["-NoProfile".into(), "-Command".into(), query],
            )
        }
    }
}

pub fn logs(config: &Config, slot: &Slot, follow: bool, last: &str) -> Result<()> {
    config.backend.check_host()?;
    let (program, args) = logs_command(config.backend, &slot.name, follow, last);
    let status = Command::new(&program)
        .args(&args)
        .status()
        .with_context(|| format!("running {program}"))?;
    anyhow::ensure!(status.success(), "{program} exited {status}");
    Ok(())
}

pub fn host_name() -> String {
    #[cfg(unix)]
    {
        nix::unistd::gethostname()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "localhost".into())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME")
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".into())
    }
}

#[cfg(unix)]
struct Boot {
    addr: SlotAddress,
    jail: JailPaths,
    args: Vec<String>,
    jailer: PathBuf,
    child: Option<Child>,
    console: Vec<std::thread::JoinHandle<()>>,
    /// Answering until the boot is over.
    ssh_agent: Option<Serving>,
}

/// The host's side of the guests' ssh agent, kept from boot to boot, with
/// its OpenBao login, while the config asks for the same key.
#[derive(Default)]
pub struct SshAgents {
    transit: Option<(SshAgent, Arc<Transit>)>,
    background: Option<Background>,
}

impl SshAgents {
    /// The agent for a named slot's next boot, if the config wants one.
    pub fn agent_for_name(
        &mut self,
        config: &Config,
        slot_name: &str,
    ) -> Result<Option<(&Background, Agent)>> {
        self.transit = match (&config.ssh_agent, self.transit.take()) {
            (Some(wanted), Some((had, kept))) if had == *wanted => Some((had, kept)),
            (Some(wanted), _) => Some((wanted.clone(), Arc::new(wanted.transit()?))),
            (None, _) => None,
        };
        if self.transit.is_some() && self.background.is_none() {
            self.background = Some(Background::new().context("starting the ssh agent")?);
        }
        Ok(self
            .transit
            .as_ref()
            .zip(self.background.as_ref())
            .map(|((_, transit), background)| {
                let store: Arc<dyn KeyStore> = transit.clone();
                (background, Agent::new(store, slot_name))
            }))
    }

    /// The agent for the slot's next boot, if the config wants one.
    pub fn agent(&mut self, config: &Config, slot: &Slot) -> Result<Option<(&Background, Agent)>> {
        self.agent_for_name(config, &slot.name)
    }
}

// [spec:ars:req:runtime.slots+1]
// [spec:ars:req:runtime.boot.discard]
#[cfg(unix)]
fn guest_config(
    config: &Config,
    slot: &Slot,
    image: &Version,
    kernel: &Version,
    hostname: &str,
) -> Result<GuestConfig> {
    let pool = config.pool(slot);
    let mut resolved = prepare::resolve(config, slot, image, hostname)?;
    if config.ssh_agent.is_some() {
        resolved
            .env
            .push(("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()));
    }

    let dns = if config.network.dns.is_empty() {
        net::host_resolvers()?
    } else {
        config.network.dns.clone()
    };
    Ok(GuestConfig {
        hostname: hostname.into(),
        dns,
        env: resolved.env,
        agent: resolved.command,
        cache_paths: config.cache.paths.clone(),
        cache_drive: true,
        files: config
            .files
            .iter()
            .map(|f| f.guest.clone().into())
            .collect(),
        discard: pool.io_engine == IoEngine::Sync,
        ssh_agent: config.ssh_agent.is_some(),
        user: image.meta.user.clone(),
        working_dir: image.meta.working_dir.clone(),
        stdio: false,
        bridges: vec![],
        volumes: vec![],
        info: VmInfo {
            slot: slot.name.clone(),
            host: host_name(),
            image: image.meta.image.clone(),
            kernel: kernel.meta.image.clone(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        },
        unit: None,
        power_off: false,
        step_capture: None,
    })
}

// [spec:ars:req:runtime.slots.jail]
// [spec:ars:req:runtime.guest.ssh-agent]
#[cfg(unix)]
fn prepare_boot(
    config: &Config,
    slot: &Slot,
    kernel: &Version,
    image: &Version,
    init: &[u8],
    ssh_agent: Option<(&Background, Agent)>,
) -> Result<Boot> {
    let pool = config.pool(slot);
    let uid = config.slot_uid(slot);
    let jail = jail_paths_for_name(config, &slot.name);
    let addr = config.network.subnet.slot(slot.index)?;
    let hostname = vm::guest_hostname(&host_name(), &slot.name);
    let guest = guest_config(config, slot, image, kernel, &hostname)?;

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

    make_ext4(&in_jail(jail::SCRATCH), pool.scratch.0, SCRATCH_LABEL)?;
    chown(in_jail(jail::SCRATCH), Some(uid), Some(uid))?;

    prepare_cache(config, slot, image)?;
    let cache = cache_paths(config, slot);
    chown(&cache.disk, Some(uid), Some(uid))?;
    link(cache.disk, in_jail(jail::CACHE))?;

    let host_files: Vec<initramfs::FileSource<'_>> = config
        .files
        .iter()
        .map(|f| initramfs::FileSource::Host(f.host.as_path()))
        .collect();
    let initrd = in_jail(jail::INITRD);
    {
        let out = BufWriter::new(File::create(&initrd)?);
        initramfs::write(out, init, &guest, &host_files)?;
    }
    chown(&initrd, Some(uid), Some(uid))?;
    fs::set_permissions(&initrd, fs::Permissions::from_mode(0o400))?;

    let boot_args = vm::boot_args(Some(&addr), &hostname, &guest.dns, &config.kernel.args);
    let vm_config = vm::firecracker_machine(&vm::MachineSpec {
        vcpus: pool.vcpus(),
        memory_mib: pool.memory_mib(),
        io_engine: pool.io_engine,
        addr: Some(&addr),
        boot_args: &boot_args,
        cache_drive: true,
        volumes: &[],
        vsock: ssh_agent.is_some(),
    });
    fs::write(
        in_jail(jail::VM_CONFIG),
        serde_json::to_vec_pretty(&vm_config)?,
    )?;

    let ssh_agent = ssh_agent
        .map(|(background, agent)| {
            let path = in_jail(&jail::vsock_listener(SSH_AGENT_PORT));
            let listener = UnixListener::bind(&path)
                .with_context(|| format!("listening at {}", path.display()))?;
            // Firecracker connects to it as the slot's uid.
            chown(&path, Some(uid), Some(uid))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            background.serve(listener, agent)
        })
        .transpose()?;

    net::tap_up(&addr, uid)?;

    let args = jailer_args(config, &slot.name, uid, &jail);
    info!(
        "booting {} as {hostname}: {}, kernel {}",
        slot.name, image.meta.image, kernel.meta.image
    );
    Ok(Boot {
        addr,
        jail,
        args,
        jailer: config.firecracker.jailer.clone(),
        child: None,
        console: vec![],
        ssh_agent,
    })
}

/// First stop drains the current job; a second stop terminates its VM.
// [spec:ars:req:crabapple.host.platform+1]
#[cfg(unix)]
pub fn run(config_path: &Path, slot_name: &str) -> Result<supervisor::Exit> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if Config::load(config_path)?.backend == crate::backend::Backend::Crabapple {
        let mut runtime = crate::apple::AppleRuntime::default();
        return supervisor::run(config_path, slot_name, &mut runtime);
    }
    if Config::load(config_path)?.backend == crate::backend::Backend::WindowsKvm {
        crate::backend::Backend::WindowsKvm.check_host()?;
        let mut runtime = crate::windows_kvm::runtime::WindowsKvmRuntime::default();
        return supervisor::run(config_path, slot_name, &mut runtime);
    }
    crate::backend::Backend::Firecracker.check_host()?;
    let config = Config::load(config_path)?;
    let init = elf::load_init(
        config.linux_init_path(),
        crate::registry::Platform::LinuxAmd64,
    )?;
    let mut runtime = LinuxRuntime {
        init,
        ssh_agents: SshAgents::default(),
    };
    supervisor::run(config_path, slot_name, &mut runtime)
}

#[cfg(windows)]
pub fn run(config_path: &Path, slot_name: &str) -> Result<supervisor::Exit> {
    let config = Config::load(config_path)?;
    anyhow::ensure!(
        config.backend.is_windows(),
        "{:?} is not supported on Windows",
        config.backend
    );
    crate::windows::service::check_host_dirs(&config)?;
    let mut runtime = crate::windows::runtime::WindowsRuntime::default();
    supervisor::run(config_path, slot_name, &mut runtime)
}

#[cfg(unix)]
struct LinuxRuntime {
    init: Vec<u8>,
    ssh_agents: SshAgents,
}

#[cfg(unix)]
impl supervisor::Runtime for LinuxRuntime {
    type Boot = Boot;

    // [spec:ars:req:runtime.slots.ready-artifacts]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Boot>> {
        let platform = config.pool_platform(config.pool(slot));
        let kernel = images::current_kernel(config, platform)?;
        let image = images::current_image(config, &config.pool(slot).image, platform)?;
        let (Some(kernel), Some(image)) = (kernel, image) else {
            return Ok(None);
        };
        let ssh_agent = self.ssh_agents.agent(config, slot)?;
        match prepare_boot(config, slot, &kernel, &image, &self.init, ssh_agent) {
            Ok(boot) => Ok(Some(boot)),
            Err(error) => {
                let _ = fs::remove_dir_all(&jail_paths_for_name(config, &slot.name).id_dir);
                net::tap_down(&config.network.subnet.slot(slot.index)?)?;
                Err(error)
            }
        }
    }
}

#[cfg(unix)]
impl supervisor::Boot for Boot {
    // [spec:ars:req:runtime.slots.console-priority]
    fn start(&mut self) -> Result<()> {
        anyhow::ensure!(self.child.is_none(), "boot already has a child");
        let mut child = signals::unblocked(&mut Command::new(&self.jailer))
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", self.jailer.display()))?;
        let prefix = console::line_prefix();
        if let Some(out) = child.stdout.take() {
            self.console
                .push(console::copy_console(out, prefix, console::stdout_sink()));
        }
        if let Some(err) = child.stderr.take() {
            self.console
                .push(console::copy_console(err, prefix, console::stderr_sink()));
        }
        self.child = Some(child);
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<bool>> {
        Ok(self
            .child
            .as_mut()
            .context("boot has not started")?
            .try_wait()?
            .map(|status| status.success()))
    }

    fn drain(&mut self) -> Result<()> {
        if !firecracker::send_ctrl_alt_del(&self.jail.root.join(jail::API_SOCKET)) {
            info!("guest is not listening yet; the drain request will be retried");
        }
        Ok(())
    }

    fn force(&mut self) -> Result<()> {
        if let Some(child) = self.child.as_mut()
            && child.try_wait()?.is_none()
        {
            child.kill()?;
        }
        Ok(())
    }

    fn dispose(&mut self) -> Result<()> {
        self.force()?;
        if let Some(child) = self.child.as_mut() {
            child.wait()?;
        }
        self.child = None;
        for copier in self.console.drain(..) {
            let _ = copier.join();
        }
        drop(self.ssh_agent.take());
        net::tap_down(&self.addr)?;
        match fs::remove_dir_all(&self.jail.id_dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images;

    // [spec:ars:req:runtime.guest.oci-config/test]
    #[test]
    fn oci_entrypoint_and_cmd_supply_fallback_command() {
        let config = Config::parse(
            "[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n",
            Path::new("c.toml"),
            2,
        )
        .unwrap();
        let with_oci = Version {
            dir: PathBuf::from("/tmp"),
            meta: images::Meta {
                image: "x@sha256:1".into(),
                entrypoint: vec!["/usr/bin/env".into()],
                cmd: vec!["node".into(), "worker.js".into()],
                user: Some("node".into()),
                working_dir: Some("/app".into()),
                ..Default::default()
            },
        };
        assert_eq!(
            prepare::resolve(&config, &config.slots[0], &with_oci, "h-a-1")
                .unwrap()
                .command,
            ["/usr/bin/env", "node", "worker.js"]
        );
        let empty = Version {
            dir: PathBuf::from("/tmp"),
            meta: images::Meta {
                image: "x@sha256:2".into(),
                ..Default::default()
            },
        };
        assert!(prepare::resolve(&config, &config.slots[0], &empty, "h-a-1").is_err());
    }

    #[test]
    fn slot_logs_command_uses_journalctl_or_macos_log() {
        let (prog, args) =
            logs_command(crate::backend::Backend::Firecracker, "linux-1", true, "1h");
        assert_eq!(prog, "journalctl");
        assert_eq!(args, ["-u", "arsonist@linux-1.service", "-f"]);

        let (prog, args) =
            logs_command(crate::backend::Backend::Crabapple, "macos-1", false, "30m");
        assert_eq!(prog, "/usr/bin/log");
        assert_eq!(
            args,
            [
                "show",
                "--last",
                "30m",
                "--style",
                "compact",
                "--predicate",
                r#"subsystem == "nu.necessary.arsonist" && category == "slot.macos-1""#,
            ]
        );
    }
}
