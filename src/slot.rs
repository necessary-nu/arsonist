//! A slot: boot a VM, let it run one job, throw it away, boot the next.

use std::fs::{self, File};
use std::io::BufWriter;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use bao_ssh_agent::{Agent, Background, KeyStore, Serving, Transit};

use crate::cmd::Cmd;
use crate::config::{Config, IoEngine, Slot, SshAgent};
use crate::images::{self, KERNEL_FILE, ROOTFS_FILE, Version};
use crate::net::{self, SlotAddress};
use crate::protocol::{
    CACHE_LABEL, GuestConfig, SCRATCH_LABEL, SSH_AGENT_PORT, SSH_AUTH_SOCK, VmInfo,
};
use crate::signals;
use crate::vm::{self, jail};
use crate::{elf, firecracker, info, initramfs};

pub mod cache;
mod executable;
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
struct JailPaths {
    base: PathBuf,
    id_dir: PathBuf,
    root: PathBuf,
}

fn jail_paths(config: &Config, slot: &Slot) -> JailPaths {
    let base = config.state_dir.join("jail");
    let exec_name = config
        .firecracker
        .firecracker
        .file_name()
        .expect("the firecracker path names a file");
    let id_dir = base.join(exec_name).join(&slot.name);
    JailPaths {
        root: id_dir.join("root"),
        id_dir,
        base,
    }
}

fn make_ext4(file: &Path, bytes: u64, label: &str) -> Result<()> {
    let f = File::create(file).with_context(|| format!("{}", file.display()))?;
    f.set_len(bytes)?;
    drop(f);
    Cmd::new("mkfs.ext4")
        .args(["-q", "-F", "-m", "0", "-L", label])
        .args(["-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard"])
        .arg(file)
        .run()?;
    Ok(())
}

/// How full an ext4 image is, from its superblock.
pub fn ext4_usage(file: &Path) -> Result<(u64, u64)> {
    let out = Cmd::new("dumpe2fs").arg("-h").arg(file).run()?.stdout;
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
    // 1 and 2 mean e2fsck repaired the filesystem.
    let fsck = Cmd::new("e2fsck")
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

fn prepare_cache(config: &Config, slot: &Slot, image: &Version) -> Result<()> {
    let paths = cache_paths(config, slot);
    fs::create_dir_all(paths.disk.parent().expect("in the cache dir"))?;
    if let Some(reason) = cache_reset_reason(config, slot, image)? {
        info!("making a new cache disk for {}: {reason}", slot.name);
        let _ = fs::remove_file(&paths.disk);
        make_ext4(&paths.disk, config.pool(slot).cache.0, CACHE_LABEL)?;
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

pub fn host_name() -> String {
    nix::unistd::gethostname()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "localhost".into())
}

struct Boot {
    addr: SlotAddress,
    jail: JailPaths,
    args: Vec<String>,
    jailer: PathBuf,
    child: Option<Child>,
    /// Answering until the boot is over.
    ssh_agent: Option<Serving>,
}

/// The runner's environment, in order: image, Arsonist identity, `[runner].env`,
/// pool `env`, `[runner].env_files` and pool `env_files`.
pub fn agent_env(
    config: &Config,
    slot: &Slot,
    image: &Version,
    hostname: &str,
) -> Result<Vec<(String, String)>> {
    let pool = config.pool(slot);
    let mut env = image.meta.env.clone();
    env.push(("ARSONIST_HOST".into(), host_name()));
    env.push(("ARSONIST_SLOT".into(), slot.name.clone()));
    env.push(("ARSONIST_POOL".into(), pool.name.clone()));
    env.push(("ARSONIST_HOSTNAME".into(), hostname.into()));
    env.extend(
        config
            .runner
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    env.extend(pool.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    for (name, path) in config.runner.env_files.iter().chain(&pool.env_files) {
        let value = fs::read_to_string(path)
            .with_context(|| format!("reading {name} from {}", path.display()))?;
        let value = value.trim();
        if value.is_empty() {
            bail!("{} ({name}) is empty", path.display());
        }
        env.push((name.clone(), value.into()));
    }
    Ok(env)
}

/// The runner's whole argv: pool command, `[runner].command`, or OCI entrypoint/cmd.
pub fn agent_args(config: &Config, slot: &Slot, image: &Version) -> Result<Vec<String>> {
    let pool = config.pool(slot);
    let configured = config.pool_command(pool);
    let command = if !configured.is_empty() {
        configured.to_vec()
    } else {
        image
            .meta
            .entrypoint
            .iter()
            .chain(&image.meta.cmd)
            .cloned()
            .collect()
    };
    if command.is_empty() {
        bail!(
            "{}: no runner command configured and {} has no ENTRYPOINT or CMD",
            slot.name,
            image.meta.image
        );
    }
    Ok(command)
}

/// The host's side of the guests' ssh agent, kept from boot to boot, with
/// its OpenBao login, while the config asks for the same key.
#[derive(Default)]
pub struct SshAgents {
    transit: Option<(SshAgent, Arc<Transit>)>,
    background: Option<Background>,
}

impl SshAgents {
    /// The agent for the slot's next boot, if the config wants one.
    pub fn agent(&mut self, config: &Config, slot: &Slot) -> Result<Option<(&Background, Agent)>> {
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
                (background, Agent::new(store, &slot.name))
            }))
    }
}

// [spec:ars:req:runtime.slots]
// [spec:ars:req:runtime.boot.discard]
fn guest_config(
    config: &Config,
    slot: &Slot,
    image: &Version,
    kernel: &Version,
    hostname: &str,
) -> Result<GuestConfig> {
    let pool = config.pool(slot);
    let mut env = agent_env(config, slot, image, hostname)?;
    if config.ssh_agent.is_some() {
        env.push(("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()));
    }
    let agent = agent_args(config, slot, image)?;

    let dns = if config.network.dns.is_empty() {
        net::host_resolvers()?
    } else {
        config.network.dns.clone()
    };
    Ok(GuestConfig {
        hostname: hostname.into(),
        dns,
        env,
        agent,
        cache_paths: config.cache.paths.clone(),
        files: config.files.iter().map(|f| f.guest.clone()).collect(),
        discard: pool.io_engine == IoEngine::Sync,
        ssh_agent: config.ssh_agent.is_some(),
        user: image.meta.user.clone(),
        working_dir: image.meta.working_dir.clone(),
        info: VmInfo {
            slot: slot.name.clone(),
            host: host_name(),
            image: image.meta.image.clone(),
            kernel: kernel.meta.image.clone(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        },
    })
}

// [spec:ars:req:runtime.slots.jail]
// [spec:ars:req:runtime.guest.ssh-agent]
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
    let jail = jail_paths(config, slot);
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

    let host_files: Vec<&Path> = config.files.iter().map(|f| f.host.as_path()).collect();
    let initrd = in_jail(jail::INITRD);
    {
        let out = BufWriter::new(File::create(&initrd)?);
        initramfs::write(out, init, &guest, &host_files)?;
    }
    chown(&initrd, Some(uid), Some(uid))?;
    fs::set_permissions(&initrd, fs::Permissions::from_mode(0o400))?;

    let boot_args = vm::boot_args(&addr, &hostname, &guest.dns, &config.kernel.args);
    let vm_config = vm::firecracker_config(pool, &addr, &boot_args, ssh_agent.is_some());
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

    // cgroup v2 and no --cgroup: the jailer leaves Firecracker in this
    // unit's cgroup instead of making one outside it.
    let args = [
        "--id",
        &slot.name,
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
    .to_vec();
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
        ssh_agent,
    })
}

/// First stop drains the current job; a second stop terminates its VM.
// [spec:ars:req:crabapple.host.platform]
pub fn run(config_path: &Path, slot_name: &str) -> Result<supervisor::Exit> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if Config::load(config_path)?.backend == crate::backend::Backend::Crabapple {
        let mut runtime = crate::apple::AppleRuntime::default();
        return supervisor::run(config_path, slot_name, &mut runtime);
    }
    crate::backend::Backend::Firecracker.check_host()?;
    let init = fs::read("/proc/self/exe").context("reading this binary to boot guests with")?;
    elf::check_static(&init)?;
    let mut runtime = LinuxRuntime {
        init,
        ssh_agents: SshAgents::default(),
    };
    supervisor::run(config_path, slot_name, &mut runtime)
}

struct LinuxRuntime {
    init: Vec<u8>,
    ssh_agents: SshAgents,
}

impl supervisor::Runtime for LinuxRuntime {
    type Boot = Boot;

    // [spec:ars:req:runtime.slots.ready-artifacts]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Boot>> {
        let kernel = images::current_version(&images::kernel_dir(config))?;
        let image = images::current_version(&images::image_dir(config, &config.pool(slot).image))?;
        let (Some(kernel), Some(image)) = (kernel, image) else {
            return Ok(None);
        };
        let ssh_agent = self.ssh_agents.agent(config, slot)?;
        match prepare_boot(config, slot, &kernel, &image, &self.init, ssh_agent) {
            Ok(boot) => Ok(Some(boot)),
            Err(error) => {
                let _ = fs::remove_dir_all(&jail_paths(config, slot).id_dir);
                net::tap_down(&config.network.subnet.slot(slot.index)?)?;
                Err(error)
            }
        }
    }
}

impl supervisor::Boot for Boot {
    fn start(&mut self) -> Result<()> {
        anyhow::ensure!(self.child.is_none(), "boot already has a child");
        self.child = Some(
            signals::unblocked(&mut Command::new(&self.jailer))
                .args(&self.args)
                .stdin(Stdio::null())
                .spawn()
                .with_context(|| format!("starting {}", self.jailer.display()))?,
        );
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
            agent_args(&config, &config.slots[0], &with_oci).unwrap(),
            ["/usr/bin/env", "node", "worker.js"]
        );
        let empty = Version {
            dir: PathBuf::from("/tmp"),
            meta: images::Meta {
                image: "x@sha256:2".into(),
                ..Default::default()
            },
        };
        assert!(agent_args(&config, &config.slots[0], &empty).is_err());
    }
}
