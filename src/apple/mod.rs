//! The macOS backend. A boot is a Crabapple process, run as the slot's user,
//! booting a clone of the pool's image from inside Crabapple's App Sandbox
//! container in that user's home. The guest's network is [`link::Link`],
//! over which the host gives the guest's `arsonist macos-guest` its job.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixDatagram, UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use bao_ssh_agent::Serving;
use nix::{
    sys::signal::{Signal, kill},
    unistd::{Pid, Uid, User},
};

use crate::{
    config::{Config, HostEndpoint, Slot},
    error, images, info, jail,
    sandbox::io::{StdioFrame, read_frame, write_frame},
    slot::{self, supervisor},
    ssh_agent::{self, SshAgents},
    vm, warn,
};

pub(crate) mod build;
pub(crate) mod cache;
pub mod guest;
pub(crate) mod link;
pub(crate) mod linux;
pub mod network;
pub mod protocol;
pub(crate) mod sandbox;
pub mod snapshot;
pub mod stack_router;
pub mod stacks;

use protocol::{Job, ToGuest, ToHost};

/// How long a guest has from power on to running its agent.
pub(super) const STARTUP: Duration = Duration::from_secs(300);
/// How long Crabapple has to stop the VM once asked.
pub(super) const STOP: Duration = Duration::from_secs(30);
const STDIO_FLUSH_GRACE: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct AppleRuntime {
    ssh_agents: SshAgents,
}

impl supervisor::Runtime for AppleRuntime {
    type Boot = Boot;

    // [spec:ars:req:crabapple.isolation.freshness]
    // [spec:ars:req:crabapple.boundary]
    // [spec:ars:req:crabapple.images.clone]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Boot>> {
        let pool = config.pool(slot);
        let platform = config.pool_platform(pool);
        let image = images::current_image(config, &pool.image, platform)?;
        let Some(image) = image else {
            return Ok(None);
        };
        if platform.is_linux() {
            return linux::LinuxSlotBoot::prepare(config, slot, &image, &mut self.ssh_agents)
                .map(|boot| boot.map(|b| Boot::Linux(Box::new(b))));
        }
        let macos = image
            .meta
            .macos
            .as_ref()
            .with_context(|| format!("{} is not a macOS image", image.meta.image))?;
        let user = SlotUser::for_uid(config.slot_uid(slot), &slot.name)?;
        let data = user.container(&config.crabapple.executable)?;
        let dir = data.join("boot");
        remove(&dir)?;
        let result = (|| {
            let pool = config.pool(slot);
            let address = config.network.subnet.slot(slot.index)?;
            let uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            let snap = snapshot::ensure(&snapshot::SnapshotSpec {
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

            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let disk = dir.join("disk.img");
            let nvram = dir.join("nvram.bin");
            let (src_disk, src_nvram) = match &snap {
                Some(s) => (s.disk.clone(), s.nvram.clone()),
                None => (image.dir.join("disk.img"), image.dir.join("nvram.bin")),
            };
            // std's copy is a clonefile on APFS: instant, and shares the blocks.
            for (from, to) in [(&src_disk, &disk), (&src_nvram, &nvram)] {
                fs::copy(from, to).with_context(|| format!("cloning {}", from.display()))?;
                fs::set_permissions(to, fs::Permissions::from_mode(0o600))?;
            }
            let (machine_id, restore_state) = match &snap {
                Some(s) => {
                    let state_link = dir.join("state.vzvmsave");
                    fs::hard_link(&s.state, &state_link)
                        .with_context(|| format!("linking {}", s.state.display()))?;
                    user.own(&state_link)?;
                    (Some(s.machine_id.clone()), Some(state_link))
                }
                None => (None, None),
            };
            let cache = if config.cache.paths.is_empty() {
                None
            } else {
                let disk = data.join(cache::DISK);
                let policy = slot::cache::Policy::new(config, slot, &image.meta.image);
                cache::prepare(&disk, &policy)?;
                user.own(&disk)?;
                Some(disk)
            };
            let vm = crabapple::MacosConfig {
                cpus: pool.vcpus().try_into()?,
                memory_mib: pool.memory_mib(),
                hardware_model: macos.hardware_model.clone(),
                mac_address: address.guest_mac.clone(),
                disk,
                nvram,
                cache,
                volumes: vec![],
                machine_id,
                save_state: None,
                restore_state,
            };
            let config_path = dir.join(crabapple::CONFIG_FILE);
            fs::write(
                &config_path,
                serde_json::to_vec_pretty(&crabapple::Config::Macos(vm.clone()))?,
            )?;
            for path in [&dir, &vm.disk, &vm.nvram, &config_path] {
                user.own(path)?;
            }

            let ssh_agent = match self.ssh_agents.agent(config, slot)? {
                Some((background, agent)) => {
                    let socket = ssh_agent::ssh_agent_socket(config, &slot.name);
                    let listener = bind_agent_socket(&socket)?;
                    Some((background.serve(listener, agent)?, socket))
                }
                None => None,
            };
            let (link, worker) = link::Link::new(
                address,
                Some(uplink),
                dns,
                ssh_agent.as_ref().map(|(_, socket)| socket.clone()),
            )?;
            let hostname = vm::guest_hostname(&vm::host_name(), &slot.name);
            let mode = if snap.is_some() { "warm" } else { "cold" };
            info!(
                "booting {} ({mode}) as {hostname}: {}",
                slot.name, image.meta.image
            );
            Ok(Boot::Macos(Box::new(MacosBoot {
                slot: slot.name.clone(),
                dir: dir.clone(),
                command: user.command(&config.crabapple.executable),
                link,
                worker: Some(worker),
                child: None,
                control: None,
                outgoing: job(config, slot, &image, &hostname, ssh_agent.is_some())?,
                incoming: vec![],
                started: false,
                exited: None,
                exited_at: None,
                drained: false,
                stopped: None,
                failed: false,
                deadline: Instant::now() + STARTUP,
                ssh_agent,
                bridges: vec![],
                want_stdio: true,
                stdio_done: Arc::new(AtomicBool::new(false)),
                stdio_shutdown: None,
                stdio_thread: None,
                snapshot_key: snap.map(|s| (data.clone(), s.key)),
            })))
        })();
        if result.is_err() {
            let _ = remove(&dir);
        }
        result.map(Some)
    }
}

/// The control connection's first words: the job, then its files.
fn job(
    config: &Config,
    slot: &Slot,
    image: &images::Version,
    hostname: &str,
    ssh_agent: bool,
) -> Result<Vec<u8>> {
    let mut files = tar::Builder::new(vec![]);
    files.follow_symlinks(false);
    for file in &config.files {
        let name = file.guest.trim_start_matches('/');
        if fs::symlink_metadata(&file.host)
            .with_context(|| format!("{}", file.host.display()))?
            .is_dir()
        {
            files.append_dir_all(name, &file.host)?;
        } else {
            files.append_path_with_name(&file.host, name)?;
        }
    }
    let files = if config.files.is_empty() {
        vec![]
    } else {
        files.into_inner()?
    };
    let resolved = slot::prepare::resolve(config, slot, image, hostname)?;
    let job = Job {
        env: resolved.env,
        agent: resolved.command,
        cache: (!config.cache.paths.is_empty()).then(|| protocol::Cache {
            paths: config.cache.paths.clone(),
            reset_usage: config.cache.reset_usage,
        }),
        files: files.len() as u64,
        ssh_agent,
        stdio: true,
        bridges: vec![],
        volumes: vec![],
        info: Some(crate::protocol::VmInfo {
            slot: slot.name.clone(),
            host: vm::host_name(),
            image: image.meta.image.clone(),
            kernel: "darwin".into(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(protocol::fresh_entropy_seed()?),
    };
    let mut bytes = serde_json::to_vec(&ToGuest::Job(Box::new(job)))?;
    bytes.push(b'\n');
    bytes.extend(files);
    Ok(bytes)
}

/// Byte size of the slot's cache disk inside its Crabapple container, if created.
pub fn cache_disk_bytes(config: &Config, slot: &Slot) -> Option<u64> {
    let user = User::from_uid(Uid::from_raw(config.slot_uid(slot))).ok()??;
    let file = if config.pool_platform(config.pool(slot)).is_linux() {
        jail::CACHE
    } else {
        cache::DISK
    };
    let disk = user
        .dir
        .join("Library/Containers")
        .join(crabapple::BUNDLE_ID)
        .join("Data")
        .join(file);
    fs::metadata(disk).ok().map(|m| m.len())
}

/// `arsonist slot reset-cache` for a Crabapple slot: the next boot makes a new
/// disk, as on Linux.
// [spec:ars:sem:runtime.slots.cache]
pub fn reset_cache(config: &Config, slot: &Slot) -> Result<()> {
    let user = SlotUser::for_uid(config.slot_uid(slot), &slot.name)?;
    let file = if config.pool_platform(config.pool(slot)).is_linux() {
        jail::CACHE
    } else {
        cache::DISK
    };
    let disk = user.data().join(file);
    match fs::remove_file(&disk) {
        Ok(()) => info!(
            "removed {}; {} starts a new one at its next boot",
            disk.display(),
            slot.name
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => info!("{} has no cache disk", slot.name),
        Err(e) => return Err(e).with_context(|| format!("{}", disk.display())),
    }
    Ok(())
}

pub enum Boot {
    Macos(Box<MacosBoot>),
    Linux(Box<linux::LinuxSlotBoot>),
}

pub struct MacosBoot {
    slot: String,
    dir: PathBuf,
    command: Command,
    link: link::Link,
    /// Crabapple's end of the guest's network, until it starts.
    worker: Option<UnixDatagram>,
    child: Option<Child>,
    control: Option<UnixStream>,
    outgoing: Vec<u8>,
    incoming: Vec<u8>,
    started: bool,
    exited: Option<bool>,
    exited_at: Option<Instant>,
    drained: bool,
    stopped: Option<Instant>,
    failed: bool,
    deadline: Instant,
    ssh_agent: Option<(Serving, PathBuf)>,
    bridges: Vec<HostEndpoint>,
    want_stdio: bool,
    stdio_done: Arc<AtomicBool>,
    stdio_shutdown: Option<UnixStream>,
    stdio_thread: Option<JoinHandle<()>>,
    snapshot_key: Option<(PathBuf, String)>,
}

impl MacosBoot {
    /// Ask Crabapple to power the VM off, once.
    fn stop(&mut self) -> Result<()> {
        if self.stopped.is_none()
            && let Some(child) = &mut self.child
        {
            self.stopped = Some(Instant::now());
            terminate(child)?;
        }
        Ok(())
    }

    fn talk(&mut self) -> Result<()> {
        ensure!(
            self.started || Instant::now() < self.deadline,
            "the guest did not start its agent within {}s",
            STARTUP.as_secs()
        );
        for _ in 0..16 {
            if !self.link.poll()? {
                break;
            }
        }
        if self.control.is_none() {
            self.control = self.link.take_control();
        }
        let Some(control) = &mut self.control else {
            return Ok(());
        };
        while !self.outgoing.is_empty() {
            match control.write(&self.outgoing) {
                Ok(n) => drop(self.outgoing.drain(..n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e).context("writing to the guest"),
            }
        }
        let mut buffer = [0; 4096];
        let hung_up = loop {
            match control.read(&mut buffer) {
                Ok(0) => break true,
                Ok(n) => self.incoming.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break false,
                Err(e) => return Err(e).context("reading from the guest"),
            }
        };
        while let Some(end) = self.incoming.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.incoming.drain(..=end).collect();
            match serde_json::from_slice(&line).context("a message from the guest")? {
                ToHost::SshAgent => self.link.dial_ssh_agent()?,
                ToHost::Bridge { index } => {
                    let target = self
                        .bridges
                        .get(index)
                        .with_context(|| format!("unknown bridge index {index}"))?;
                    self.link.dial_bridge(target)?;
                }
                ToHost::Started => {
                    self.started = true;
                    if self.want_stdio {
                        let stream = self.link.dial_stdio()?;
                        self.stdio_shutdown = Some(stream.try_clone()?);
                        let done = self.stdio_done.clone();
                        self.stdio_thread = Some(spawn_slot_log_relay(stream, done)?);
                    }
                    info!("{}: the agent is running", self.slot);
                }
                ToHost::Exited { success, .. } => {
                    self.exited = Some(success);
                    self.exited_at = Some(Instant::now());
                    info!(
                        "{}: the agent is done{}",
                        self.slot,
                        if success { "" } else { ", unsuccessfully" }
                    );
                    if !self.want_stdio || self.stdio_done.load(Ordering::Acquire) {
                        self.stop()?;
                    }
                }
            }
        }
        if let Some(at) = self.exited_at
            && (self.stdio_done.load(Ordering::Acquire) || at.elapsed() >= STDIO_FLUSH_GRACE)
        {
            self.stop()?;
        }
        ensure!(!hung_up || self.exited.is_some(), "the guest hung up");
        Ok(())
    }
}

fn flush_lines(pending: &mut Vec<u8>, is_stderr: bool, final_flush: bool) {
    while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
        let mut line: Vec<u8> = pending.drain(..=pos).collect();
        if line.ends_with(b"\n") {
            line.pop();
        }
        if line.ends_with(b"\r") {
            line.pop();
        }
        crate::log::write_guest_line(is_stderr, &String::from_utf8_lossy(&line));
    }
    if final_flush && !pending.is_empty() {
        let line = std::mem::take(pending);
        crate::log::write_guest_line(is_stderr, &String::from_utf8_lossy(&line));
    }
}

fn spawn_slot_log_relay(mut stream: UnixStream, done: Arc<AtomicBool>) -> Result<JoinHandle<()>> {
    let mut writer = stream.try_clone()?;
    Ok(thread::spawn(move || {
        // CI jobs have no interactive stdin, matching Linux's Stdio::null().
        let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        while let Ok(Some(frame)) = read_frame(&mut stream) {
            match frame {
                StdioFrame::Stdout(bytes) => {
                    out_buf.extend_from_slice(&bytes);
                    flush_lines(&mut out_buf, false, false);
                }
                StdioFrame::Stderr(bytes) => {
                    err_buf.extend_from_slice(&bytes);
                    flush_lines(&mut err_buf, true, false);
                }
                StdioFrame::Exit(_) => break,
                StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
            }
        }
        flush_lines(&mut out_buf, false, true);
        flush_lines(&mut err_buf, true, true);
        done.store(true, Ordering::Release);
    }))
}

impl supervisor::Boot for Boot {
    fn start(&mut self) -> Result<()> {
        match self {
            Boot::Macos(boot) => boot.start(),
            Boot::Linux(boot) => boot.start(),
        }
    }

    fn poll(&mut self) -> Result<Option<bool>> {
        match self {
            Boot::Macos(boot) => boot.poll(),
            Boot::Linux(boot) => boot.poll(),
        }
    }

    fn drain(&mut self) -> Result<()> {
        match self {
            Boot::Macos(boot) => boot.drain(),
            Boot::Linux(boot) => boot.drain(),
        }
    }

    fn force(&mut self) -> Result<()> {
        match self {
            Boot::Macos(boot) => boot.force(),
            Boot::Linux(boot) => boot.force(),
        }
    }

    fn dispose(&mut self) -> Result<()> {
        match self {
            Boot::Macos(boot) => boot.dispose(),
            Boot::Linux(boot) => boot.dispose(),
        }
    }

    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(5))
    }
}

impl supervisor::Boot for MacosBoot {
    fn start(&mut self) -> Result<()> {
        let worker = self.worker.take().context("boot already started")?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&worker);
        let extra = inheritable_fds_above(crabapple::NETWORK_FD);
        // SAFETY: dup2 and fcntl are async-signal-safe, and `extra` is
        // allocated before fork.
        unsafe {
            self.command.pre_exec(move || {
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
        self.command.arg(self.dir.join(crabapple::CONFIG_FILE));
        self.child = Some(
            self.command
                .spawn()
                .with_context(|| format!("starting {:?}", self.command.get_program()))?,
        );
        Ok(())
    }

    // [spec:ars:req:crabapple.lifecycle.recovery]
    fn poll(&mut self) -> Result<Option<bool>> {
        let child = self.child.as_mut().context("boot has not started")?;
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                warn!("{}: Crabapple exited {status}", self.slot);
                if !self.started
                    && let Some((data, key)) = self.snapshot_key.take()
                {
                    snapshot::invalidate(&data, &key);
                }
            }
            return Ok(Some(
                !self.failed && self.exited.is_some() && status.success(),
            ));
        }
        if self.stopped.is_some_and(|at| at.elapsed() >= STOP) {
            warn!("{}: Crabapple did not exit after SIGTERM", self.slot);
            return Ok(Some(false));
        }
        // Once Crabapple is told to stop, there is nothing left to say.
        if !self.failed
            && self.stopped.is_none()
            && let Err(e) = self.talk()
        {
            error!("{}: {e:#}", self.slot);
            self.failed = true;
            self.stop()?;
        }
        Ok(None)
    }

    // [spec:ars:req:crabapple.lifecycle.drain]
    fn drain(&mut self) -> Result<()> {
        if self.control.is_none() {
            info!("{}: the guest has no job yet; stopping it", self.slot);
            return self.stop();
        }
        if !self.drained {
            self.drained = true;
            self.outgoing.extend(serde_json::to_vec(&ToGuest::Drain)?);
            self.outgoing.push(b'\n');
        }
        Ok(())
    }

    fn force(&mut self) -> Result<()> {
        self.stop()
    }

    // [spec:ars:req:crabapple.lifecycle.dispose]
    fn dispose(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            terminate(&mut child)?;
            let deadline = Instant::now() + STOP;
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    warn!("{}: Crabapple did not stop; killing it", self.slot);
                    child.kill()?;
                    child.wait()?;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        self.control = None;
        if let Some(stream) = self.stdio_shutdown.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(handle) = self.stdio_thread.take() {
            let _ = handle.join();
        }
        if let Some((serving, socket)) = self.ssh_agent.take() {
            drop(serving);
            let _ = fs::remove_file(socket);
        }
        remove(&self.dir)
    }

    fn poll_interval(&self) -> Option<Duration> {
        // The guest's network is polled, not woken for.
        Some(Duration::from_millis(5))
    }
}

/// The slot's account: Crabapple runs as it, and macOS keeps its sandbox
/// container in its home.
// [spec:ars:req:crabapple.confinement.identity]
pub(super) struct SlotUser {
    user: User,
    root: bool,
}

impl SlotUser {
    pub(super) fn for_uid(uid: u32, slot_name: &str) -> Result<Self> {
        let root = nix::unistd::geteuid().is_root();
        ensure!(
            root || nix::unistd::geteuid().as_raw() == uid,
            "{slot_name} runs as uid {uid}: run arsonist as root, or as uid {uid}",
        );
        let user = User::from_uid(Uid::from_raw(uid))?.with_context(|| {
            format!(
                "{slot_name} runs as uid {uid}, which has no account; Crabapple's sandbox lives in its home",
            )
        })?;
        Ok(Self { user, root })
    }

    pub(super) fn current_user() -> Result<Self> {
        let uid = nix::unistd::geteuid();
        let user = User::from_uid(uid)?
            .with_context(|| format!("current uid {} has no user account", uid.as_raw()))?;
        Ok(Self {
            user,
            root: uid.is_root(),
        })
    }

    pub(super) fn uid(&self) -> u32 {
        self.user.uid.as_raw()
    }

    fn data(&self) -> PathBuf {
        self.user
            .dir
            .join("Library/Containers")
            .join(crabapple::BUNDLE_ID)
            .join("Data")
    }

    /// The sandbox container's data directory, made by running Crabapple
    /// once if this user never has.
    pub(super) fn container(&self, executable: &Path) -> Result<PathBuf> {
        let data = self.data();
        if !data.is_dir() {
            let status = self
                .command(executable)
                .arg("--init")
                .status()
                .with_context(|| format!("starting {}", executable.display()))?;
            ensure!(status.success(), "{} --init failed", executable.display());
            ensure!(
                data.is_dir(),
                "running Crabapple did not make its sandbox at {}",
                data.display()
            );
        }
        Ok(data)
    }

    // [spec:ars:req:crabapple.confinement.resources]
    pub(super) fn command(&self, executable: &Path) -> Command {
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("HOME", &self.user.dir)
            .env("USER", &self.user.name)
            .stdin(Stdio::null());
        if self.root {
            command
                .uid(self.user.uid.as_raw())
                .gid(self.user.gid.as_raw());
        }
        crate::signals::unblocked(&mut command);
        let extra = inheritable_fds_above(2);
        // SAFETY: fcntl is async-signal-safe, and `extra` is allocated before fork.
        unsafe {
            command.pre_exec(move || {
                for &other in &extra {
                    libc::fcntl(other, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        command
    }

    pub(super) fn own(&self, path: &Path) -> Result<()> {
        if self.root {
            std::os::unix::fs::chown(
                path,
                Some(self.user.uid.as_raw()),
                Some(self.user.gid.as_raw()),
            )
            .with_context(|| format!("chown {}", path.display()))?;
        }
        Ok(())
    }
}

/// Open descriptors above `min` lacking FD_CLOEXEC, so pre_exec can close them
/// at exec without touching Rust's internal spawn pipe.
pub(super) fn inheritable_fds_above(min: i32) -> Vec<i32> {
    let Ok(entries) = fs::read_dir("/dev/fd") else {
        return vec![];
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&fd| fd > min)
        .filter(|&fd| {
            // SAFETY: F_GETFD only queries descriptor flags.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            flags >= 0 && (flags & libc::FD_CLOEXEC) == 0
        })
        .collect()
}

/// SIGTERM, which Crabapple takes as pulling the VM's plug. Only while the
/// child is unreaped, so its pid cannot be anyone else's.
pub(super) fn terminate(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_none() {
        kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).context("stopping Crabapple")?;
    }
    Ok(())
}

/// Listen at the host end of a guest's ssh agent, in a directory only its
/// owner can enter.
pub(super) fn bind_agent_socket(socket: &Path) -> Result<UnixListener> {
    if let Some(dir) = socket.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let _ = fs::remove_file(socket);
    UnixListener::bind(socket).with_context(|| format!("listening at {}", socket.display()))
}

pub(super) fn remove(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", dir.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "macos-vm-tests"))]
mod vm_tests;
