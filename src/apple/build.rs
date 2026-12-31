//! Crabapple (`Virtualization.framework`) `linux/arm64` build-step execution
//! on Apple silicon Macs, reusing `src/apple/linux.rs` VM spawning, vsock
//! relaying, userspace `Link` networking, and host EROFS/ext4 tools.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::UnixDatagram,
    },
    path::{Path, PathBuf},
    process::Child,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use arsonist_boot::{
    BUILD_OUTPUT_VSOCK_PORT, GuestConfig, GuestFile, GuestVolume, SCRATCH_LABEL, SSH_AUTH_SOCK,
    StepCapture, VmInfo,
};

use super::{
    STOP, SlotUser, link,
    linux::{
        BuildOutputHandler, ByteCallback, StdioHandler, VsockRelay, VsockRelayConfig,
        collect_vsock_ports, linux_boot_args, spawn_linux_crabapple, stage_readonly_file,
    },
    network, remove, terminate,
};
use crate::{
    backend::Backend,
    build::{
        image::{host_build_platform, write_files_dir},
        layer::write_layer_tar,
        model::BuildPlatform,
        step::{
            CacheKey, CachePool, StepKind, StepRunResult, StepSpec, authorize_build_step,
            resolve_builder_ssh_agent,
        },
    },
    config::{Config, Network, Sandbox, Tools},
    console, elf,
    images::{
        self, KERNEL_FILE_ARM64, ROOTFS_FILE,
        tools::{self, HostTool},
    },
    initramfs, layers,
    net::SlotAddress,
    registry::Platform,
    sandbox::{
        network::ResolvedNetwork,
        runtime::{CancelToken, StdinInput, StopAction, StopController},
        trust::Peer,
    },
    slot, vm, warn,
};

const DRAIN_GRACE: Duration = Duration::from_secs(10);
const STDIO_FLUSH_GRACE: Duration = Duration::from_secs(2);
const CAPTURE_FLUSH_GRACE: Duration = Duration::from_secs(15);
const MIN_CACHE_DISK_BYTES: u64 = 16 << 30;

/// Executes `@run` and `@system` build steps inside ephemeral Crabapple
/// `linux/arm64` microVMs and streams `/out` or overlayfs upperdir captures
/// over vsock.
#[derive(Debug)]
pub(crate) struct CrabappleBuildRunner {
    state_dir: PathBuf,
    uid_base: u32,
    executable: PathBuf,
    network: Network,
    kernel_args: String,
    sandbox: Sandbox,
    tools: Tools,
    init_bytes: Arc<Vec<u8>>,
    kernel_path: PathBuf,
    kernel_image: String,
    store_key: String,
    cache_root: PathBuf,
    host_platform: BuildPlatform,
    next_slot: AtomicU32,
    container_init: Mutex<()>,
}

/// Resolve an already-installed `linux/arm64` kernel from either the pool
/// kernel store (`[kernel].image`) or the stacks store (`[stacks].kernel`).
pub(crate) fn resolve_installed_kernel(cfg: &Config) -> Option<(PathBuf, String)> {
    let platform = Platform::LinuxArm64;
    if let Ok(Some(kernel)) = images::current_kernel(cfg, platform) {
        let path = kernel.dir.join(KERNEL_FILE_ARM64);
        if path.is_file() {
            return Some((path, kernel.meta.image));
        }
    }
    if cfg.stacks.is_some()
        && cfg.backend.stacks_platform() == Some(platform)
        && let Ok(Some(kernel)) = crate::stack::stack_kernel(cfg)
    {
        let path = kernel.dir.join(KERNEL_FILE_ARM64);
        if path.is_file() {
            return Some((path, kernel.meta.image));
        }
    }
    None
}

/// True when every local prerequisite for Crabapple build VMs (backend,
/// Crabapple executable, `mkfs.erofs`, `mkfs.ext4`, and arm64 `arsonist-init`)
/// is present, so pulling the Linux kernel is sufficient to boot build VMs.
pub(crate) fn has_local_prereqs(cfg: &Config) -> bool {
    cfg.backend == Backend::Crabapple
        && cfg.crabapple.executable.exists()
        && HostTool::MkfsErofs.resolve(&cfg.tools).is_ok()
        && HostTool::MkfsExt4.resolve(&cfg.tools).is_ok()
        && elf::load_init(cfg.linux_init_path(), Platform::LinuxArm64).is_ok()
}

/// Deterministic ext4 volume label (<= 16 bytes) for a persistent build cache.
pub(crate) fn cache_volume_label(key: &CacheKey) -> String {
    format!("bc-{}", &key.digest()[..12])
}

/// Vsock ports Crabapple must listen on for a build step (or interactive shell).
pub(crate) fn build_vsock_ports(ssh_agent: bool, interactive: bool) -> Vec<u32> {
    let mut ports = collect_vsock_ports(ssh_agent, 0, false);
    if !interactive {
        ports.push(BUILD_OUTPUT_VSOCK_PORT);
    }
    ports
}

struct StepNetwork {
    nic_addr: Option<SlotAddress>,
    dns: Vec<Ipv4Addr>,
    link_pair: Option<(link::Link, UnixDatagram)>,
}

struct StagedCaches {
    vm_volumes: Vec<PathBuf>,
    guest_volumes: Vec<GuestVolume>,
    sync_pairs: Vec<(PathBuf, PathBuf)>,
}

impl CrabappleBuildRunner {
    pub(crate) fn try_from_config(
        cfg: &Config,
        store_key: String,
        cache_root: PathBuf,
    ) -> Option<Self> {
        if cfg.backend != Backend::Crabapple || !cfg.crabapple.executable.exists() {
            return None;
        }
        if HostTool::MkfsErofs.resolve(&cfg.tools).is_err()
            || HostTool::MkfsExt4.resolve(&cfg.tools).is_err()
        {
            return None;
        }
        let (kernel_path, kernel_image) = resolve_installed_kernel(cfg)?;
        let init_bytes = elf::load_init(cfg.linux_init_path(), Platform::LinuxArm64).ok()?;
        let sandbox = cfg.sandbox.clone().unwrap_or_default();
        let base_slot = (cfg.slots.len() as u32)
            .saturating_add(sandbox.max_concurrent)
            .saturating_add(64);
        Some(Self {
            state_dir: cfg.state_dir.clone(),
            uid_base: cfg.uid_base,
            executable: cfg.crabapple.executable.clone(),
            network: cfg.network.clone(),
            kernel_args: cfg.kernel.args.clone(),
            sandbox,
            tools: cfg.tools.clone(),
            init_bytes: Arc::new(init_bytes),
            kernel_path,
            kernel_image,
            store_key,
            cache_root,
            host_platform: host_build_platform(),
            next_slot: AtomicU32::new(base_slot),
            container_init: Mutex::new(()),
        })
    }

    pub(crate) fn host_platform(&self) -> BuildPlatform {
        self.host_platform
    }

    fn slot_user(&self, slot_index: u32, run_id: &str) -> Result<SlotUser> {
        if nix::unistd::geteuid().is_root()
            && let Ok(user) = SlotUser::for_uid(self.uid_base + slot_index, run_id)
        {
            return Ok(user);
        }
        SlotUser::current_user()
    }

    fn build_network(&self, slot_index: u32, resolved: &ResolvedNetwork) -> Result<StepNetwork> {
        match resolved {
            ResolvedNetwork::None => Ok(StepNetwork {
                nic_addr: None,
                dns: Vec::new(),
                link_pair: None,
            }),
            ResolvedNetwork::Egress => {
                let addr = self.network.subnet.slot(slot_index)?;
                let uplink = network::Uplink::new(&self.network)?;
                let dns = uplink.resolvers(&self.network.dns)?;
                let pair = link::Link::new(addr.clone(), Some(uplink), dns.clone(), None)?;
                Ok(StepNetwork {
                    nic_addr: Some(addr),
                    dns,
                    link_pair: Some(pair),
                })
            }
            ResolvedNetwork::Allowlist(cidrs) => {
                let addr = self.network.subnet.slot(slot_index)?;
                let mut uplink = network::Uplink::new(&self.network)?;
                let dns = uplink.resolvers(&self.network.dns)?;
                uplink.set_allowlist(cidrs.clone(), &dns);
                let pair = link::Link::new(addr.clone(), Some(uplink), dns.clone(), None)?;
                Ok(StepNetwork {
                    nic_addr: Some(addr),
                    dns,
                    link_pair: Some(pair),
                })
            }
        }
    }

    fn stage_caches(
        &self,
        spec: &StepSpec,
        boot_dir: &Path,
        user: &SlotUser,
        disk_bytes: u64,
    ) -> Result<StagedCaches> {
        let cache_pool = CachePool::new(&self.cache_root);
        let mut vm_volumes = Vec::with_capacity(spec.caches.len());
        let mut guest_volumes = Vec::with_capacity(spec.caches.len());
        let mut sync_pairs = Vec::with_capacity(spec.caches.len());

        for (i, (guest_path, cache_name)) in spec.caches.iter().enumerate() {
            let ck = CacheKey {
                name: cache_name.clone(),
                platform: spec.platform,
                store: self.store_key.clone(),
            };
            let cache_dir = cache_pool.dir_for(&ck);
            fs::create_dir_all(&cache_dir)?;
            let vol_img = cache_dir.join("cache.ext4");
            let label = cache_volume_label(&ck);
            if !vol_img.exists() {
                tools::format_ext4(&self.tools, &vol_img, disk_bytes, &label)?;
            }
            let boot_vol = boot_dir.join(format!("vol-{i:02}.img"));
            if fs::hard_link(&vol_img, &boot_vol).is_err() {
                fs::copy(&vol_img, &boot_vol).with_context(|| {
                    format!(
                        "copying cache {} into {}",
                        vol_img.display(),
                        boot_vol.display()
                    )
                })?;
            }
            fs::set_permissions(&boot_vol, fs::Permissions::from_mode(0o600))?;
            user.own(&boot_vol)?;
            vm_volumes.push(boot_vol.clone());
            guest_volumes.push(GuestVolume {
                label,
                guest_path: guest_path.clone(),
                root: None,
            });
            sync_pairs.push((boot_vol, vol_img));
        }

        Ok(StagedCaches {
            vm_volumes,
            guest_volumes,
            sync_pairs,
        })
    }

    fn stage_rootfs(
        &self,
        spec: &StepSpec,
        boot_dir: &Path,
        work_dir: &Path,
        user: &SlotUser,
    ) -> Result<PathBuf> {
        let mut all_layers = spec.on_layers.clone();
        for wp in &spec.with_parts {
            all_layers.push(wp.layer_blob.clone());
        }
        if let Some(sys_tree) = &spec.system_files {
            let sys_tar_path = work_dir.join("system-files.tar");
            let mut f = File::create(&sys_tar_path)?;
            write_layer_tar(sys_tree, &mut f)?;
            all_layers.push(sys_tar_path);
        }
        let plan = layers::plan(&all_layers)?;
        let rootfs_path = boot_dir.join(ROOTFS_FILE);
        images::make_erofs(&all_layers, &plan, &rootfs_path, "none", &self.tools)?;
        fs::set_permissions(&rootfs_path, fs::Permissions::from_mode(0o644))?;
        user.own(&rootfs_path)?;
        Ok(rootfs_path)
    }

    pub(crate) fn run_vm(&self, spec: &StepSpec) -> Result<StepRunResult> {
        let limits = authorize_build_step(
            &Peer::in_process(),
            &self.sandbox,
            spec.vcpus,
            spec.memory_mib,
            spec.scratch_bytes,
            spec.timeout.map(|d| d.as_secs()),
        )?;

        let slot_index = self.next_slot.fetch_add(1, Ordering::Relaxed);
        let run_id = format!("build-{}-{slot_index}", std::process::id());
        let user = self.slot_user(slot_index, &run_id)?;
        let data = {
            let _guard = self
                .container_init
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            user.container(&self.executable)?
        };
        let boot_dir = data.join(format!("build-{run_id}"));
        let work_dir = self.state_dir.join("build-work").join(&run_id);
        remove(&boot_dir)?;
        remove(&work_dir)?;
        fs::DirBuilder::new().mode(0o700).create(&boot_dir)?;
        user.own(&boot_dir)?;
        fs::create_dir_all(&work_dir)?;

        let mut cleanup = BuildVmCleanup {
            name: spec.part_name.clone(),
            boot_dir: boot_dir.clone(),
            work_dir: work_dir.clone(),
            child: None,
            relay: None,
            link: None,
        };

        let kernel_path = boot_dir.join(KERNEL_FILE_ARM64);
        stage_readonly_file(&self.kernel_path, &kernel_path, &user)?;
        let rootfs_path = self.stage_rootfs(spec, &boot_dir, &work_dir, &user)?;

        let scratch_path = boot_dir.join(vm::jail::SCRATCH);
        tools::prepare_scratch_ext4(
            &self.state_dir,
            &self.tools,
            &scratch_path,
            limits.scratch_bytes,
            SCRATCH_LABEL,
        )?;
        fs::set_permissions(&scratch_path, fs::Permissions::from_mode(0o600))?;
        user.own(&scratch_path)?;

        let cache_disk_bytes = limits.scratch_bytes.max(MIN_CACHE_DISK_BYTES);
        let caches = self.stage_caches(spec, &boot_dir, &user, cache_disk_bytes)?;

        let mut guest_files: Vec<GuestFile> = Vec::new();
        let mut file_sources: Vec<initramfs::FileSource<'_>> = Vec::new();
        for sec in &spec.secrets {
            let mut gf = GuestFile::from(format!("/run/secrets/{}", sec.name));
            gf.read_only = true;
            guest_files.push(gf);
            file_sources.push(initramfs::FileSource::Inline {
                data: &sec.value,
                mode: 0o400,
            });
        }
        let src_dir = work_dir.join("src");
        if let Some(src_tree) = &spec.source {
            let src_tar_path = work_dir.join("source.tar");
            let mut f = File::create(&src_tar_path)?;
            write_layer_tar(src_tree, &mut f)?;
            write_files_dir(&src_dir, &[src_tar_path])?;
            let mut gf = GuestFile::from("/src".to_owned());
            gf.read_only = true;
            guest_files.push(gf);
            file_sources.push(initramfs::FileSource::Host(src_dir.as_path()));
        }

        let resolved_net = ResolvedNetwork::resolve(&spec.network)?;
        let step_net = self.build_network(slot_index, &resolved_net)?;
        let worker = step_net.link_pair.map(|(l, w)| {
            cleanup.link = Some(l);
            w
        });

        let host_ssh_sock = resolve_builder_ssh_agent(spec.ssh_agent)?;
        let ssh_agent_enabled = host_ssh_sock.is_some();
        let mut env = spec.env.clone();
        if ssh_agent_enabled {
            env.retain(|(k, _)| k != "SSH_AUTH_SOCK");
            env.push(("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()));
        }

        let user_opt = if spec.user.is_empty() || spec.user == "0:0" || spec.user == "root" {
            None
        } else {
            Some(spec.user.clone())
        };
        let step_capture = if spec.interactive_shell {
            None
        } else {
            Some(match spec.kind {
                StepKind::Run => StepCapture::Out,
                StepKind::System => StepCapture::Upper,
            })
        };

        let hostname = vm::guest_hostname(&slot::host_name(), &run_id);
        let guest = GuestConfig {
            hostname: hostname.clone(),
            dns: step_net.dns.clone(),
            env,
            agent: spec.argv.clone(),
            cache_paths: vec![],
            cache_drive: false,
            files: guest_files,
            discard: false,
            ssh_agent: ssh_agent_enabled,
            user: user_opt,
            working_dir: Some(spec.workdir.clone()),
            stdio: true,
            bridges: vec![],
            volumes: caches.guest_volumes,
            info: VmInfo {
                slot: run_id.clone(),
                host: slot::host_name(),
                image: format!("build-step:{}", spec.part_name),
                kernel: self.kernel_image.clone(),
                arsonist: env!("CARGO_PKG_VERSION").into(),
            },
            unit: None,
            power_off: true,
            step_capture,
        };

        let initrd_path = boot_dir.join(vm::jail::INITRD);
        initramfs::write_private(&initrd_path, user.uid(), |out| {
            initramfs::write(out, &self.init_bytes, &guest, &file_sources)
        })?;
        let _ = remove(&work_dir);

        let cmdline = linux_boot_args(
            step_net.nic_addr.as_ref(),
            &hostname,
            &step_net.dns,
            &self.kernel_args,
        );
        let vsock_ports = build_vsock_ports(ssh_agent_enabled, spec.interactive_shell);
        let linux_cfg = crabapple::LinuxConfig {
            cpus: limits.vcpus.try_into()?,
            memory_mib: limits.memory_mib,
            kernel: kernel_path,
            initrd: initrd_path.clone(),
            cmdline,
            rootfs: rootfs_path,
            scratch: scratch_path,
            cache: None,
            volumes: caches.vm_volumes,
            mac_address: step_net.nic_addr.as_ref().map(|a| a.guest_mac.clone()),
            vsock_ports,
            acknowledge_vsock: true,
        };
        linux_cfg.validate()?;
        let config_path = boot_dir.join(crabapple::CONFIG_FILE);
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&crabapple::Config::Linux(linux_cfg))?,
        )?;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
        user.own(&config_path)?;

        let mut spawned = spawn_linux_crabapple(&user, &self.executable, &config_path, worker)?;
        let stderr_tail = spawned.child.stderr.take().map(console::tail);
        let console_tail = console::tail(spawned.console_rx);
        cleanup.child = Some(spawned.child);

        let collected_output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let interactive = spec.interactive_shell;
        let stdio = build_stdio_handler(interactive, &collected_output);
        let build_output = build_capture_handler(interactive, &captured);

        let relay = VsockRelay::spawn(
            spawned.vsock_ctrl,
            VsockRelayConfig {
                initrd_path: Some(initrd_path),
                stdio: Some(stdio),
                ssh_agent_socket: host_ssh_sock,
                bridges: vec![],
                on_ready: None,
                build_output,
            },
        )?;
        cleanup.relay = Some(relay);

        let cancel = CancelToken::default();
        let mut stop_ctrl = StopController::new(Instant::now() + limits.timeout, DRAIN_GRACE);
        let vm_status = wait_for_vm(&mut cleanup, &mut stop_ctrl, &cancel, &spec.part_name)?;

        wait_for_relay_flush(cleanup.relay.as_ref(), interactive, stop_ctrl.timed_out());

        let exit_from_stdio = cleanup.relay.as_ref().and_then(VsockRelay::exit_code);
        sync_copied_caches(&caches.sync_pairs);
        cleanup.dispose();

        let stderr_msg = stderr_tail.and_then(|t| t.join().ok()).unwrap_or_default();
        let console_msg = console_tail.join().unwrap_or_default();

        let output_bytes = std::mem::take(&mut *collected_output.lock().unwrap());
        let mut output = String::from_utf8_lossy(&output_bytes).into_owned();
        if exit_from_stdio.is_none() {
            for extra in [&stderr_msg, &console_msg] {
                if !extra.is_empty() {
                    if !output.is_empty() {
                        output.push('\n');
                    }
                    output.push_str(extra);
                }
            }
        }

        let timed_out = stop_ctrl.timed_out();
        let exit_code = match exit_from_stdio {
            Some(code) => code,
            None if timed_out => 143,
            None => bail!(
                "Crabapple VM for step `{}` exited ({vm_status}) before reporting guest status: {output}",
                spec.part_name
            ),
        };

        let capture_tar = if exit_code == 0 && !timed_out && !interactive {
            std::mem::take(&mut *captured.lock().unwrap())
        } else {
            Vec::new()
        };

        Ok(StepRunResult {
            exit_code,
            timed_out,
            output,
            capture_tar,
        })
    }
}

fn build_stdio_handler(interactive: bool, collected: &Arc<Mutex<Vec<u8>>>) -> StdioHandler {
    let stdin_rx = if interactive {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(StdinInput::Data(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send(StdinInput::Eof);
        });
        Some(rx)
    } else {
        None
    };

    let out_buf = collected.clone();
    let err_buf = collected.clone();
    let on_stdout: ByteCallback = if interactive {
        Box::new(|bytes| {
            let _ = io::stdout().write_all(bytes);
            let _ = io::stdout().flush();
        })
    } else {
        Box::new(move |bytes| {
            out_buf.lock().unwrap().extend_from_slice(bytes);
        })
    };
    let on_stderr: ByteCallback = if interactive {
        Box::new(|bytes| {
            let _ = io::stderr().write_all(bytes);
            let _ = io::stderr().flush();
        })
    } else {
        Box::new(move |bytes| {
            err_buf.lock().unwrap().extend_from_slice(bytes);
        })
    };

    StdioHandler::Sandbox {
        forward_stdio: true,
        stdin_rx,
        on_stdout,
        on_stderr,
    }
}

fn build_capture_handler(
    interactive: bool,
    captured: &Arc<Mutex<Vec<u8>>>,
) -> Option<BuildOutputHandler> {
    if interactive {
        return None;
    }
    let captured_bg = captured.clone();
    Some(Box::new(move |mut stream: File| {
        let mut buf = Vec::new();
        if stream.read_to_end(&mut buf).is_ok() {
            *captured_bg.lock().unwrap() = buf;
        }
    }))
}

fn wait_for_relay_flush(relay: Option<&VsockRelay>, interactive: bool, timed_out: bool) {
    let Some(relay) = relay else { return };
    let stdio_deadline = Instant::now() + STDIO_FLUSH_GRACE;
    while !relay.stdio_done() && !relay.is_finished() && Instant::now() < stdio_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if !interactive && relay.exit_code() == Some(0) && !timed_out {
        let capture_deadline = Instant::now() + CAPTURE_FLUSH_GRACE;
        while !relay.capture_done() && !relay.is_finished() && Instant::now() < capture_deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

struct BuildVmCleanup {
    name: String,
    boot_dir: PathBuf,
    work_dir: PathBuf,
    child: Option<Child>,
    relay: Option<VsockRelay>,
    link: Option<link::Link>,
}

impl BuildVmCleanup {
    fn dispose(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = terminate(&mut child);
            let deadline = Instant::now() + STOP;
            while child.try_wait().ok().flatten().is_none() {
                if Instant::now() >= deadline {
                    warn!(
                        "build step {}: Crabapple did not stop; killing it",
                        self.name
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        if let Some(mut relay) = self.relay.take() {
            relay.join();
        }
        drop(self.link.take());
        let _ = remove(&self.boot_dir);
        let _ = remove(&self.work_dir);
    }
}

impl Drop for BuildVmCleanup {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn wait_for_vm(
    cleanup: &mut BuildVmCleanup,
    stop_ctrl: &mut StopController,
    cancel: &CancelToken,
    part_name: &str,
) -> Result<std::process::ExitStatus> {
    let mut drain_pending = false;
    let mut stopped_at: Option<Instant> = None;

    loop {
        if let Some(child) = cleanup.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            return Ok(status);
        }
        if stopped_at.is_some_and(|at| at.elapsed() >= STOP)
            && let Some(child) = cleanup.child.as_mut()
        {
            let _ = child.kill();
        }
        let relay = cleanup.relay.as_ref().expect("relay alive while running");
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                if relay.has_started() {
                    if relay.send_drain().is_err() {
                        drain_pending = true;
                    }
                } else {
                    drain_pending = true;
                }
            }
            StopAction::Force => {
                if stopped_at.is_none()
                    && let Some(child) = cleanup.child.as_mut()
                {
                    stopped_at = Some(Instant::now());
                    let _ = terminate(child);
                }
            }
            StopAction::None => {
                if drain_pending && relay.has_started() && relay.send_drain().is_ok() {
                    drain_pending = false;
                }
            }
        }
        if let Some(link) = cleanup.link.as_mut() {
            let mut moved = false;
            for _ in 0..16 {
                match link.poll() {
                    Ok(true) => moved = true,
                    Ok(false) => break,
                    Err(e) => {
                        warn!("build step {part_name}: link poll error: {e:#}");
                        break;
                    }
                }
            }
            if !moved {
                thread::sleep(Duration::from_millis(2));
            }
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn sync_copied_caches(pairs: &[(PathBuf, PathBuf)]) {
    for (boot_vol, vol_img) in pairs {
        if !boot_vol.exists() || !vol_img.exists() {
            continue;
        }
        let same_inode = fs::metadata(vol_img)
            .ok()
            .zip(fs::metadata(boot_vol).ok())
            .is_some_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino());
        if !same_inode {
            let _ = fs::copy(boot_vol, vol_img);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    use arsonist_boot::{SSH_AGENT_PORT, STDIO_VSOCK_PORT};

    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arsonist-apple-build-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_exec(path: &Path) {
        fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn write_fake_arm64_init(path: &Path) {
        let buf = elf::test_elf_for(
            1,
            Some(arsonist_boot::BOOT_PROTOCOL_VERSION),
            elf::EM_AARCH64,
        );
        fs::write(path, &buf).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn vsock_ports_and_cache_labels_are_deterministic() {
        let normal = build_vsock_ports(false, false);
        assert_eq!(normal, vec![STDIO_VSOCK_PORT, BUILD_OUTPUT_VSOCK_PORT]);

        let with_ssh = build_vsock_ports(true, false);
        assert_eq!(
            with_ssh,
            vec![STDIO_VSOCK_PORT, SSH_AGENT_PORT, BUILD_OUTPUT_VSOCK_PORT]
        );

        let shell = build_vsock_ports(true, true);
        assert_eq!(shell, vec![STDIO_VSOCK_PORT, SSH_AGENT_PORT]);

        let key = CacheKey {
            name: "cargo-registry".into(),
            platform: BuildPlatform::LinuxArm64,
            store: "ghcr.io/example/app".into(),
        };
        let label = cache_volume_label(&key);
        assert!(label.starts_with("bc-"));
        assert!(label.len() <= 16);
        assert_eq!(label, cache_volume_label(&key));
    }

    #[test]
    fn vsock_relay_streams_build_output_capture() {
        let (host_ctrl, child_ctrl) = UnixStream::pair().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured_bg = captured.clone();

        let mut relay = VsockRelay::spawn(
            host_ctrl,
            VsockRelayConfig {
                initrd_path: None,
                stdio: None,
                ssh_agent_socket: None,
                bridges: vec![],
                on_ready: None,
                build_output: Some(Box::new(move |mut stream: File| {
                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).unwrap();
                    *captured_bg.lock().unwrap() = buf;
                })),
            },
        )
        .unwrap();

        let (mut guest_cap, child_cap) = UnixStream::pair().unwrap();
        crabapple::send_vsock_fd(
            child_ctrl.as_raw_fd(),
            BUILD_OUTPUT_VSOCK_PORT,
            child_cap.as_raw_fd(),
        )
        .unwrap();
        let ack_deadline = Instant::now() + Duration::from_secs(2);
        let mut acked = false;
        while Instant::now() < ack_deadline {
            if let Some(crabapple::HostMessage::Received(port)) =
                crabapple::try_recv_host_message(child_ctrl.as_raw_fd()).unwrap()
            {
                assert_eq!(port, BUILD_OUTPUT_VSOCK_PORT);
                acked = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(acked, "expected vsock ack for build output port");
        drop(child_cap);

        let payload = b"synthetic-tar-capture-stream-bytes";
        guest_cap.write_all(payload).unwrap();
        drop(guest_cap);

        let deadline = Instant::now() + Duration::from_secs(2);
        while !relay.capture_done() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(relay.capture_done());
        drop(child_ctrl);
        relay.join();

        assert_eq!(&*captured.lock().unwrap(), payload);
    }

    #[test]
    fn kernel_resolution_checks_pool_and_stack_stores() {
        let root = test_dir("kernel-resolve");
        let state = root.join("state");
        let crab = root.join("crabapple");
        let erofs = root.join("mkfs.erofs");
        let ext4 = root.join("mkfs.ext4");
        let init = root.join("arsonist-init");
        write_exec(&crab);
        write_exec(&erofs);
        write_exec(&ext4);
        write_fake_arm64_init(&init);

        let kernel_hex = "e429dd4328d21a138c43f6503512ded71fa6b7386a390904d55bc8c02c43612a";
        let stack_kernel_ref = format!("ghcr.io/necessary-nu/arsonist-kernel@sha256:{kernel_hex}");
        let cfg_text = format!(
            r#"
backend = "crabapple"
platform = "linux/arm64"
state_dir = "{state}"

[crabapple]
executable = "{crab}"

[kernel]
init = "{init}"

[tools]
mkfs_erofs = "{erofs}"
mkfs_ext4 = "{ext4}"

[stacks]
kernel = "{stack_kernel_ref}"
"#,
            state = state.display(),
            crab = crab.display(),
            init = init.display(),
            erofs = erofs.display(),
            ext4 = ext4.display(),
        );
        let cfg = Config::parse(&cfg_text, Path::new("c.toml"), 8).unwrap();

        assert!(has_local_prereqs(&cfg));
        assert!(resolve_installed_kernel(&cfg).is_none());
        assert!(
            CrabappleBuildRunner::try_from_config(&cfg, "local".into(), root.clone()).is_none()
        );

        let canonical = images::canonical_reference(&stack_kernel_ref).unwrap();
        let stack_kdir = state
            .join("stacks/images.store")
            .join(images::ref_key(&canonical, Platform::LinuxArm64))
            .join(kernel_hex);
        fs::create_dir_all(&stack_kdir).unwrap();
        fs::write(stack_kdir.join(KERNEL_FILE_ARM64), b"ARM64KERNEL").unwrap();
        let meta = images::Meta {
            image: stack_kernel_ref.clone(),
            reference: Some(canonical),
            platform: Some(Platform::LinuxArm64),
            ..Default::default()
        };
        fs::write(
            stack_kdir.join(images::META),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let (kpath, kimg) = resolve_installed_kernel(&cfg).expect("resolved stack kernel");
        assert_eq!(kpath, stack_kdir.join(KERNEL_FILE_ARM64));
        assert_eq!(kimg, stack_kernel_ref);

        let runner = CrabappleBuildRunner::try_from_config(&cfg, "local".into(), root.clone())
            .expect("runner available with stack kernel");
        assert_eq!(runner.host_platform(), BuildPlatform::LinuxArm64);

        let pool_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let pool_canon = images::canonical_reference(&cfg.kernel.image).unwrap();
        let pool_pinned = format!(
            "{}@sha256:{pool_hex}",
            pool_canon.rsplit_once(':').unwrap().0
        );
        let pool_dir = images::kernel_dir(&cfg, Platform::LinuxArm64);
        images::publish(
            &pool_dir,
            pool_hex,
            &pool_pinned,
            &pool_canon,
            &mut |staging| {
                fs::write(staging.join(KERNEL_FILE_ARM64), b"POOLKERNEL")?;
                Ok(images::Meta {
                    image: pool_pinned.clone(),
                    platform: Some(Platform::LinuxArm64),
                    ..Default::default()
                })
            },
        )
        .unwrap();

        let (kpath2, kimg2) = resolve_installed_kernel(&cfg).expect("resolved pool kernel");
        assert!(kpath2.starts_with(&pool_dir));
        assert_eq!(kimg2, pool_pinned);

        let _ = fs::remove_dir_all(&root);
    }
}
