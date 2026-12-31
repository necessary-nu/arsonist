//! Live Firecracker (Linux) and Crabapple (Apple silicon macOS) microVM
//! [`StepRunner`] for `arsonist build` steps and interactive
//! `arsonist build shell` sessions ([spec:ars:req:build.step.isolation],
//! [spec:ars:req:build.step.network], [spec:ars:req:build.step.failure]).

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

use anyhow::Result;
use arsonist_build::model::BuildPlatform;
use arsonist_build::step::{StepRunResult, StepRunner, StepSpec};

use crate::config::Config;

/// Executes `@run` and `@system` build steps inside ephemeral Firecracker or
/// Crabapple microVMs and streams `/out` or overlayfs upperdir captures over
/// vsock.
#[derive(Debug)]
pub struct VmStepRunner {
    #[cfg(target_os = "linux")]
    state_dir: PathBuf,
    #[cfg(target_os = "linux")]
    uid_base: u32,
    #[cfg(target_os = "linux")]
    firecracker_bin: PathBuf,
    #[cfg(target_os = "linux")]
    jailer_bin: PathBuf,
    #[cfg(target_os = "linux")]
    subnet: crate::net::Subnet,
    #[cfg(target_os = "linux")]
    dns: Vec<Ipv4Addr>,
    #[cfg(target_os = "linux")]
    kernel_args: String,
    #[cfg(target_os = "linux")]
    sandbox: crate::config::Sandbox,
    #[cfg(target_os = "linux")]
    tools: crate::config::Tools,
    #[cfg(target_os = "linux")]
    init_bytes: Arc<Vec<u8>>,
    #[cfg(target_os = "linux")]
    kernel_path: PathBuf,
    #[cfg(target_os = "linux")]
    kernel_image: String,
    #[cfg(target_os = "linux")]
    store_key: String,
    #[cfg(target_os = "linux")]
    cache_root: PathBuf,
    #[cfg(target_os = "linux")]
    host_platform: BuildPlatform,
    #[cfg(target_os = "linux")]
    next_slot: AtomicU32,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    crabapple: crate::apple::build::CrabappleBuildRunner,
    #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
    _phantom: std::marker::PhantomData<()>,
}

impl VmStepRunner {
    /// Detect whether this host can boot Linux microVMs for build steps using
    /// `config` (checking hypervisor backend, host tools, kernel, and
    /// `arsonist-init`). Returns `None` when any prerequisite is absent so the
    /// caller can fall back to `--in-place` or report a clear error.
    pub fn try_from_config(
        config: Option<&Config>,
        store_key: String,
        cache_root: PathBuf,
    ) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let cfg = config?;
            if !linux_local_prereqs(cfg) {
                return None;
            }
            let host_platform = arsonist_build::image::host_build_platform();
            let reg_platform = arsonist_build::image::build_platform_to_registry(host_platform);
            let (kernel_path, kernel_image) = resolve_linux_kernel(cfg, reg_platform)?;
            let init_bytes = crate::elf::load_init(cfg.linux_init_path(), reg_platform).ok()?;
            let sandbox = cfg.sandbox.clone().unwrap_or_default();
            let base_slot = (cfg.slots.len() as u32)
                .saturating_add(sandbox.max_concurrent)
                .saturating_add(64);
            Some(Self {
                state_dir: cfg.state_dir.clone(),
                uid_base: cfg.uid_base,
                firecracker_bin: cfg.firecracker.firecracker.clone(),
                jailer_bin: cfg.firecracker.jailer.clone(),
                subnet: cfg.network.subnet,
                dns: cfg.network.dns.clone(),
                kernel_args: cfg.kernel.args.clone(),
                sandbox,
                tools: cfg.tools.clone(),
                init_bytes: Arc::new(init_bytes),
                kernel_path,
                kernel_image,
                store_key,
                cache_root,
                host_platform,
                next_slot: AtomicU32::new(base_slot),
            })
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let cfg = config?;
            let crabapple = crate::apple::build::CrabappleBuildRunner::try_from_config(
                cfg, store_key, cache_root,
            )?;
            Some(Self { crabapple })
        }
        #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            let _ = (config, store_key, cache_root);
            None
        }
    }

    /// True when every local prerequisite (backend, hypervisor binary,
    /// `mkfs.erofs`, `mkfs.ext4`, and `arsonist-init`) is available so pulling
    /// the Linux kernel image once will make [`Self::try_from_config`] succeed.
    pub(crate) fn can_pull_kernel(config: &Config) -> bool {
        #[cfg(target_os = "linux")]
        {
            let reg_platform = arsonist_build::image::build_platform_to_registry(
                arsonist_build::image::host_build_platform(),
            );
            linux_local_prereqs(config)
                && crate::elf::load_init(config.linux_init_path(), reg_platform).is_ok()
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            crate::apple::build::has_local_prereqs(config)
        }
        #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            let _ = config;
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_local_prereqs(cfg: &Config) -> bool {
    cfg.backend == crate::backend::Backend::Firecracker
        && std::path::Path::new("/dev/kvm").exists()
        && cfg.firecracker.firecracker.exists()
        && crate::images::tools::HostTool::MkfsErofs
            .resolve(&cfg.tools)
            .is_ok()
        && crate::images::tools::HostTool::MkfsExt4
            .resolve(&cfg.tools)
            .is_ok()
}

#[cfg(target_os = "linux")]
fn resolve_linux_kernel(
    cfg: &Config,
    reg_platform: crate::registry::Platform,
) -> Option<(PathBuf, String)> {
    let file = crate::images::kernel_file_for(reg_platform);
    if let Ok(Some(kernel)) = crate::images::current_kernel(cfg, reg_platform) {
        let path = kernel.dir.join(file);
        if path.exists() {
            return Some((path, kernel.meta.image));
        }
    }
    if cfg.stacks.is_some()
        && cfg.backend.stacks_platform() == Some(reg_platform)
        && let Ok(Some(kernel)) = crate::stack::stack_kernel(cfg)
    {
        let path = kernel.dir.join(file);
        if path.exists() {
            return Some((path, kernel.meta.image));
        }
    }
    None
}

impl StepRunner for VmStepRunner {
    fn runnable_platforms(&self) -> Vec<BuildPlatform> {
        #[cfg(target_os = "linux")]
        {
            vec![self.host_platform]
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            vec![self.crabapple.host_platform()]
        }
        #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            Vec::new()
        }
    }

    fn run_step(&self, spec: &StepSpec) -> Result<StepRunResult> {
        #[cfg(target_os = "linux")]
        {
            self.run_vm(spec)
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            self.crabapple.run_vm(spec)
        }
        #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            let _ = spec;
            anyhow::bail!("VM step execution is supported only on Linux and Apple silicon macOS")
        }
    }

    fn run_shell(&self, spec: &StepSpec) -> Result<i32> {
        #[cfg(target_os = "linux")]
        {
            let mut shell_spec = spec.clone();
            shell_spec.interactive_shell = true;
            let res = self.run_vm(&shell_spec)?;
            Ok(res.exit_code)
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let mut shell_spec = spec.clone();
            shell_spec.interactive_shell = true;
            let res = self.crabapple.run_vm(&shell_spec)?;
            Ok(res.exit_code)
        }
        #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
        {
            let _ = spec;
            anyhow::bail!("VM step shell is supported only on Linux and Apple silicon macOS")
        }
    }
}

#[cfg(target_os = "linux")]
impl VmStepRunner {
    fn run_vm(&self, spec: &StepSpec) -> Result<StepRunResult> {
        use std::fs::{self, File};
        use std::io::{self, Read, Write};
        use std::os::unix::fs::{PermissionsExt, chown};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::process::{Child, Command, Stdio};
        use std::thread;
        use std::time::{Duration, Instant};

        use anyhow::{Context, bail};
        use arsonist_boot::{
            BUILD_OUTPUT_VSOCK_PORT, GuestConfig, GuestFile, GuestVolume, SCRATCH_LABEL,
            SSH_AGENT_PORT, SSH_AUTH_SOCK, STDIO_VSOCK_PORT, StepCapture, VmInfo,
        };

        use super::limits::authorize_build_step;
        use crate::config::IoEngine;
        use crate::sandbox::io::{StdioFrame, read_frame, write_frame};
        use crate::sandbox::network::{
            ResolvedNetwork, apply_slot_allowlist, remove_slot_allowlist,
        };
        use crate::sandbox::runtime::{CancelToken, StopAction, StopController};
        use crate::sandbox::trust::Peer;
        use crate::{console, firecracker, images, initramfs, layers, net, signals, slot, vm};
        use arsonist_build::layer::write_layer_tar;
        use arsonist_build::step::{CacheKey, CachePool, StepKind, resolve_builder_ssh_agent};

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
        let use_jailer = nix::unistd::geteuid().is_root() && self.jailer_bin.exists();
        let uid = if use_jailer {
            self.uid_base + slot_index
        } else {
            nix::unistd::geteuid().as_raw()
        };

        let jail_base = self.state_dir.join("build-jail");
        let exec_name = self
            .firecracker_bin
            .file_name()
            .context("firecracker path names no file")?;
        let id_dir = jail_base.join(exec_name).join(&run_id);
        let jail_root = id_dir.join("root");
        let work_dir = id_dir.join("work");
        let _ = fs::remove_dir_all(&id_dir);
        fs::create_dir_all(&jail_root)?;
        fs::create_dir_all(&work_dir)?;

        struct Cleanup {
            child: Option<Child>,
            allowlist_tap: Option<String>,
            tap_addr: Option<net::SlotAddress>,
            id_dir: PathBuf,
        }
        impl Cleanup {
            fn dispose(&mut self) {
                if let Some(mut c) = self.child.take() {
                    if c.try_wait().ok().flatten().is_none() {
                        let _ = c.kill();
                    }
                    let _ = c.wait();
                }
                if let Some(tap) = self.allowlist_tap.take() {
                    let _ = remove_slot_allowlist(&tap);
                }
                if let Some(addr) = self.tap_addr.take() {
                    let _ = net::tap_down(&addr);
                }
                let _ = fs::remove_dir_all(&self.id_dir);
            }
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.dispose();
            }
        }
        let mut cleanup = Cleanup {
            child: None,
            allowlist_tap: None,
            tap_addr: None,
            id_dir: id_dir.clone(),
        };

        let in_jail = |name: &str| jail_root.join(name);

        let kernel_dst = in_jail(vm::jail::KERNEL);
        if fs::hard_link(&self.kernel_path, &kernel_dst).is_err() {
            fs::copy(&self.kernel_path, &kernel_dst).with_context(|| {
                format!(
                    "copying kernel {} into {}",
                    self.kernel_path.display(),
                    kernel_dst.display()
                )
            })?;
        }

        // Build read-only EROFS rootfs from `on` layers, `with` parts, and any `@system` files.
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
        let rootfs_path = in_jail(vm::jail::ROOTFS);
        images::make_erofs(&all_layers, &plan, &rootfs_path, "none", &self.tools)?;

        // Create writable ext4 scratch drive (backs overlay upperdir and `/out`).
        let scratch_path = in_jail(vm::jail::SCRATCH);
        slot::make_ext4(&scratch_path, limits.scratch_bytes, SCRATCH_LABEL)?;
        if use_jailer {
            chown(&scratch_path, Some(uid), Some(uid))?;
        }

        // Prepare persistent ext4 volumes for named step caches.
        let cache_pool = CachePool::new(&self.cache_root);
        let mut volume_jail_paths = Vec::with_capacity(spec.caches.len());
        let mut guest_volumes = Vec::with_capacity(spec.caches.len());
        for (i, (guest_path, cache_name)) in spec.caches.iter().enumerate() {
            let ck = CacheKey {
                name: cache_name.clone(),
                platform: spec.platform,
                store: self.store_key.clone(),
            };
            let cache_dir = cache_pool.dir_for(&ck);
            fs::create_dir_all(&cache_dir)?;
            let vol_img = cache_dir.join("cache.ext4");
            let label = format!("bc{i:02}");
            if !vol_img.exists() {
                slot::make_ext4(&vol_img, 2 << 30, &label)?;
            }
            let jail_name = format!("vol-{i:02}.img");
            let jail_vol = in_jail(&jail_name);
            if use_jailer {
                chown(&vol_img, Some(uid), Some(uid))?;
            }
            if fs::hard_link(&vol_img, &jail_vol).is_err() {
                fs::copy(&vol_img, &jail_vol)?;
                if use_jailer {
                    chown(&jail_vol, Some(uid), Some(uid))?;
                }
            }
            volume_jail_paths.push(jail_name);
            guest_volumes.push(GuestVolume {
                label,
                guest_path: guest_path.clone(),
                root: None,
            });
        }

        // Prepare initramfs files: secrets (0400) and optional read-only `/src`.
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
            arsonist_build::image::write_files_dir(&src_dir, &[src_tar_path])?;
            let mut gf = GuestFile::from("/src".to_owned());
            gf.read_only = true;
            guest_files.push(gf);
            file_sources.push(initramfs::FileSource::Host(src_dir.as_path()));
        }

        let resolved_net = ResolvedNetwork::resolve(&spec.network)?;
        let need_net = !matches!(resolved_net, ResolvedNetwork::None);
        let addr = if need_net {
            Some(self.subnet.slot(slot_index)?)
        } else {
            None
        };
        let dns = if need_net {
            if self.dns.is_empty() {
                net::host_resolvers()?
            } else {
                self.dns.clone()
            }
        } else {
            Vec::new()
        };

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
            dns: dns.clone(),
            env,
            agent: spec.argv.clone(),
            cache_paths: vec![],
            cache_drive: false,
            files: guest_files,
            discard: self.sandbox.io_engine == IoEngine::Sync,
            ssh_agent: ssh_agent_enabled,
            user: user_opt,
            working_dir: Some(spec.workdir.clone()),
            stdio: true,
            bridges: vec![],
            volumes: guest_volumes,
            info: VmInfo {
                slot: run_id.clone(),
                host: slot::host_name(),
                image: format!("build-step:{}", spec.part_name),
                kernel: self.kernel_image.clone(),
                arsonist: env!("CARGO_PKG_VERSION").into(),
            },
            unit: None,
            power_off: false,
            step_capture,
        };

        let initrd_path = in_jail(vm::jail::INITRD);
        initramfs::write_private(&initrd_path, uid, |out| {
            initramfs::write(out, &self.init_bytes, &guest, &file_sources)
        })?;

        let boot_args = vm::boot_args(addr.as_ref(), &hostname, &dns, &self.kernel_args);
        let mut vm_config = vm::firecracker_machine(&vm::MachineSpec {
            vcpus: limits.vcpus,
            memory_mib: limits.memory_mib,
            io_engine: self.sandbox.io_engine,
            addr: addr.as_ref(),
            boot_args: &boot_args,
            cache_drive: false,
            volumes: &volume_jail_paths,
            vsock: true,
        });
        if !use_jailer {
            let prefix = jail_root.to_string_lossy().into_owned();
            if let Some(bs) = vm_config.get_mut("boot-source") {
                bs["kernel_image_path"] =
                    serde_json::json!(format!("{prefix}/{}", vm::jail::KERNEL));
                bs["initrd_path"] = serde_json::json!(format!("{prefix}/{}", vm::jail::INITRD));
            }
            if let Some(drives) = vm_config.get_mut("drives").and_then(|d| d.as_array_mut()) {
                for drv in drives {
                    if let Some(p) = drv.get("path_on_host").and_then(|v| v.as_str()) {
                        let rel = p.trim_start_matches('/');
                        drv["path_on_host"] = serde_json::json!(format!("{prefix}/{rel}"));
                    }
                }
            }
            if let Some(vsock) = vm_config.get_mut("vsock") {
                vsock["uds_path"] = serde_json::json!(format!("{prefix}/{}", vm::jail::VSOCK));
            }
        }
        let vm_config_path = in_jail(vm::jail::VM_CONFIG);
        fs::write(&vm_config_path, serde_json::to_vec_pretty(&vm_config)?)?;

        let bind_vsock = |port: u32| -> Result<UnixListener> {
            let p = in_jail(&vm::jail::vsock_listener(port));
            let _ = fs::remove_file(&p);
            let l =
                UnixListener::bind(&p).with_context(|| format!("listening at {}", p.display()))?;
            if use_jailer {
                chown(&p, Some(uid), Some(uid))?;
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
            l.set_nonblocking(true)?;
            Ok(l)
        };

        let stdio_listener = bind_vsock(STDIO_VSOCK_PORT)?;
        let capture_listener = if !spec.interactive_shell {
            Some(bind_vsock(BUILD_OUTPUT_VSOCK_PORT)?)
        } else {
            None
        };
        let ssh_listener = if ssh_agent_enabled {
            Some(bind_vsock(SSH_AGENT_PORT)?)
        } else {
            None
        };

        if let Some(ref slot_addr) = addr {
            net::tap_up(slot_addr, uid)?;
            cleanup.tap_addr = Some(slot_addr.clone());
            if let ResolvedNetwork::Allowlist(ref cidrs) = resolved_net {
                apply_slot_allowlist(&slot_addr.tap, cidrs, &dns)?;
                cleanup.allowlist_tap = Some(slot_addr.tap.clone());
            }
        }

        let vm_done = Arc::new(AtomicBool::new(false));
        let stdio_exit = Arc::new(Mutex::new(None::<i32>));
        let collected_output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let interactive = spec.interactive_shell;

        let vm_done_s = vm_done.clone();
        let stdio_exit_s = stdio_exit.clone();
        let output_s = collected_output.clone();
        let stdio_thread = thread::spawn(move || {
            let stream = loop {
                if vm_done_s.load(Ordering::Acquire) {
                    return;
                }
                match stdio_listener.accept() {
                    Ok((s, _)) => break s,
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
            let stdin_thread = thread::spawn(move || {
                if interactive {
                    let mut stdin = io::stdin().lock();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if write_frame(&mut writer, &StdioFrame::Stdin(buf[..n].to_vec()))
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
                let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
            });
            while let Ok(Some(frame)) = read_frame(&mut reader) {
                match frame {
                    StdioFrame::Stdout(bytes) => {
                        if interactive {
                            let _ = io::stdout().write_all(&bytes);
                            let _ = io::stdout().flush();
                        } else {
                            output_s.lock().unwrap().extend_from_slice(&bytes);
                        }
                    }
                    StdioFrame::Stderr(bytes) => {
                        if interactive {
                            let _ = io::stderr().write_all(&bytes);
                            let _ = io::stderr().flush();
                        } else {
                            output_s.lock().unwrap().extend_from_slice(&bytes);
                        }
                    }
                    StdioFrame::Exit(code) => {
                        *stdio_exit_s.lock().unwrap() = Some(code);
                        break;
                    }
                    _ => {}
                }
            }
            drop(stdin_thread);
        });

        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let capture_thread = capture_listener.map(|listener| {
            let vm_done_c = vm_done.clone();
            let captured_c = captured.clone();
            thread::spawn(move || {
                let mut stream = loop {
                    if vm_done_c.load(Ordering::Acquire) {
                        return;
                    }
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => return,
                    }
                };
                let _ = stream.set_nonblocking(false);
                let mut buf = Vec::new();
                if stream.read_to_end(&mut buf).is_ok() {
                    *captured_c.lock().unwrap() = buf;
                }
            })
        });

        let ssh_thread = match (ssh_listener, host_ssh_sock) {
            (Some(listener), Some(host_sock)) => {
                let vm_done_a = vm_done.clone();
                Some(thread::spawn(move || {
                    while !vm_done_a.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((guest_stream, _)) => {
                                let target = host_sock.clone();
                                thread::spawn(move || {
                                    let _ = guest_stream.set_nonblocking(false);
                                    if let Ok(host_stream) = UnixStream::connect(&target) {
                                        let Ok(mut g_w) = guest_stream.try_clone() else {
                                            return;
                                        };
                                        let Ok(mut h_w) = host_stream.try_clone() else {
                                            return;
                                        };
                                        let mut g_r = guest_stream;
                                        let mut h_r = host_stream;
                                        let t = thread::spawn(move || {
                                            let _ = io::copy(&mut g_r, &mut h_w);
                                        });
                                        let _ = io::copy(&mut h_r, &mut g_w);
                                        let _ = t.join();
                                    }
                                });
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(20));
                            }
                            Err(_) => break,
                        }
                    }
                }))
            }
            _ => None,
        };

        let mut child = if use_jailer {
            let jailer_args = [
                "--id".to_owned(),
                run_id.clone(),
                "--exec-file".to_owned(),
                self.firecracker_bin.to_string_lossy().into_owned(),
                "--uid".to_owned(),
                uid.to_string(),
                "--gid".to_owned(),
                uid.to_string(),
                "--chroot-base-dir".to_owned(),
                jail_base.to_string_lossy().into_owned(),
                "--cgroup-version".to_owned(),
                "2".to_owned(),
                "--".to_owned(),
                "--level".to_owned(),
                "Warning".to_owned(),
                "--config-file".to_owned(),
                format!("/{}", vm::jail::VM_CONFIG),
                "--api-sock".to_owned(),
                format!("/{}", vm::jail::API_SOCKET),
            ];
            signals::unblocked(&mut Command::new(&self.jailer_bin))
                .args(jailer_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("starting {}", self.jailer_bin.display()))?
        } else {
            let api_sock = in_jail(vm::jail::API_SOCKET);
            let _ = fs::remove_file(&api_sock);
            signals::unblocked(&mut Command::new(&self.firecracker_bin))
                .args([
                    "--level",
                    "Warning",
                    "--config-file",
                    &vm_config_path.to_string_lossy(),
                    "--api-sock",
                    &api_sock.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("starting {}", self.firecracker_bin.display()))?
        };
        let stderr_tail = child.stderr.take().map(console::tail);
        cleanup.child = Some(child);

        let api_sock = in_jail(vm::jail::API_SOCKET);
        let cancel = CancelToken::default();
        let mut stop_ctrl =
            StopController::new(Instant::now() + limits.timeout, Duration::from_secs(10));
        let mut initrd_left = true;
        let mut drain_pending = false;

        let vm_status = loop {
            if let Some(child) = cleanup.child.as_mut()
                && let Some(st) = child.try_wait()?
            {
                break st;
            }
            if initrd_left && firecracker::instance_state(&api_sock).as_deref() == Some("Running") {
                let _ = fs::remove_file(&initrd_path);
                initrd_left = false;
            }
            match stop_ctrl.step(Instant::now(), &cancel) {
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
        let _ = stdio_thread.join();
        if let Some(t) = capture_thread {
            let _ = t.join();
        }
        if let Some(t) = ssh_thread {
            let _ = t.join();
        }
        let fc_stderr = stderr_tail.and_then(|t| t.join().ok()).unwrap_or_default();

        // Sync back any updated cache volumes when copied across filesystems.
        for (i, (_, cache_name)) in spec.caches.iter().enumerate() {
            let ck = CacheKey {
                name: cache_name.clone(),
                platform: spec.platform,
                store: self.store_key.clone(),
            };
            let vol_img = cache_pool.dir_for(&ck).join("cache.ext4");
            let jail_vol = in_jail(&format!("vol-{i:02}.img"));
            if jail_vol.exists() && vol_img.exists() {
                let same_inode = fs::metadata(&vol_img)
                    .ok()
                    .zip(fs::metadata(&jail_vol).ok())
                    .is_some_and(|(a, b)| {
                        use std::os::unix::fs::MetadataExt;
                        a.dev() == b.dev() && a.ino() == b.ino()
                    });
                if !same_inode {
                    let _ = fs::copy(&jail_vol, &vol_img);
                }
            }
        }

        cleanup.dispose();

        let output_bytes = std::mem::take(&mut *collected_output.lock().unwrap());
        let mut output = String::from_utf8_lossy(&output_bytes).into_owned();
        if !fc_stderr.is_empty() && stdio_exit.lock().unwrap().is_none() {
            if !output.is_empty() {
                output.push('\n');
            }
            output.push_str(&fc_stderr);
        }

        let timed_out = stop_ctrl.timed_out();
        let exit_code = match *stdio_exit.lock().unwrap() {
            Some(code) => code,
            None if timed_out => 143,
            None => bail!(
                "Firecracker VM for step `{}` exited ({vm_status}) before reporting guest status: {output}",
                spec.part_name
            ),
        };

        let capture_tar = if exit_code == 0 && !timed_out && !spec.interactive_shell {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_runner_returns_none_without_config_or_missing_kernel() {
        assert!(
            VmStepRunner::try_from_config(None, "local".into(), PathBuf::from("/tmp")).is_none()
        );
        let cfg = Config::parse(
            "state_dir = '/nonexistent-arsonist-test-state'\n[sandbox]\nmax_concurrent = 1\n",
            std::path::Path::new("c.toml"),
            4,
        )
        .unwrap();
        assert!(
            VmStepRunner::try_from_config(Some(&cfg), "local".into(), PathBuf::from("/tmp"))
                .is_none()
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn vm_runner_detects_crabapple_config_with_installed_kernel() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "arsonist-vm-runner-crabapple-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let make_exec = |name: &str| {
            let p = root.join(name);
            fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let crab = make_exec("crabapple");
        let erofs = make_exec("mkfs.erofs");
        let ext4 = make_exec("mkfs.ext4");

        let init = root.join("arsonist-init");
        let elf_bytes = crate::elf::test_elf_for(
            1,
            Some(arsonist_boot::BOOT_PROTOCOL_VERSION),
            crate::elf::EM_AARCH64,
        );
        fs::write(&init, &elf_bytes).unwrap();
        fs::set_permissions(&init, fs::Permissions::from_mode(0o755)).unwrap();

        let state = root.join("state");
        let cfg = Config::parse(
            &format!(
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

[sandbox]
max_concurrent = 1
"#,
                state = state.display(),
                crab = crab.display(),
                init = init.display(),
                erofs = erofs.display(),
                ext4 = ext4.display(),
            ),
            std::path::Path::new("c.toml"),
            8,
        )
        .unwrap();

        assert!(VmStepRunner::can_pull_kernel(&cfg));
        assert!(VmStepRunner::try_from_config(Some(&cfg), "local".into(), root.clone()).is_none());

        let hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let canon = crate::image_name::canonical_reference(&cfg.kernel.image).unwrap();
        let pinned = format!("{}@sha256:{hex}", canon.rsplit_once(':').unwrap().0);
        let kdir = crate::images::kernel_dir(&cfg, crate::registry::Platform::LinuxArm64);
        crate::images::publish(&kdir, hex, &pinned, &canon, &mut |staging| {
            fs::write(staging.join(crate::images::KERNEL_FILE_ARM64), b"ARM64")?;
            Ok(crate::images::Meta {
                image: pinned.clone(),
                platform: Some(crate::registry::Platform::LinuxArm64),
                ..Default::default()
            })
        })
        .unwrap();

        let runner = VmStepRunner::try_from_config(Some(&cfg), "local".into(), root.clone())
            .expect("Crabapple VmStepRunner should initialize with installed kernel");
        assert_eq!(runner.runnable_platforms(), vec![BuildPlatform::LinuxArm64]);

        let _ = fs::remove_dir_all(&root);
    }
}
