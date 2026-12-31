//! Single-process macOS stack supervisor embedding [`StackRouter`]. Manages
//! unit `after` dependency ordering, `tcp` and vsock `command` readiness,
//! exponential restart backoff, per-unit log files, boot/volume locks, and
//! Crabapple Linux child lifecycles. Runs unprivileged under the current user's
//! App Sandbox container for local dev, and drops Crabapple children to
//! `stacks.uid_base + block` when run as root.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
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

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{STOP, SlotUser, linux, network, remove, stack_router::StackRouter, terminate};
use crate::{
    config::Config,
    elf, error,
    images::{KERNEL_FILE_ARM64, ROOTFS_FILE},
    info, initramfs,
    protocol::CLOCK_VSOCK_PORT,
    registry::Platform,
    signals, slot,
    stack::{
        Assignments, Stack, StackVolumes, StacksLock,
        address::unit_address,
        boots::{BOOT_ID, BootRef, RUN_LOCK, unit_dir},
        file::{NetworkMode, ReadyCheck, Unit, UnitKind},
        grants::check_grant,
        guest::{UnitBoot, guest_config, read_env_files, resolve_unit_files},
        images as stack_images,
        network::{check_published, unit_rules},
        networks::RemoteMembers,
        registration, stacks_dir,
        tls_routes::{Routes, routes_dir},
        volumes::AttachedVolume,
    },
    warn,
};

const SUPERVISOR_SOCK: &str = "supervisor.sock";
const SUPERVISOR_LOCK: &str = "supervisor.lock";
const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(30);

/// Resolve the UID a stack unit's Crabapple child runs under:
/// `stacks.uid_base + block` when run as root, or the current user's UID when
/// running unprivileged for local development.
// [spec:ars:req:macos-linux.stacks.supervisor]
pub fn resolve_unit_uid(is_root: bool, current_uid: u32, uid_base: u32, block: u32) -> Result<u32> {
    if is_root {
        uid_base
            .checked_add(block)
            .context("stacks.uid_base + block overflows u32")
    } else {
        Ok(current_uid)
    }
}

fn slot_user_for_unit(uid_base: u32, block: u32, label: &str) -> Result<SlotUser> {
    let is_root = nix::unistd::geteuid().is_root();
    if is_root {
        let uid = resolve_unit_uid(true, 0, uid_base, block)?;
        SlotUser::for_uid(uid, label)
    } else {
        SlotUser::current_user()
    }
}

/// Topological start order respecting `unit.after` dependencies (dependencies
/// precede dependents; ties broken lexicographically for determinism).
// [spec:ars:req:macos-linux.stacks.supervisor]
pub fn topo_start_order(stack: &Stack) -> Result<Vec<String>> {
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, _, unit) in stack.units() {
        indegree.entry(name.to_string()).or_insert(0);
        for dep in &unit.after {
            ensure!(
                stack.unit(dep).is_some(),
                "stack {}:{name} depends on unknown unit {dep}",
                stack.name
            );
            *indegree.entry(name.to_string()).or_insert(0) += 1;
            dependents
                .entry(dep.clone())
                .or_default()
                .push(name.to_string());
        }
    }
    let mut ready: VecDeque<String> = indegree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(indegree.len());
    while let Some(name) = ready.pop_front() {
        order.push(name.clone());
        if let Some(children) = dependents.get(&name) {
            let mut newly_ready = Vec::new();
            for child in children {
                let deg = indegree.get_mut(child).expect("in indegree");
                *deg -= 1;
                if *deg == 0 {
                    newly_ready.push(child.clone());
                }
            }
            newly_ready.sort();
            ready.extend(newly_ready);
        }
    }
    ensure!(
        order.len() == indegree.len(),
        "stack {} has a dependency cycle in `after`",
        stack.name
    );
    Ok(order)
}

/// Reverse topological order for stopping units (dependents stop before their
/// dependencies).
// [spec:ars:req:macos-linux.stacks.supervisor]
pub fn topo_stop_order(stack: &Stack) -> Result<Vec<String>> {
    let mut order = topo_start_order(stack)?;
    order.reverse();
    Ok(order)
}

/// Exponential restart backoff (`1s -> 2s -> 4s -> ... -> 30s`), resetting to
/// `1s` once a service remains healthy for [`HEALTHY_RESET`].
// [spec:ars:req:macos-linux.stacks.supervisor]
#[derive(Debug, Clone)]
pub struct RestartBackoff {
    current: Duration,
}

impl Default for RestartBackoff {
    fn default() -> Self {
        Self {
            current: BACKOFF_INITIAL,
        }
    }
}

impl RestartBackoff {
    pub fn next_delay(&mut self, healthy_for: Option<Duration>) -> Duration {
        if healthy_for.is_some_and(|d| d >= HEALTHY_RESET) {
            self.current = BACKOFF_INITIAL;
        }
        let delay = self.current;
        self.current = (self.current * 2).min(BACKOFF_MAX);
        delay
    }

    pub fn reset(&mut self) {
        self.current = BACKOFF_INITIAL;
    }
}

pub fn unit_log_path(state_dir: &Path, stack: &str, unit: &str) -> PathBuf {
    stacks_dir(state_dir)
        .join(stack)
        .join("logs")
        .join(format!("{unit}.log"))
}

fn append_unit_log(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut open = OpenOptions::new();
    open.create(true).append(true).mode(0o600);
    if let Ok(mut f) = open.open(path) {
        let clean = line.replace('\0', " ");
        let _ = writeln!(f, "{clean}");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnitPhase {
    Stopped,
    WaitingDeps,
    Starting,
    Ready,
    Succeeded,
    Failed,
    Backoff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitStatus {
    pub stack: String,
    pub unit: String,
    pub kind: String,
    pub phase: UnitPhase,
    pub ready: bool,
    pub ip: Option<Ipv4Addr>,
    pub image: String,
    pub restarts: u32,
    pub last_exit: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnitAction {
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum SupervisorReq {
    Reconcile {
        stack: String,
        units: Vec<String>,
    },
    Act {
        stack: String,
        units: Vec<String>,
        action: UnitAction,
    },
    StopStack {
        stack: String,
    },
    Status {
        stack: Option<String>,
    },
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SupervisorResp {
    Ok {
        #[serde(default)]
        units: Vec<UnitStatus>,
    },
    Err {
        message: String,
    },
}

struct RunningUnit {
    child: Child,
    relay: linux::VsockRelay,
    console_thread: JoinHandle<()>,
    boot_dir: PathBuf,
    guest_ip: Ipv4Addr,
    _run_lock: File,
    _volumes: Vec<AttachedVolume>,
    started_at: Instant,
    ready_at: Option<Instant>,
    cmd_ready: Arc<AtomicBool>,
    last_tcp_probe: Option<Instant>,
    draining_since: Option<Instant>,
}

impl RunningUnit {
    fn cleanup(mut self) -> Ipv4Addr {
        let guest_ip = self.guest_ip;
        self.relay.join();
        let _ = self.console_thread.join();
        let _ = remove(&self.boot_dir);
        guest_ip
    }
}

struct SupervisedUnit {
    stack_name: String,
    unit_name: String,
    kind: UnitKind,
    unit: Unit,
    desired_up: bool,
    phase: UnitPhase,
    ip: Option<Ipv4Addr>,
    restarts: u32,
    last_exit: Option<i32>,
    backoff: RestartBackoff,
    retry_after: Option<Instant>,
    running: Option<RunningUnit>,
}

impl SupervisedUnit {
    fn status(&self) -> UnitStatus {
        UnitStatus {
            stack: self.stack_name.clone(),
            unit: self.unit_name.clone(),
            kind: match self.kind {
                UnitKind::Service => "service".into(),
                UnitKind::Job => "job".into(),
            },
            phase: self.phase,
            ready: matches!(self.phase, UnitPhase::Ready | UnitPhase::Succeeded),
            ip: self.ip,
            image: self.unit.image.clone(),
            restarts: self.restarts,
            last_exit: self.last_exit,
        }
    }
}

/// Embedded single-process macOS stack supervisor runtime.
// [spec:ars:req:macos-linux.stacks.supervisor]
struct MacosStackSupervisor {
    config_path: PathBuf,
    config: Config,
    router: StackRouter,
    stacks: BTreeMap<String, Stack>,
    assignments: Assignments,
    units: BTreeMap<(String, String), SupervisedUnit>,
    boot_seq: u64,
    shutdown: bool,
}

impl MacosStackSupervisor {
    fn new(config_path: PathBuf, config: Config, bind_ip: Ipv4Addr) -> Result<Self> {
        let router = StackRouter::start(bind_ip);
        let mut sup = Self {
            config_path,
            config,
            router,
            stacks: BTreeMap::new(),
            assignments: Assignments::default(),
            units: BTreeMap::new(),
            boot_seq: 0,
            shutdown: false,
        };
        sup.reload_registered(None, &[])?;
        Ok(sup)
    }

    fn reload_registered(
        &mut self,
        start_stack: Option<&str>,
        target_units: &[String],
    ) -> Result<()> {
        if self.config_path.is_file() {
            self.config = Config::load(&self.config_path)?;
        }
        let lock = StacksLock::acquire(&self.config.state_dir)?;
        let registered = registration::load_all(&lock)?;
        let assignments = Assignments::load(&lock)?;
        let stacks_cfg = self.config.stacks()?;
        let rules = unit_rules(
            &self.config,
            &registered,
            &assignments,
            &RemoteMembers::default(),
        )?;
        let (tls_routes, warnings) = Routes::build(stacks_cfg, &rules)?;
        for warning in warnings {
            warn!("{warning}");
        }
        tls_routes.save(&routes_dir(&self.config.state_dir))?;
        self.router.update_policy(rules, tls_routes)?;

        let mut next_stacks = BTreeMap::new();
        let mut present_keys = HashSet::new();
        let mut to_restart = Vec::new();
        for stack in registered {
            for (uname, kind, unit) in stack.units() {
                let key = (stack.name.clone(), uname.to_string());
                present_keys.insert(key.clone());
                let ip = assignments
                    .block(&stack.name, uname)
                    .and_then(|b| unit_address(stacks_cfg, b).ok())
                    .map(|a| a.link.guest_ip);
                let select_start = start_stack == Some(stack.name.as_str())
                    && (target_units.is_empty() || target_units.iter().any(|u| u == uname));
                match self.units.get_mut(&key) {
                    Some(existing) => {
                        let changed = existing.unit != *unit;
                        existing.unit = unit.clone();
                        existing.kind = kind;
                        existing.ip = ip;
                        if select_start {
                            existing.desired_up = true;
                            if changed && existing.running.is_some() && kind == UnitKind::Service {
                                to_restart.push(key.clone());
                            } else if matches!(
                                existing.phase,
                                UnitPhase::Stopped | UnitPhase::Failed | UnitPhase::Succeeded
                            ) {
                                existing.phase = UnitPhase::WaitingDeps;
                                existing.retry_after = None;
                                existing.backoff.reset();
                            }
                        }
                    }
                    None => {
                        self.units.insert(
                            key,
                            SupervisedUnit {
                                stack_name: stack.name.clone(),
                                unit_name: uname.to_string(),
                                kind,
                                unit: unit.clone(),
                                desired_up: select_start,
                                phase: if select_start {
                                    UnitPhase::WaitingDeps
                                } else {
                                    UnitPhase::Stopped
                                },
                                ip,
                                restarts: 0,
                                last_exit: None,
                                backoff: RestartBackoff::default(),
                                retry_after: None,
                                running: None,
                            },
                        );
                    }
                }
            }
            next_stacks.insert(stack.name.clone(), stack);
        }

        for key in to_restart {
            self.stop_unit_now(&key);
            if let Some(u) = self.units.get_mut(&key) {
                u.desired_up = true;
                u.phase = UnitPhase::WaitingDeps;
                u.retry_after = None;
                u.backoff.reset();
            }
        }

        // Stop and remove any units no longer registered.
        let removed: Vec<(String, String)> = self
            .units
            .keys()
            .filter(|k| !present_keys.contains(*k))
            .cloned()
            .collect();
        for key in removed {
            self.stop_unit_now(&key);
            self.units.remove(&key);
        }

        self.stacks = next_stacks;
        self.assignments = assignments;
        Ok(())
    }

    fn deps_satisfied(&self, stack_name: &str, unit: &Unit) -> bool {
        unit.after.iter().all(|dep| {
            self.units
                .get(&(stack_name.to_string(), dep.clone()))
                .is_some_and(|u| match u.kind {
                    UnitKind::Service => u.phase == UnitPhase::Ready,
                    UnitKind::Job => u.phase == UnitPhase::Succeeded,
                })
        })
    }

    fn tick(&mut self) {
        let keys: Vec<(String, String)> = self.units.keys().cloned().collect();
        // 1. Poll running units (exits, readiness, drain timeouts).
        for key in &keys {
            self.poll_unit(key);
        }
        // 2. Start any desired-up units whose `after` deps are met and backoff elapsed.
        let stack_names: Vec<String> = self.stacks.keys().cloned().collect();
        for stack_name in stack_names {
            let Some(stack) = self.stacks.get(&stack_name) else {
                continue;
            };
            let order = match topo_start_order(stack) {
                Ok(o) => o,
                Err(_) => continue,
            };
            for uname in order {
                let key = (stack_name.clone(), uname);
                let should_start = {
                    let Some(u) = self.units.get(&key) else {
                        continue;
                    };
                    u.desired_up
                        && u.running.is_none()
                        && matches!(u.phase, UnitPhase::WaitingDeps | UnitPhase::Backoff)
                        && u.retry_after.is_none_or(|at| Instant::now() >= at)
                        && self.deps_satisfied(&stack_name, &u.unit)
                };
                if should_start && let Err(err) = self.start_unit(&key) {
                    error!("{}:{}: failed to start: {err:#}", key.0, key.1);
                    if let Some(u) = self.units.get_mut(&key) {
                        match u.kind {
                            UnitKind::Service => {
                                u.restarts += 1;
                                let delay = u.backoff.next_delay(None);
                                u.retry_after = Some(Instant::now() + delay);
                                u.phase = UnitPhase::Backoff;
                            }
                            UnitKind::Job => {
                                u.phase = UnitPhase::Failed;
                                u.desired_up = false;
                            }
                        }
                    }
                }
            }
        }
    }

    fn start_unit(&mut self, key: &(String, String)) -> Result<()> {
        let (stack_name, unit_name) = key;
        let stack = self
            .stacks
            .get(stack_name)
            .with_context(|| format!("unknown stack {stack_name}"))?
            .clone();
        let (_, unit) = stack
            .unit(unit_name)
            .with_context(|| format!("unknown unit {stack_name}:{unit_name}"))?;
        let unit = unit.clone();
        let stacks_cfg = self.config.stacks()?;
        let block = self
            .assignments
            .block(stack_name, unit_name)
            .with_context(|| format!("{stack_name}:{unit_name} has no assigned block"))?;
        let addr = unit_address(stacks_cfg, block)?;
        let label = format!("{stack_name}:{unit_name}");

        let image = stack_images::unit_image(&self.config, &unit)?
            .with_context(|| format!("{label}: image {} is not converted", unit.image))?;
        let kernel = stack_images::stack_kernel(&self.config)?
            .with_context(|| format!("{label}: stack kernel is not converted"))?;
        let init = elf::load_init(self.config.linux_init_path(), Platform::LinuxArm64)?;

        // Acquire per-unit run.lock and record fresh boot.id before attaching volumes.
        let udir = unit_dir(&stacks_dir(&self.config.state_dir), stack_name, unit_name);
        fs::create_dir_all(&udir)?;
        let run_lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(udir.join(RUN_LOCK))?;
        run_lock
            .try_lock()
            .with_context(|| format!("{label}: another boot still holds run.lock"))?;
        self.boot_seq += 1;
        let boot_id = format!("{}-{}", std::process::id(), self.boot_seq);
        fs::write(udir.join(BOOT_ID), format!("{boot_id}\n"))?;
        let boot_ref = BootRef {
            unit: unit_name.clone(),
            id: boot_id,
        };

        let volumes = StackVolumes::new(&self.config.state_dir, stack_name)?;
        let attached_volumes = volumes.attach(&unit, &boot_ref)?;
        let guest_volumes: Vec<_> = attached_volumes.iter().map(|v| v.guest.clone()).collect();

        let user = slot_user_for_unit(stacks_cfg.uid_base, block, &label)?;
        let data = user.container(&self.config.crabapple.executable)?;
        let boot_dir = data.join("stacks").join(stack_name).join(unit_name);
        remove(&boot_dir)?;
        if let Some(parent) = boot_dir.parent() {
            fs::create_dir_all(parent)?;
            user.own(parent)?;
        }

        // Resolve env_files and host files via stack::guest.
        let grant = stacks_cfg.grant(stack_name)?;
        let env_files = read_env_files(grant, &unit)?;
        let resolved_files = resolve_unit_files(grant, &unit)?;

        let (uplink, dns) = match unit.network {
            NetworkMode::None => (None, vec![]),
            NetworkMode::Egress => {
                let u = network::Uplink::new(&self.config.network)?;
                let dns = u.resolvers(&self.config.network.dns)?;
                (Some(u), dns)
            }
        };

        let mut guest = guest_config(
            &self.config,
            &UnitBoot {
                stack: &stack,
                unit: unit_name,
                slot: None,
                assignments: &self.assignments,
                image: &image,
                kernel: &kernel,
                files: &resolved_files,
                volumes: &guest_volumes,
                env_files: &env_files,
                resolvers: &dns,
                host: &slot::host_name(),
                networks: &[],
                keep_checking: false,
            },
        )?;
        guest.power_off = true;
        guest.discard = false;

        // Hard-link attached volume images into Crabapple container boot dir.
        fs::DirBuilder::new().mode(0o700).create(&boot_dir)?;
        user.own(&boot_dir)?;
        let mut vm_volumes = Vec::with_capacity(attached_volumes.len());
        for (i, vol) in attached_volumes.iter().enumerate() {
            let dst = boot_dir.join(format!("vol-{i:02}.img"));
            fs::hard_link(&vol.lease.path, &dst).with_context(|| {
                format!(
                    "linking stack volume {} into {}",
                    vol.lease.path.display(),
                    boot_dir.display()
                )
            })?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))?;
            user.own(&dst)?;
            vm_volumes.push(dst);
        }
        // Remove empty boot_dir? No, stage_linux_boot expects to create boot_dir, so stage directly via stage_unit_files.
        let kernel_path = boot_dir.join(KERNEL_FILE_ARM64);
        let rootfs_path = boot_dir.join(ROOTFS_FILE);
        for (from, to) in [
            (kernel.dir.join(KERNEL_FILE_ARM64), &kernel_path),
            (image.dir.join(ROOTFS_FILE), &rootfs_path),
        ] {
            if fs::hard_link(&from, to).is_err() {
                fs::copy(&from, to)?;
                fs::set_permissions(to, fs::Permissions::from_mode(0o644))?;
                user.own(to)?;
            }
        }
        let scratch_path = boot_dir.join(crate::vm::jail::SCRATCH);
        crate::images::tools::prepare_scratch_ext4(
            &self.config.state_dir,
            &self.config.tools,
            &scratch_path,
            unit.scratch.0,
            arsonist_boot::SCRATCH_LABEL,
        )?;
        fs::set_permissions(&scratch_path, fs::Permissions::from_mode(0o600))?;
        user.own(&scratch_path)?;

        let initrd_path = boot_dir.join(crate::vm::jail::INITRD);
        let file_sources = resolved_files.sources();
        initramfs::write_private(&initrd_path, user.uid(), |out| {
            initramfs::write(out, &init, &guest, &file_sources)
        })?;

        let cmdline =
            linux::linux_boot_args(Some(&addr.link), unit_name, &dns, &self.config.kernel.args);
        let has_cmd_ready = unit
            .ready
            .as_ref()
            .is_some_and(|r| matches!(r.check(), ReadyCheck::Command(_)));
        let mut vsock_ports = linux::collect_vsock_ports(false, 0, has_cmd_ready);
        vsock_ports.push(CLOCK_VSOCK_PORT);

        let linux_cfg = crabapple::LinuxConfig {
            cpus: unit.vcpus.try_into()?,
            memory_mib: unit.memory.0 >> 20,
            kernel: kernel_path,
            initrd: initrd_path.clone(),
            cmdline,
            rootfs: rootfs_path,
            scratch: scratch_path,
            cache: None,
            volumes: vm_volumes,
            mac_address: Some(addr.link.guest_mac.clone()),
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

        // Compute current UnitRules for this unit and attach NIC to shared StackRouter.
        let all_stacks: Vec<Stack> = self.stacks.values().cloned().collect();
        let all_rules = unit_rules(
            &self.config,
            &all_stacks,
            &self.assignments,
            &RemoteMembers::default(),
        )?;
        let my_rules = all_rules
            .into_iter()
            .find(|r| r.name == label)
            .with_context(|| format!("no unit_rules found for {label}"))?;
        let worker = self
            .router
            .attach_unit(my_rules, addr.link.clone(), uplink, dns)?;

        let spawned = linux::spawn_linux_crabapple(
            &user,
            &self.config.crabapple.executable,
            &config_path,
            Some(worker),
        )?;

        let log_path = unit_log_path(&self.config.state_dir, stack_name, unit_name);
        let log_console = log_path.clone();
        let console_thread = linux::spawn_console_sink(spawned.console_rx, move |line| {
            append_unit_log(&log_console, line);
        });
        let log_stdio = log_path;
        let cmd_ready = Arc::new(AtomicBool::new(false));
        let cmd_ready_cb = cmd_ready.clone();
        let relay = linux::VsockRelay::spawn(
            spawned.vsock_ctrl,
            linux::VsockRelayConfig {
                initrd_path: Some(initrd_path),
                stdio: Some(linux::StdioHandler::LineSink(Box::new(
                    move |_err, line| {
                        append_unit_log(&log_stdio, line);
                    },
                ))),
                ssh_agent_socket: None,
                bridges: vec![],
                on_ready: Some(Box::new(move || {
                    cmd_ready_cb.store(true, Ordering::Release);
                })),
                build_output: None,
            },
        )?;

        if let Some(u) = self.units.get_mut(key) {
            u.phase = UnitPhase::Starting;
            u.ip = Some(addr.link.guest_ip);
            u.running = Some(RunningUnit {
                child: spawned.child,
                relay,
                console_thread,
                boot_dir,
                guest_ip: addr.link.guest_ip,
                _run_lock: run_lock,
                _volumes: attached_volumes,
                started_at: Instant::now(),
                ready_at: None,
                cmd_ready,
                last_tcp_probe: None,
                draining_since: None,
            });
        }
        info!("stack {label}: started on {}", addr.link.guest_ip);
        Ok(())
    }

    fn poll_unit(&mut self, key: &(String, String)) {
        let Some(u) = self.units.get_mut(key) else {
            return;
        };
        let Some(run) = u.running.as_mut() else {
            return;
        };
        if let Ok(Some(status)) = run.child.try_wait() {
            let exit = run.relay.exit_code().or_else(|| status.code());
            let healthy_for = run.ready_at.map(|at| at.elapsed());
            let guest_ip = u.running.take().unwrap().cleanup();
            self.router.detach_unit(guest_ip);

            u.last_exit = exit;
            if !u.desired_up {
                u.phase = UnitPhase::Stopped;
            } else {
                match u.kind {
                    UnitKind::Job => {
                        u.desired_up = false;
                        u.phase = if exit == Some(0) {
                            UnitPhase::Succeeded
                        } else {
                            UnitPhase::Failed
                        };
                    }
                    UnitKind::Service => {
                        u.restarts += 1;
                        let delay = u.backoff.next_delay(healthy_for);
                        u.retry_after = Some(Instant::now() + delay);
                        u.phase = UnitPhase::Backoff;
                        warn!(
                            "stack {}:{}: exited ({exit:?}); restarting in {}s",
                            key.0,
                            key.1,
                            delay.as_secs()
                        );
                    }
                }
            }
            return;
        }

        // Check drain timeout.
        let stop_grace = Duration::from_secs(u.unit.stop_timeout_secs.unwrap_or(30));
        if let Some(since) = run.draining_since
            && since.elapsed() >= stop_grace
        {
            let _ = terminate(&mut run.child);
        }

        // Evaluate readiness while Starting.
        if u.phase == UnitPhase::Starting && run.relay.has_started() {
            let became_ready = match u.unit.ready.as_ref() {
                None => true,
                Some(ready) => match ready.check() {
                    ReadyCheck::Command(_) => run.cmd_ready.load(Ordering::Acquire),
                    ReadyCheck::Tcp(port) => {
                        let interval = Duration::from_secs(ready.interval_secs);
                        if run
                            .last_tcp_probe
                            .is_none_or(|last| last.elapsed() >= interval)
                        {
                            run.last_tcp_probe = Some(Instant::now());
                            self.router.probe_tcp(
                                run.guest_ip,
                                port,
                                Duration::from_secs(ready.attempt_secs().min(5)),
                            )
                        } else {
                            false
                        }
                    }
                },
            };
            if became_ready {
                u.phase = UnitPhase::Ready;
                run.ready_at = Some(Instant::now());
                info!("stack {}:{}: ready", key.0, key.1);
            } else if let Some(ready) = u.unit.ready.as_ref()
                && run.started_at.elapsed() >= Duration::from_secs(ready.timeout_secs)
            {
                warn!("stack {}:{}: readiness timed out; draining", key.0, key.1);
                if run.draining_since.is_none() {
                    run.draining_since = Some(Instant::now());
                    let _ = run.relay.send_drain();
                }
            }
        }
    }

    fn stop_unit_now(&mut self, key: &(String, String)) {
        let Some(u) = self.units.get_mut(key) else {
            return;
        };
        u.desired_up = false;
        u.retry_after = None;
        let Some(mut run) = u.running.take() else {
            u.phase = UnitPhase::Stopped;
            return;
        };
        let grace = Duration::from_secs(u.unit.stop_timeout_secs.unwrap_or(30));
        if run.relay.has_started() {
            let _ = run.relay.send_drain();
            let drain_deadline = Instant::now() + grace;
            while Instant::now() < drain_deadline {
                if run.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
        if run.child.try_wait().ok().flatten().is_none() {
            let _ = terminate(&mut run.child);
            let kill_deadline = Instant::now() + STOP;
            while Instant::now() < kill_deadline {
                if run.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            if run.child.try_wait().ok().flatten().is_none() {
                let _ = run.child.kill();
                let _ = run.child.wait();
            }
        }
        let guest_ip = run.cleanup();
        self.router.detach_unit(guest_ip);
        u.phase = UnitPhase::Stopped;
    }

    fn stop_stack(&mut self, stack_name: &str) {
        let order = self
            .stacks
            .get(stack_name)
            .and_then(|s| topo_stop_order(s).ok())
            .unwrap_or_else(|| {
                self.units
                    .keys()
                    .filter(|(s, _)| s == stack_name)
                    .map(|(_, u)| u.clone())
                    .collect()
            });
        for uname in order {
            self.stop_unit_now(&(stack_name.to_string(), uname));
        }
    }

    fn handle_req(&mut self, req: SupervisorReq) -> SupervisorResp {
        match req {
            SupervisorReq::Reconcile { stack, units } => {
                match self.reload_registered(Some(&stack), &units) {
                    Ok(()) => SupervisorResp::Ok {
                        units: self.statuses(Some(&stack)),
                    },
                    Err(e) => SupervisorResp::Err {
                        message: format!("{e:#}"),
                    },
                }
            }
            SupervisorReq::Act {
                stack,
                units,
                action,
            } => {
                let Some(def) = self.stacks.get(&stack).cloned() else {
                    return SupervisorResp::Err {
                        message: format!("stack {stack} is not registered"),
                    };
                };
                let selected: Vec<String> = if units.is_empty() {
                    match action {
                        UnitAction::Stop => topo_stop_order(&def).unwrap_or_default(),
                        UnitAction::Start | UnitAction::Restart => {
                            topo_start_order(&def).unwrap_or_default()
                        }
                    }
                } else {
                    units
                };
                for uname in selected {
                    let key = (stack.clone(), uname);
                    match action {
                        UnitAction::Stop => self.stop_unit_now(&key),
                        UnitAction::Start => {
                            if let Some(u) = self.units.get_mut(&key) {
                                u.desired_up = true;
                                u.retry_after = None;
                                u.backoff.reset();
                                if u.running.is_none() {
                                    u.phase = UnitPhase::WaitingDeps;
                                }
                            }
                        }
                        UnitAction::Restart => {
                            self.stop_unit_now(&key);
                            if let Some(u) = self.units.get_mut(&key) {
                                u.desired_up = true;
                                u.retry_after = None;
                                u.backoff.reset();
                                u.phase = UnitPhase::WaitingDeps;
                            }
                        }
                    }
                }
                SupervisorResp::Ok {
                    units: self.statuses(Some(&stack)),
                }
            }
            SupervisorReq::StopStack { stack } => {
                self.stop_stack(&stack);
                let _ = self.reload_registered(None, &[]);
                SupervisorResp::Ok { units: vec![] }
            }
            SupervisorReq::Status { stack } => SupervisorResp::Ok {
                units: self.statuses(stack.as_deref()),
            },
            SupervisorReq::Shutdown => {
                let names: Vec<String> = self.stacks.keys().cloned().collect();
                for name in names {
                    self.stop_stack(&name);
                }
                self.shutdown = true;
                SupervisorResp::Ok { units: vec![] }
            }
        }
    }

    fn statuses(&self, filter_stack: Option<&str>) -> Vec<UnitStatus> {
        self.units
            .values()
            .filter(|u| filter_stack.is_none_or(|s| u.stack_name == s))
            .map(SupervisedUnit::status)
            .collect()
    }
}

fn supervisor_sock_path(state_dir: &Path) -> PathBuf {
    stacks_dir(state_dir).join(SUPERVISOR_SOCK)
}

fn send_request(state_dir: &Path, req: &SupervisorReq) -> Result<SupervisorResp> {
    let sock = supervisor_sock_path(state_dir);
    let mut stream = UnixStream::connect(&sock)
        .with_context(|| format!("connecting to macOS stack supervisor at {}", sock.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    serde_json::from_str(resp_line.trim()).context("decoding supervisor response")
}

fn ensure_supervisor_running(config_path: &Path, state_dir: &Path) -> Result<()> {
    if send_request(state_dir, &SupervisorReq::Status { stack: None }).is_ok() {
        return Ok(());
    }
    let exe = std::env::current_exe().context("locating arsonist executable")?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--config")
        .arg(config_path)
        .args(["stack", "run-supervisor"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .with_context(|| format!("spawning macOS stack supervisor {}", exe.display()))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if send_request(state_dir, &SupervisorReq::Status { stack: None }).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!(
        "macOS stack supervisor did not start listening at {}",
        supervisor_sock_path(state_dir).display()
    )
}

/// Entrypoint of `arsonist stack run-supervisor` on macOS: runs the single
/// stack supervisor process embedding `StackRouter` until SIGTERM/SIGINT or
/// `Shutdown`.
// [spec:ars:req:macos-linux.stacks.supervisor]
pub fn run_supervisor(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    config.backend.check_host()?;
    run_supervisor_with_bind(config_path, config, Ipv4Addr::UNSPECIFIED, true)
}

fn run_supervisor_with_bind(
    config_path: &Path,
    config: Config,
    bind_ip: Ipv4Addr,
    listen_signals: bool,
) -> Result<()> {
    let dir = stacks_dir(&config.state_dir);
    fs::create_dir_all(&dir)?;
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(SUPERVISOR_LOCK))?;
    lock_file
        .try_lock()
        .context("another macOS stack supervisor is already running for this state_dir")?;

    let sock_path = supervisor_sock_path(&config.state_dir);
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("binding {}", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let mut sig = if listen_signals {
        Some(signals::Signals::listen(false)?)
    } else {
        None
    };
    let mut supervisor = MacosStackSupervisor::new(config_path.to_path_buf(), config, bind_ip)?;

    while !supervisor.shutdown {
        if let Some(sig) = sig.as_mut()
            && sig.wait_control(Some(Duration::ZERO))? == Some(signals::ControlEvent::Stop)
        {
            let names: Vec<String> = supervisor.stacks.keys().cloned().collect();
            for name in names {
                supervisor.stop_stack(&name);
            }
            break;
        }
        for _ in 0..16 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut line = String::new();
                    let resp = match BufReader::new(&stream).read_line(&mut line) {
                        Ok(0) => continue,
                        Ok(_) => match serde_json::from_str::<SupervisorReq>(line.trim()) {
                            Ok(req) => supervisor.handle_req(req),
                            Err(e) => SupervisorResp::Err {
                                message: format!("invalid request: {e}"),
                            },
                        },
                        Err(e) => SupervisorResp::Err {
                            message: format!("reading request: {e}"),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_vec(&resp) {
                        out.push(b'\n');
                        let _ = stream.write_all(&out);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        supervisor.tick();
        thread::sleep(Duration::from_millis(25));
    }

    supervisor.router.shutdown();
    let _ = fs::remove_file(&sock_path);
    drop(lock_file);
    Ok(())
}

// [spec:ars:req:macos-linux.stacks.supervisor]
// [spec:ars:req:stack.images.local]
pub fn pull(config_path: &Path, file: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let mut stack = Stack::load(file)?;
    stack_images::resolve_local_images(&config, &mut stack)?;
    stack_images::pull_stack(&config, &stack)
}

// [spec:ars:req:macos-linux.stacks.supervisor]
// [spec:ars:req:stack.images.local]
pub fn up(config_path: &Path, file: &Path, wait: bool, units: &[String]) -> Result<()> {
    let config = Config::load(config_path)?;
    let stacks_cfg = config.stacks()?;
    let mut stack = Stack::load(file)?;
    check_grant(&stack, stacks_cfg)?;
    for name in units {
        ensure!(
            stack.unit(name).is_some(),
            "stack {} has no unit {name}",
            stack.name
        );
    }
    stack_images::resolve_local_images(&config, &mut stack)?;
    stack_images::pull_stack(&config, &stack)?;

    {
        let lock = StacksLock::acquire(&config.state_dir)?;
        let registered = registration::load_all(&lock)?;
        check_published(&stack, &registered)?;
        let mut assignments = Assignments::load(&lock)?;
        assignments.register(&stack, stacks_cfg.subnet)?;
        registration::save(&lock, &stack)?;
        assignments.save(&lock)?;
    }
    stack_images::prune_store(&config)?;

    ensure_supervisor_running(config_path, &config.state_dir)?;
    match send_request(
        &config.state_dir,
        &SupervisorReq::Reconcile {
            stack: stack.name.clone(),
            units: units.to_vec(),
        },
    )? {
        SupervisorResp::Ok { .. } => {}
        SupervisorResp::Err { message } => bail!("{message}"),
    }

    if wait {
        wait_for_stack(&config.state_dir, &stack, units)?;
    }
    Ok(())
}

fn wait_for_stack(state_dir: &Path, stack: &Stack, units: &[String]) -> Result<()> {
    let wanted: HashSet<String> = if units.is_empty() {
        stack.units().map(|(n, _, _)| n.to_string()).collect()
    } else {
        units.iter().cloned().collect()
    };
    loop {
        let resp = send_request(
            state_dir,
            &SupervisorReq::Status {
                stack: Some(stack.name.clone()),
            },
        )?;
        let SupervisorResp::Ok { units: statuses } = resp else {
            bail!("failed querying stack {} status", stack.name);
        };
        let mut all_done = true;
        for st in statuses.iter().filter(|s| wanted.contains(&s.unit)) {
            if st.phase == UnitPhase::Failed {
                bail!(
                    "stack {}:{}: failed (exit {:?})",
                    st.stack,
                    st.unit,
                    st.last_exit
                );
            }
            if !st.ready {
                all_done = false;
            }
        }
        if all_done {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

// [spec:ars:req:macos-linux.stacks.supervisor]
pub fn down(config_path: &Path, stack: &str, volumes: bool) -> Result<()> {
    let config = Config::load(config_path)?;
    if let Ok(SupervisorResp::Err { message }) = send_request(
        &config.state_dir,
        &SupervisorReq::StopStack {
            stack: stack.to_string(),
        },
    ) {
        warn!("stopping stack {stack}: {message}");
    }
    let lock = StacksLock::acquire(&config.state_dir)?;
    registration::remove(&lock, stack)?;
    let mut assignments = Assignments::load(&lock)?;
    assignments.release(stack);
    assignments.save(&lock)?;
    if volumes {
        let vol_dir = stacks_dir(&config.state_dir).join(stack).join("volumes");
        let _ = fs::remove_dir_all(vol_dir);
    }
    drop(lock);
    let _ = stack_images::prune_store(&config);
    Ok(())
}

pub fn ls(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let names = registration::list(&lock)?;
    println!("{:<24} UNITS", "STACK");
    for name in names {
        let count = registration::load(&lock, &name)?
            .map(|s| s.units().count())
            .unwrap_or(0);
        println!("{name:<24} {count}");
    }
    Ok(())
}

pub fn ps(config_path: &Path, filter_stack: Option<&str>) -> Result<()> {
    let config = Config::load(config_path)?;
    let statuses = match send_request(
        &config.state_dir,
        &SupervisorReq::Status {
            stack: filter_stack.map(ToOwned::to_owned),
        },
    ) {
        Ok(SupervisorResp::Ok { units }) => units,
        _ => {
            let lock = StacksLock::acquire(&config.state_dir)?;
            let registered = registration::load_all(&lock)?;
            let assignments = Assignments::load(&lock)?;
            let stacks_cfg = config.stacks()?;
            let mut out = Vec::new();
            for stack in registered {
                if filter_stack.is_some_and(|s| s != stack.name) {
                    continue;
                }
                for (uname, kind, unit) in stack.units() {
                    let ip = assignments
                        .block(&stack.name, uname)
                        .and_then(|b| unit_address(stacks_cfg, b).ok())
                        .map(|a| a.link.guest_ip);
                    out.push(UnitStatus {
                        stack: stack.name.clone(),
                        unit: uname.to_string(),
                        kind: match kind {
                            UnitKind::Service => "service".into(),
                            UnitKind::Job => "job".into(),
                        },
                        phase: UnitPhase::Stopped,
                        ready: false,
                        ip,
                        image: unit.image.clone(),
                        restarts: 0,
                        last_exit: None,
                    });
                }
            }
            out
        }
    };
    println!(
        "{:<24} {:<8} {:<12} {:<15} IMAGE",
        "UNIT", "KIND", "STATE", "ADDRESS"
    );
    for st in statuses {
        let label = format!("{}:{}", st.stack, st.unit);
        let addr = st.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "{label:<24} {:<8} {:<12?} {addr:<15} {}",
            st.kind, st.phase, st.image
        );
    }
    Ok(())
}

pub fn act(config_path: &Path, stack: &str, units: &[String], action: UnitAction) -> Result<()> {
    let config = Config::load(config_path)?;
    ensure_supervisor_running(config_path, &config.state_dir)?;
    match send_request(
        &config.state_dir,
        &SupervisorReq::Act {
            stack: stack.to_string(),
            units: units.to_vec(),
            action,
        },
    )? {
        SupervisorResp::Ok { .. } => Ok(()),
        SupervisorResp::Err { message } => bail!("{message}"),
    }
}

pub fn logs(config_path: &Path, stack: &str, unit: Option<&str>, follow: bool) -> Result<()> {
    let config = Config::load(config_path)?;
    let log_dir = stacks_dir(&config.state_dir).join(stack).join("logs");
    let files: Vec<(String, PathBuf)> = match unit {
        Some(u) => vec![(u.to_string(), unit_log_path(&config.state_dir, stack, u))],
        None => {
            let mut out = Vec::new();
            if let Ok(entries) = fs::read_dir(&log_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("log") {
                        let name = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_string();
                        out.push((name, path));
                    }
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        }
    };
    let mut offsets: HashMap<PathBuf, u64> = HashMap::new();
    let print_new = |files: &[(String, PathBuf)], offsets: &mut HashMap<PathBuf, u64>| {
        for (name, path) in files {
            let Ok(mut f) = File::open(path) else {
                continue;
            };
            let pos = offsets.entry(path.clone()).or_insert(0);
            let Ok(len) = f.metadata().map(|m| m.len()) else {
                continue;
            };
            if len <= *pos {
                continue;
            }
            use std::io::Seek;
            if f.seek(io::SeekFrom::Start(*pos)).is_ok() {
                let mut text = String::new();
                if f.read_to_string(&mut text).is_ok() {
                    *pos = len;
                    for line in text.lines() {
                        if files.len() > 1 {
                            println!("[{name}] {line}");
                        } else {
                            println!("{line}");
                        }
                    }
                }
            }
        }
    };
    print_new(&files, &mut offsets);
    if follow {
        let sig = signals::Signals::listen(false)?;
        loop {
            if sig.wait_control(Some(Duration::from_millis(100)))?
                == Some(signals::ControlEvent::Stop)
            {
                break;
            }
            print_new(&files, &mut offsets);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // [spec:ars:req:macos-linux.stacks.supervisor/test]
    #[test]
    fn macos_stack_supervisor_orders_deps_and_ipc() -> Result<(), String> {
        struct Observed {
            unprivileged_uid: u32,
            root_uid: u32,
            start_order: Vec<String>,
            stop_order: Vec<String>,
            backoff_sequence: Vec<u64>,
            backoff_after_healthy: u64,
            log_contents: String,
            ipc_unit_count: usize,
            ipc_clean_shutdown: bool,
        }
        fn produce() -> Observed {
            let unprivileged_uid = resolve_unit_uid(false, 501, 950_000, 7).unwrap();
            let root_uid = resolve_unit_uid(true, 0, 950_000, 7).unwrap();

            let stack_toml = format!(
                r#"
name = "demo"
[services.db]
image = "ghcr.io/example/db@{DIGEST}"

[jobs.migrate]
image = "ghcr.io/example/migrate@{DIGEST}"
after = ["db"]

[services.api]
image = "ghcr.io/example/api@{DIGEST}"
after = ["db", "migrate"]

[services.web]
image = "ghcr.io/example/web@{DIGEST}"
after = ["api"]
"#
            );
            let stack = Stack::parse(&stack_toml, Path::new("/demo/stack.toml")).unwrap();
            let start_order = topo_start_order(&stack).unwrap();
            let stop_order = topo_stop_order(&stack).unwrap();

            let mut backoff = RestartBackoff::default();
            let backoff_sequence = (0..6)
                .map(|_| backoff.next_delay(Some(Duration::from_secs(2))).as_secs())
                .collect();
            let backoff_after_healthy = backoff.next_delay(Some(Duration::from_secs(45))).as_secs();

            let root = PathBuf::from(format!("/tmp/ars-st-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let state = root.join("state");
            fs::create_dir_all(&state).unwrap();

            let log_path = unit_log_path(&state, "demo", "api");
            append_unit_log(&log_path, "booting\0clean");
            append_unit_log(&log_path, "ready");
            let log_contents = fs::read_to_string(&log_path).unwrap();

            // Register the stack & run a real single-process MacosStackSupervisor IPC loop.
            let cfg_path = root.join("config.toml");
            let cfg_text = format!(
                "backend = \"crabapple\"\nstate_dir = '{}'\n[stacks]\nkernel = \"ghcr.io/example/kernel@{DIGEST}\"\n",
                state.display()
            );
            fs::write(&cfg_path, &cfg_text).unwrap();
            let config = Config::load(&cfg_path).unwrap();
            {
                let lock = StacksLock::acquire(&state).unwrap();
                let mut assignments = Assignments::load(&lock).unwrap();
                assignments
                    .register(&stack, config.stacks().unwrap().subnet)
                    .unwrap();
                registration::save(&lock, &stack).unwrap();
                assignments.save(&lock).unwrap();
            }

            let cfg_path_bg = cfg_path.clone();
            let sup_thread = thread::spawn(move || {
                let cfg = Config::load(&cfg_path_bg).unwrap();
                run_supervisor_with_bind(&cfg_path_bg, cfg, Ipv4Addr::LOCALHOST, false).unwrap();
            });

            let deadline = Instant::now() + Duration::from_secs(3);
            let ipc_unit_count = loop {
                if let Ok(SupervisorResp::Ok { units }) = send_request(
                    &state,
                    &SupervisorReq::Status {
                        stack: Some("demo".into()),
                    },
                ) {
                    break units.len();
                }
                assert!(Instant::now() < deadline, "supervisor never bound socket");
                thread::sleep(Duration::from_millis(20));
            };
            let ipc_clean_shutdown = matches!(
                send_request(&state, &SupervisorReq::Shutdown),
                Ok(SupervisorResp::Ok { .. })
            );
            sup_thread.join().unwrap();
            let _ = fs::remove_dir_all(&root);

            Observed {
                unprivileged_uid,
                root_uid,
                start_order,
                stop_order,
                backoff_sequence,
                backoff_after_healthy,
                log_contents,
                ipc_unit_count,
                ipc_clean_shutdown,
            }
        }
        fn check(
            Observed {
                unprivileged_uid,
                root_uid,
                start_order,
                stop_order,
                backoff_sequence,
                backoff_after_healthy,
                log_contents,
                ipc_unit_count,
                ipc_clean_shutdown,
            }: Observed,
        ) -> Result<(), String> {
            if unprivileged_uid != 501 || root_uid != 950_007 {
                return Err(format!(
                    "uid resolution mismatch: unpriv={unprivileged_uid} root={root_uid}"
                ));
            }
            if start_order != ["db", "migrate", "api", "web"] {
                return Err(format!("unexpected start_order: {start_order:?}"));
            }
            if stop_order != ["web", "api", "migrate", "db"] {
                return Err(format!("unexpected stop_order: {stop_order:?}"));
            }
            if backoff_sequence != [1, 2, 4, 8, 16, 30] || backoff_after_healthy != 1 {
                return Err(format!(
                    "unexpected backoff: seq={backoff_sequence:?} reset={backoff_after_healthy}"
                ));
            }
            if log_contents != "booting clean\nready\n" {
                return Err(format!("unexpected log contents: {log_contents:?}"));
            }
            if ipc_unit_count != 4 || !ipc_clean_shutdown {
                return Err(format!(
                    "supervisor IPC failed: units={ipc_unit_count} shutdown={ipc_clean_shutdown}"
                ));
            }
            Ok(())
        }
        check(produce())
    }
}
