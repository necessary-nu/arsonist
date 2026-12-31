//! `stack run <stack>:<unit>`: boots one VM for a registered unit from
//! fresh scratch over its pinned image and supervises it until it exits,
//! as the start command of the unit's systemd service. systemd restarts
//! it; this runs exactly one boot.
//!
//! The stacks lock is held from reading the registration and checking for
//! the stack firewall until the unit's tap is up, so that neither
//! `stack network down` nor a prune of the image store can come between.

mod after;
mod boot;
mod clock;
mod links;
mod live;
pub(super) mod notify;
mod output;
mod procs;
mod ready;
mod record;
mod stop;
use std::net::SocketAddrV4;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arsonist_base::signals::{ControlEvent, Signals};
use arsonist_base::{error, info, warn};
use arsonist_config::backend::Backend;
use arsonist_config::{Config, valid_pool_name};
use arsonist_images::{KERNEL_FILE, ROOTFS_FILE, Version};
use arsonist_vm::initramfs::ResolvedFiles;
use arsonist_vm::io::STDIO_VSOCK_PORT;
use arsonist_vm::jail;
use arsonist_vm::machine as vm;
use arsonist_vm::protocol::{CLOCK_VSOCK_PORT, GuestConfig, READY_VSOCK_PORT};
use arsonist_vm::{disks, elf, firecracker, initramfs};

pub use record::{RUNNING_FILE, RunningRecord, definition_hash, unit_dir};

use self::after::Blocker;
use self::boot::{Boot, JailSpec, build_jail, ensure_linked};
use self::live::Following;
use self::ready::{Check, Readiness, ReadyEvent};
use self::record::UnitLock;
use self::stop::{StopAction, StopController};
use super::boots::BootRef;
use super::guest::{UnitBoot, guest_config, read_env_files, resolve_unit_files, unit_resolvers};
use super::member_guest::{self, WaitingLink};
use super::mtu::host_network_mtu;
use super::networks::RemoteMembers;
use super::ops::{HostSystemctl, Systemctl};
use super::{
    Assignments, AttachedVolume, Slot, StackVolumes, StacksLock, StillWritten, Unit, UnitAddress,
    UnitKind, network, networks, registration, slot_unit_key, stack_kernel, stacks_dir,
    unit_address, unit_image,
};
use crate::Stack;

/// The exit status of a service stopped because it was not ready within
/// its `ready.timeout_secs`: sysexits' "service unavailable".
pub const EXIT_NOT_READY: u8 = 69;
/// A unit with no `stop_timeout_secs`, every job among them, is forced off
/// this long after it is asked to stop.
pub const DEFAULT_STOP_TIMEOUT_SECS: u64 = 30;
const WAIT_FOR_IMAGES: Duration = Duration::from_secs(30);
/// How often a unit held back by its `after` list asks systemd again.
/// systemd's ordering holds it back on the usual path, so this paces only
/// a dependency that failed or restarted.
const WAIT_FOR_AFTER: Duration = Duration::from_secs(1);
/// How often a unit whose link targets do not all resolve reads the
/// assignments and the directory again: a target resolves once its stack
/// is up on this host, or once its host announces it.
const WAIT_FOR_LINKS: Duration = Duration::from_secs(2);
/// How often a unit asks again whether the VM of an earlier boot still
/// writes one of its volumes. systemd stops such a VM within milliseconds
/// of its supervisor's death.
const WAIT_FOR_VM: Duration = Duration::from_millis(200);
const TICK: Duration = Duration::from_millis(100);

/// `<stack>:<unit>`, each a valid name, so neither can reach outside the
/// stacks directory.
pub fn parse_target(target: &str) -> Result<(String, String)> {
    match parse_target_slot(target)? {
        (stack, unit, None) => Ok((stack, unit)),
        _ => bail!("{target:?} is not <stack>:<unit>, each a stack or unit name"),
    }
}

/// `<stack>:<unit>` or `<stack>:<unit>:a|b` for an `overlap` service slot.
// [spec:ars:req:stack.deploy.slots]
pub fn parse_target_slot(target: &str) -> Result<(String, String, Option<Slot>)> {
    let Some((stack, rest)) = target.split_once(':') else {
        bail!("{target:?} is not <stack>:<unit>[:a|:b]");
    };
    if !valid_pool_name(stack) {
        bail!("{target:?} is not <stack>:<unit>[:a|:b]");
    }
    match rest.split_once(':') {
        None if valid_pool_name(rest) => Ok((stack.to_string(), rest.to_string(), None)),
        Some((unit, slot_str)) if valid_pool_name(unit) => match Slot::parse(slot_str) {
            Some(slot) => Ok((stack.to_string(), unit.to_string(), Some(slot))),
            None => bail!("{target:?} is not <stack>:<unit>[:a|:b]"),
        },
        _ => bail!("{target:?} is not <stack>:<unit>[:a|:b]"),
    }
}

/// Where the stack's unit jails live: their own jailer base directory.
// [spec:ars:req:stack.lifecycle]
pub fn jail_base(state_dir: &Path, stack: &str) -> std::path::PathBuf {
    stacks_dir(state_dir).join(stack).join("jail")
}

/// How a boot ended, which decides `stack run`'s exit status.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Outcome {
    /// The guest process's status from the stdio channel.
    reported: Option<i32>,
    not_ready: bool,
    stopping: bool,
    forced: bool,
}

/// The guest process's status, or why there is none. A status a guest
/// reports outside 0..=255 is a failure, never success.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.ready]
fn exit_code(outcome: &Outcome) -> u8 {
    if outcome.not_ready {
        return EXIT_NOT_READY;
    }
    match outcome.reported {
        Some(code) => u8::try_from(code).unwrap_or(1),
        None if outcome.forced => 137,
        None if outcome.stopping => 143,
        None => 1,
    }
}

/// The registration and generations a boot uses, read under the stacks
/// lock it keeps.
struct Pinned {
    lock: StacksLock,
    run_lock: UnitLock,
    stack: Stack,
    unit_name: String,
    slot: Option<Slot>,
    kind: UnitKind,
    unit: Unit,
    image: Version,
    kernel: Version,
    volumes: Vec<AttachedVolume>,
    /// The directory as the links gate read it.
    remote: RemoteMembers,
}

/// Whether a stop signal arrived within `wait`.
fn stopped_within(signals: &Signals, wait: Duration) -> Result<bool> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if let Some(ControlEvent::Stop) = signals.wait_control(Some(left))? {
            return Ok(true);
        }
        if left.is_zero() {
            return Ok(false);
        }
    }
}

/// What a unit waits for before it boots.
enum Hold {
    /// The image or kernel reference that has no converted generation.
    Images(String),
    /// The units of its `after` list not ready or complete.
    After(Vec<Blocker>),
    /// The link targets on its networks that do not resolve.
    Links(Vec<WaitingLink>),
    /// A volume the VM of an earlier boot may still write.
    Volume(StillWritten),
}

impl Hold {
    /// Logged when the wait begins and again only when it waits for
    /// something else, so that a long wait does not fill the journal.
    fn announcement(&self, stack: &str, unit: &str) -> (String, String) {
        match self {
            Hold::Images(missing) => (
                missing.clone(),
                format!(
                    "{stack}:{unit}: waiting for {missing} to be converted; `stack pull` converts it"
                ),
            ),
            Hold::After(blocking) => {
                let names: Vec<&str> = blocking.iter().map(|b| b.name.as_str()).collect();
                (
                    names.join(" "),
                    format!(
                        "{stack}:{unit}: waiting to boot until {}",
                        after::describe(stack, blocking)
                    ),
                )
            }
            Hold::Links(waiting) => {
                let what = member_guest::describe(waiting);
                (
                    what.clone(),
                    format!("{stack}:{unit}: waiting to boot until {what}"),
                )
            }
            Hold::Volume(written) => (
                format!("{} {}", written.volume, written.unit),
                format!(
                    "{stack}:{unit}: waiting for the VM of an earlier boot of {} to stop writing volume {}",
                    written.unit, written.volume
                ),
            ),
        }
    }

    fn poll(&self) -> Duration {
        match self {
            Hold::Images(_) => WAIT_FOR_IMAGES,
            Hold::After(_) => WAIT_FOR_AFTER,
            Hold::Links(_) => WAIT_FOR_LINKS,
            Hold::Volume(_) => WAIT_FOR_VM,
        }
    }
}

/// Locks the unit's volumes for `boot`, or names one that the VM of an
/// earlier boot may still write.
// [spec:ars:req:stack.volumes.lock-lifetime]
fn attach_volumes(
    config: &Config,
    stack: &str,
    unit: &Unit,
    boot: &BootRef,
) -> Result<Result<Vec<AttachedVolume>, StillWritten>> {
    match StackVolumes::new(&config.state_dir, stack)?.attach(unit, boot) {
        Ok(volumes) => Ok(Ok(volumes)),
        Err(e) => e.downcast::<StillWritten>().map(Err),
    }
}

/// Reads the registration under the stacks lock until the generations
/// the unit's image and the kernel pin name are converted, every unit in
/// its `after` list is ready or complete, every link target on its
/// networks resolves, and it can lock its volumes, no VM of an earlier
/// boot still writing one, waiting between reads without the lock. The
/// `after` list, the links and the volumes come last, under the lock the
/// boot keeps, so that the boot follows them as closely as it can. None
/// if stopped meanwhile.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.images]
// [spec:ars:req:stack.after-gate]
// [spec:ars:req:stack.volumes.lock-lifetime]
// [spec:ars:req:network.guest+1]
fn wait_to_boot(
    config: &Config,
    signals: &Signals,
    sd: &mut dyn Systemctl,
    stack: &str,
    unit: &str,
    slot: Option<Slot>,
) -> Result<Option<Pinned>> {
    let mut run_lock = None;
    let mut announced = None;
    let lock_key = slot_unit_key(unit, slot);
    loop {
        let lock = StacksLock::acquire(&config.state_dir)?;
        let registered = registration::load(&lock, stack)?
            .with_context(|| format!("stack {stack} is not registered; stack up registers it"))?;
        let (kind, definition) = registered
            .unit(unit)
            .with_context(|| format!("stack {stack} has no unit {unit}"))?;
        let definition = definition.clone();
        if definition.is_overlap() != slot.is_some() {
            bail!(
                "{stack}:{unit}: slot {:?} does not match deploy mode {:?}",
                slot,
                definition.deploy_mode()
            );
        }
        if run_lock.is_none() {
            run_lock = Some(UnitLock::try_acquire(&lock, stack, &lock_key)?);
        }
        let image = unit_image(config, &definition)?;
        let kernel = stack_kernel(config)?;
        let hold = match (image, kernel) {
            (Some(image), Some(kernel)) => {
                let blocking = after::blocking(sd, &registered, &definition)?;
                if !blocking.is_empty() {
                    Hold::After(blocking)
                } else {
                    let links = links::check(config, &lock, &registered, unit)?;
                    if !links.waiting.is_empty() {
                        Hold::Links(links.waiting)
                    } else {
                        let boot = run_lock.as_ref().expect("taken above").boot();
                        match attach_volumes(config, stack, &definition, boot)? {
                            Err(written) => Hold::Volume(written),
                            Ok(volumes) => {
                                return Ok(Some(Pinned {
                                    lock,
                                    run_lock: run_lock.take().expect("taken above"),
                                    stack: registered,
                                    unit_name: unit.to_string(),
                                    slot,
                                    kind,
                                    unit: definition,
                                    image,
                                    kernel,
                                    volumes,
                                    remote: links.remote,
                                }));
                            }
                        }
                    }
                }
            }
            (None, _) => Hold::Images(definition.image.clone()),
            (Some(_), None) => Hold::Images(config.stacks()?.kernel.clone()),
        };
        drop(lock);
        let (key, message) = hold.announcement(stack, unit);
        if announced.as_ref() != Some(&key) {
            info!("{message}");
            announced = Some(key);
        }
        if stopped_within(signals, hold.poll())? {
            return Ok(None);
        }
    }
}

/// A booted unit, its tap up and the stacks lock released.
struct Prepared {
    boot: Boot,
    run_lock: UnitLock,
    kind: UnitKind,
    unit: Unit,
    guest: std::net::Ipv4Addr,
    ready_port: Option<UnixListener>,
    jailer_args: Vec<String>,
    /// A balanced name lists the unit.
    listed: bool,
}

/// The unit's files and environment for this boot, and init's config,
/// which carries them, the volumes and the networks it joins.
// [spec:ars:req:stack.file.command]
// [spec:ars:req:stack.grants]
// [spec:ars:req:network.guest+1]
fn unit_guest(
    config: &Config,
    pinned: &Pinned,
    assignments: &Assignments,
) -> Result<(GuestConfig, ResolvedFiles)> {
    let (stack, unit) = (&pinned.stack, &pinned.unit);
    let name = format!("{}:{}", stack.name, pinned.unit_name);
    let grant = config.stacks()?.grant(&stack.name)?;
    let files = resolve_unit_files(grant, unit).with_context(|| name.clone())?;
    let env_files = read_env_files(grant, unit).with_context(|| name.clone())?;
    let resolvers = unit_resolvers(config, unit)?;
    let guest_volumes: Vec<_> = pinned.volumes.iter().map(|v| v.guest.clone()).collect();
    let networks = if stack.memberships().any(|j| j.unit == pinned.unit_name) {
        let mtu = host_network_mtu(config).with_context(|| name.clone())?;
        let unit = &pinned.unit_name;
        member_guest::unit_networks_for_slot(
            config,
            assignments,
            &pinned.remote,
            stack,
            unit,
            pinned.slot,
            mtu,
        )
        .with_context(|| name.clone())?
    } else {
        vec![]
    };
    let boot = UnitBoot {
        stack,
        unit: &pinned.unit_name,
        slot: pinned.slot,
        assignments,
        image: &pinned.image,
        kernel: &pinned.kernel,
        files: &files,
        volumes: &guest_volumes,
        env_files: &env_files,
        resolvers: &resolvers,
        host: &vm::host_name(),
        networks: &networks,
        keep_checking: live::listed(config, stack, &pinned.unit_name),
    };
    Ok((guest_config(config, &boot)?, files))
}

/// Lays out the boot's jail, then checks that it holds the generations
/// the registration pins. The stacks lock has kept the store from being
/// pruned since the lookup; a generation converted again meanwhile would
/// be another file.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.files.at-rest]
fn lay_out_jail(
    config: &Config,
    boot: &Boot,
    pinned: &Pinned,
    addr: &UnitAddress,
    guest: &GuestConfig,
    files: &ResolvedFiles,
    init: &[u8],
) -> Result<()> {
    let link = &addr.link;
    let boot_args = vm::boot_args(
        Some(link),
        &pinned.unit_name,
        &guest.dns,
        &config.kernel.args,
    );
    let volumes = boot.volume_paths();
    let machine = boot::machine(&pinned.unit, link, &boot_args, volumes.len());
    let kernel = pinned.kernel.dir.join(KERNEL_FILE);
    let rootfs = pinned.image.dir.join(ROOTFS_FILE);
    let spec = JailSpec {
        root: boot.jail_root(),
        uid: addr.uid,
        kernel: &kernel,
        rootfs: &rootfs,
        volumes: &volumes,
        scratch_bytes: pinned.unit.scratch.0,
        machine: &machine,
    };
    build_jail(&spec, disks::make_ext4, |out| {
        initramfs::write(out, init, guest, &files.sources())
    })?;
    let relinked = (unit_image(config, &pinned.unit)?, stack_kernel(config)?);
    let (Some(_), Some(_)) = relinked else {
        bail!(
            "{}: the pinned generations went away while it booted",
            boot.name
        );
    };
    ensure_linked(&boot.in_jail(jail::ROOTFS), &rootfs)?;
    ensure_linked(&boot.in_jail(jail::KERNEL), &kernel)
}

/// Listens on the boot's vsock ports before Firecracker can connect: the
/// stdio channel, relayed to the journal, the clock port, and for a service
/// with a ready command, the ready port.
// [spec:ars:req:stack.logs]
// [spec:ars:req:stack.clock]
// [spec:ars:req:stack.ready]
fn open_channels(boot: &mut Boot, unit: &Unit, uid: u32) -> Result<Option<UnixListener>> {
    let stdio = boot.listen(STDIO_VSOCK_PORT, uid)?;
    let relay = output::relay_stdio(
        stdio,
        boot.done.clone(),
        output::line_prefix(),
        output::stdout_sink(),
        output::stderr_sink(),
    );
    boot.relay(relay);
    let clock = boot.listen(CLOCK_VSOCK_PORT, uid)?;
    boot.keep(clock::answer(clock, boot.done.clone()));
    let command_check = unit.ready.as_ref().is_some_and(|r| r.command.is_some());
    command_check
        .then(|| boot.listen(READY_VSOCK_PORT, uid))
        .transpose()
}

/// Everything up to Firecracker's start, under the stacks lock until the
/// tap is up, at the MTU init gives `eth0`.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.network.rules]
// [spec:ars:req:network.guest+1]
fn prepare(config: &Config, mut pinned: Pinned, init: &[u8]) -> Result<Prepared> {
    let name = match pinned.slot {
        Some(s) => format!("{}:{}:{}", pinned.stack.name, pinned.unit_name, s.as_str()),
        None => format!("{}:{}", pinned.stack.name, pinned.unit_name),
    };
    if !network::table_present()? {
        bail!("{name}: the stack firewall is not loaded; `stack network up` loads it");
    }
    let stacks = config.stacks()?;
    let assignments = Assignments::load(&pinned.lock)?;
    let block = assignments
        .slot_block(&pinned.stack.name, &pinned.unit_name, pinned.slot)
        .with_context(|| format!("{name} has no address; stack up assigns one"))?;
    let addr = unit_address(stacks, block)?;
    procs::refuse_if_in_use(addr.uid)?;
    let (guest, files) = unit_guest(config, &pinned, &assignments)?;
    let volumes = std::mem::take(&mut pinned.volumes);
    let key = slot_unit_key(&pinned.unit_name, pinned.slot);
    let base = jail_base(&config.state_dir, &pinned.stack.name);
    let jail = jail::jail_paths_under(base, config, &key);
    let jailer_args = jail::jailer_args(config, &key, addr.uid, &jail);
    let record_path = pinned.run_lock.record_path();
    let mut boot = Boot::new(name, jail, addr.link.clone(), record_path, volumes);
    lay_out_jail(config, &boot, &pinned, &addr, &guest, &files, init)?;
    let ready_port = open_channels(&mut boot, &pinned.unit, addr.uid)?;
    boot.tap_up(addr.uid, guest.unit.as_ref().and_then(|unit| unit.mtu))?;
    networks::member_routes_up_for_slot(
        config,
        &assignments,
        &pinned.stack,
        &pinned.unit_name,
        pinned.slot,
        &addr.link.tap,
    )?;
    let listed = live::listed(config, &pinned.stack, &pinned.unit_name);
    let Pinned {
        lock,
        run_lock,
        kind,
        unit,
        ..
    } = pinned;
    boot.record(&RunningRecord {
        image: unit.image.clone(),
        kernel: stacks.kernel.clone(),
        definition: definition_hash(kind, &unit)?,
        booted_at_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    })?;
    drop(lock);
    info!(
        "{}: booting {} at {}, kernel {}",
        boot.name, unit.image, addr.link.guest_ip, stacks.kernel
    );
    Ok(Prepared {
        boot,
        run_lock,
        kind,
        unit,
        guest: addr.link.guest_ip,
        ready_port,
        jailer_args,
        listed,
    })
}

/// Starts whatever tells the host a service is ready, and, if a balanced
/// name lists it, whether it goes on passing its check.
// [spec:ars:req:stack.ready]
// [spec:ars:req:network.balanced.live]
fn start_readiness(prepared: &mut Prepared, readiness: &Readiness) -> Receiver<bool> {
    let (tx, rx) = mpsc::channel();
    let done = prepared.boot.done.clone();
    let interval = prepared.unit.ready.as_ref().map_or(2, |r| r.interval_secs);
    match readiness.check() {
        Some(Check::Tcp(port)) => {
            let guest = SocketAddrV4::new(prepared.guest, port);
            let interval = Duration::from_secs(interval);
            let probe = ready::probe_tcp(guest, interval, prepared.listed, done, tx);
            prepared.boot.keep(probe);
        }
        Some(Check::Command) => {
            if let Some(listener) = prepared.ready_port.take() {
                let reports = ready::listen_for_reports(listener, prepared.listed, done, tx);
                prepared.boot.keep(reports);
            }
        }
        Some(Check::Started) | None => {}
    }
    rx
}

/// What the supervision loop tracks besides the boot.
struct Watch {
    readiness: Readiness,
    stop: StopController,
    /// Whether each attempt of the ready check passed.
    results: Receiver<bool>,
    /// Set for a service that a balanced name lists.
    following: Option<Following>,
    running: bool,
    not_ready: bool,
}

impl Watch {
    /// Once Firecracker runs the instance, the initramfs goes, and a
    /// service without `ready` is ready.
    // [spec:ars:req:stack.files.at-rest]
    fn check_running(&mut self, boot: &Boot) -> Result<()> {
        if !self.running
            && firecracker::instance_state(&boot.in_jail(jail::API_SOCKET)).as_deref()
                == Some("Running")
        {
            boot.remove_initrd()?;
            self.running = true;
            self.readiness.vm_running();
        }
        Ok(())
    }

    // [spec:ars:req:stack.ready]
    // [spec:ars:req:network.balanced.live]
    fn check_ready(&mut self, name: &str, now: Instant) {
        while let Ok(passed) = self.results.try_recv() {
            if passed {
                self.readiness.reported();
            }
            if let Some(following) = &mut self.following {
                following.checked(passed, now);
            }
        }
        if let Some(following) = &mut self.following {
            following.tick(now);
        }
        match self.readiness.poll(now) {
            ReadyEvent::Ready => match notify::notify_ready() {
                Ok(_) => {
                    info!("{name}: ready");
                    if let Some(following) = &mut self.following {
                        following.became_ready(now);
                    }
                }
                Err(e) => {
                    error!("{name}: {e:#}; stopping it as a failed start");
                    self.not_ready = true;
                    self.stop.fail_start(now);
                }
            },
            ReadyEvent::NotReady => {
                error!("{name}: not ready in time; stopping it as a failed start");
                self.not_ready = true;
                self.stop.fail_start(now);
            }
            ReadyEvent::None => {}
        }
    }

    /// A stop signal. A listed member is withdrawn from the balanced names
    /// before its guest hears of it.
    // [spec:ars:req:stack.lifecycle]
    // [spec:ars:req:network.balanced.live]
    fn signal(&mut self, name: &str, now: Instant) {
        if self.stop.stopping() {
            warn!("{name}: second stop signal");
        } else {
            info!("{name}: stopping");
        }
        self.stop.signal(now);
        if let Some(following) = &mut self.following
            && following.stop()
        {
            self.stop.withdraw_first(now);
        }
    }

    // [spec:ars:req:stack.lifecycle]
    fn step_stop(&mut self, boot: &mut Boot, now: Instant) {
        match self.stop.step(now) {
            StopAction::CtrlAltDel => {
                let api = boot.in_jail(jail::API_SOCKET);
                self.stop
                    .delivered(now, firecracker::send_ctrl_alt_del(&api));
            }
            StopAction::Kill => {
                warn!("{}: forcing the VM off", boot.name);
                boot.kill();
            }
            StopAction::None => {}
        }
    }
}

/// Runs the VM to its exit.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.ready]
fn supervise(prepared: &mut Prepared, signals: &Signals, jailer: &Path) -> Result<Outcome> {
    let booted = Instant::now();
    let readiness = Readiness::new(prepared.kind, prepared.unit.ready.as_ref(), booted);
    let results = start_readiness(prepared, &readiness);
    let following = prepared.listed.then(|| {
        Following::new(
            prepared.boot.name.clone(),
            prepared.run_lock.live_path(),
            prepared.unit.ready.as_ref(),
            booted,
        )
    });
    let timeout = prepared
        .unit
        .stop_timeout_secs
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECS);
    let mut watch = Watch {
        readiness,
        stop: StopController::new(Duration::from_secs(timeout)),
        results,
        following,
        running: false,
        not_ready: false,
    };
    let stdin = prepared.run_lock.vm_stdin()?;
    let boot = &mut prepared.boot;
    let prefix = output::line_prefix();
    boot.start(
        jailer,
        &prepared.jailer_args,
        stdin,
        prefix,
        output::stdout_sink(),
        output::stderr_sink(),
    )?;
    let status = loop {
        if let Some(status) = boot.try_wait()? {
            break status;
        }
        let now = Instant::now();
        watch.check_running(boot)?;
        watch.check_ready(&boot.name, now);
        watch.step_stop(boot, now);
        if let Some(ControlEvent::Stop) = signals.wait_control(Some(TICK))? {
            watch.signal(&boot.name, Instant::now());
        }
    };
    if let Some(following) = watch.following.take() {
        following.gone();
    }
    info!("{}: Firecracker exited {status}", boot.name);
    Ok(Outcome {
        reported: None,
        not_ready: watch.not_ready,
        stopping: watch.stop.stopping(),
        forced: watch.stop.forced(),
    })
}

/// Drains stop signals already delivered.
fn stop_pending(signals: &Signals) -> Result<bool> {
    let mut stop = false;
    while let Some(event) = signals.wait_control(Some(Duration::ZERO))? {
        stop |= event == ControlEvent::Stop;
    }
    Ok(stop)
}

/// `stack run <stack>:<unit>[:a|:b]`: the exit status to leave with.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.deploy.slots]
pub fn run(config_path: &Path, target: &str) -> Result<u8> {
    let (stack, unit, slot) = parse_target_slot(target)?;
    Backend::Firecracker.check_host()?;
    let config = Config::load(config_path)?;
    config.stacks()?;
    // Before any thread starts, so that every thread leaves these to it.
    let signals = Signals::listen(true)?;
    let init = elf::load_init(
        config.linux_init_path(),
        arsonist_oci::registry::Platform::LinuxAmd64,
    )?;
    let Some(pinned) = wait_to_boot(&config, &signals, &mut HostSystemctl, &stack, &unit, slot)?
    else {
        info!("{target}: stopped before it booted");
        return Ok(0);
    };
    let mut prepared = prepare(&config, pinned, &init)?;
    if stop_pending(&signals)? {
        prepared.boot.dispose()?;
        info!("{target}: stopped before it booted");
        return Ok(0);
    }
    let outcome = supervise(&mut prepared, &signals, &config.firecracker.jailer);
    let reported = prepared.boot.dispose()?;
    let outcome = Outcome {
        reported,
        ..outcome?
    };
    let code = exit_code(&outcome);
    info!("{target}: exiting {code}");
    Ok(code)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn targets_name_a_stack_and_a_unit() {
        assert_eq!(
            parse_target("cicada:server").unwrap(),
            ("cicada".into(), "server".into())
        );
        for bad in [
            "cicada",
            "cicada:",
            ":server",
            "../etc:server",
            "cicada:../x",
            "a:b:c",
            "Cicada:server",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert_eq!(
            jail_base(Path::new("/var/lib/arsonist"), "cicada"),
            Path::new("/var/lib/arsonist/stacks/cicada/jail")
        );
    }

    fn unit_config() -> Config {
        Config::parse(
            &format!(
                "state_dir = \"/var/lib/arsonist\"\n[stacks]\nkernel = \"k@{}\"\n",
                crate::testing::DIGEST
            ),
            Path::new("c.toml"),
            16,
        )
        .unwrap()
    }

    /// Until `attach` stops refusing, which it may for a moment after the
    /// VM has gone: a child another test forks meanwhile holds a copy of
    /// every descriptor until it execs.
    fn attach_eventually(
        volumes: &StackVolumes,
        unit: &Unit,
        boot: &BootRef,
    ) -> Vec<AttachedVolume> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match volumes.attach(unit, boot) {
                Ok(attached) => return attached,
                Err(e) if Instant::now() < deadline => {
                    assert!(e.downcast_ref::<StillWritten>().is_some(), "{e:#}");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e:#}"),
            }
        }
    }

    /// The acceptance run's race, without root: a supervisor that dies
    /// while its Firecracker runs. A process stands in for Firecracker,
    /// started as the supervisor starts the jailer.
    // [spec:ars:req:stack.volumes.lock-lifetime/test]
    #[test]
    fn a_vm_outliving_its_supervisor_keeps_its_volumes() {
        let state = crate::testing::temp_dir("outliving-vm");
        let stack = Stack::parse(
            &format!(
                "name = \"accx\"\n\
                 [services.holder]\nimage = \"x@{d}\"\nvolumes = [{{ name = \"shared\", guest = \"/data\" }}]\n\
                 [services.taker]\nimage = \"x@{d}\"\nvolumes = [{{ name = \"shared\", guest = \"/data\" }}]\n",
                d = crate::testing::DIGEST
            ),
            Path::new("/stack.toml"),
        )
        .unwrap();
        let (holder, taker) = (&stack.services["holder"], &stack.services["taker"]);
        let volumes = StackVolumes::new(&state, "accx").unwrap();
        // Made already, so that attaching needs no mkfs.ext4.
        fs::create_dir_all(volumes.dir()).unwrap();
        fs::write(volumes.dir().join("shared.img"), [0; 4096]).unwrap();

        let lock = StacksLock::acquire(&state).unwrap();
        let run_lock = UnitLock::try_acquire(&lock, "accx", "holder").unwrap();
        let first = volumes.attach(holder, run_lock.boot()).unwrap();
        let config = unit_config();
        let jail = jail::jail_paths_under(jail_base(&state, "accx"), &config, "holder");
        let link = unit_address(config.stacks().unwrap(), 1).unwrap().link;
        let record = run_lock.record_path();
        let mut boot = Boot::new("accx:holder".into(), jail, link, record, vec![]);
        let sink = || -> arsonist_vm::console::Sink { Box::new(std::io::sink()) };
        boot.start(
            Path::new("sleep"),
            &["60".into()],
            run_lock.vm_stdin().unwrap(),
            b"",
            sink(),
            sink(),
        )
        .unwrap();

        // SIGKILL: every descriptor the supervisor had closes, and nothing
        // is disposed of.
        run_lock.close_as_if_killed();
        drop((first, lock));

        let lock = StacksLock::acquire(&state).unwrap();
        let taker_lock = UnitLock::try_acquire(&lock, "accx", "taker").unwrap();
        let e = volumes.attach(taker, taker_lock.boot()).err().unwrap();
        assert_eq!(
            e.downcast_ref::<StillWritten>(),
            Some(&StillWritten {
                volume: "shared".into(),
                unit: "accx:holder".into(),
            }),
            "{e:#}"
        );
        let again = UnitLock::try_acquire(&lock, "accx", "holder")
            .err()
            .unwrap();
        assert!(
            format!("{again:#}").contains("the VM of an earlier one still runs"),
            "{again:#}"
        );

        // systemd stops what was left of the unit.
        boot.kill();
        while boot.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let attached = attach_eventually(&volumes, taker, taker_lock.boot());
        assert_eq!(attached.len(), 1);
        drop((attached, boot, taker_lock, lock));
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn a_wait_for_links_names_each_target() {
        use crate::member_guest::Unresolved;
        let waiting = |target: &str, why| WaitingLink {
            network: "fdb".into(),
            target: target.parse().unwrap(),
            member: target.parse().ok(),
            why,
        };
        let hold = Hold::Links(vec![
            waiting("fdb-3.arson-3", Unresolved::Unknown),
            waiting(
                "fdb.arson-2",
                Unresolved::Outside(std::net::Ipv4Addr::new(10, 77, 0, 2)),
            ),
        ]);
        let (key, message) = hold.announcement("cicada", "server");
        assert_eq!(
            message,
            "cicada:server: waiting to boot until fdb-3.arson-3 on network fdb, \
             fdb.arson-2 on network fdb (given 10.77.0.2, outside arson-2's block) to resolve"
        );
        let fewer = Hold::Links(vec![waiting("fdb-3.arson-3", Unresolved::Unknown)]);
        assert_ne!(
            fewer.announcement("cicada", "server").0,
            key,
            "announced again"
        );
        assert_eq!(hold.poll(), WAIT_FOR_LINKS);
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn units_jail_under_their_own_base_and_uid() {
        let config = Config::parse(
            &format!(
                "state_dir = \"/var/lib/arsonist\"\n[stacks]\nkernel = \"k@{}\"\n",
                crate::testing::DIGEST
            ),
            Path::new("c.toml"),
            16,
        )
        .unwrap();
        let addr = unit_address(config.stacks().unwrap(), 2).unwrap();
        let base = jail_base(&config.state_dir, "cicada");
        let jail = jail::jail_paths_under(base, &config, "server");
        assert_eq!(
            jail.root,
            Path::new("/var/lib/arsonist/stacks/cicada/jail/firecracker/server/root")
        );
        let args = jail::jailer_args(&config, "server", addr.uid, &jail);
        let value = |flag: &str| {
            let at = args.iter().position(|a| a == flag).unwrap();
            args[at + 1].clone()
        };
        assert_eq!(value("--id"), "server");
        assert_eq!(
            (value("--uid"), value("--gid")),
            ("800002".into(), "800002".into())
        );
        assert_eq!(
            value("--chroot-base-dir"),
            "/var/lib/arsonist/stacks/cicada/jail"
        );
        assert_eq!(value("--exec-file"), "/usr/local/bin/firecracker");
        assert_eq!(value("--config-file"), "/vm.json");
        assert_eq!(value("--api-sock"), "/firecracker.socket");
        assert!(
            !args
                .iter()
                .any(|a| a == "--daemonize" || a.starts_with("--cgroup="))
        );
    }

    // [spec:ars:req:stack.lifecycle/test]
    // [spec:ars:req:stack.ready/test]
    #[test]
    fn stack_run_exits_with_the_guest_status() {
        let code = |outcome: Outcome| exit_code(&outcome);
        let reported = |c| Outcome {
            reported: Some(c),
            ..Outcome::default()
        };
        assert_eq!(code(reported(0)), 0);
        assert_eq!(code(reported(3)), 3);
        assert_eq!(code(reported(143)), 143);
        assert_eq!(code(reported(-1)), 1, "never a guest's way to success");
        assert_eq!(code(reported(256)), 1);
        assert_eq!(code(Outcome::default()), 1, "the guest never reported");
        let stopping = Outcome {
            stopping: true,
            ..Outcome::default()
        };
        assert_eq!(code(stopping), 143);
        assert_eq!(
            code(Outcome {
                forced: true,
                ..stopping
            }),
            137
        );
        assert_eq!(
            code(Outcome {
                stopping: true,
                ..reported(0)
            }),
            0
        );
        let not_ready = Outcome {
            not_ready: true,
            stopping: true,
            ..reported(0)
        };
        assert_eq!(code(not_ready), EXIT_NOT_READY);
    }
}
