//! Carrying out the stack commands: the registration, addresses and
//! firewall under the stacks lock, the image store, the unit files and
//! systemd.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use super::host::check_networks_unused;
use super::member_guest::waiting_links;
use super::members::joined_subnets;
use super::networks::{RemoteMembers, remote_members};
use super::plan::{self, Progress, UnitState, UpPlan};
use super::proxy_reload::{ProxyChange, RunningProxy};
use super::proxy_wire::strict_reverse_path;
use super::supervisor::{RunningRecord, jail_base};
use super::tls_routes::{Routes, routes_dir};
use super::units::{UnitFiles, instance, stop_waves, with_dependents};
use super::{
    Assignments, Stack, StackVolumes, StacksLock, check_grant, check_member_names,
    check_network_grant, check_subnet_unused, network, prune_store, pull_stack, registration,
    unit_address,
};
use crate::backend::Backend;
use crate::cmd::Cmd;
use crate::config::{Config, MAX_POOL_NAME, valid_pool_name};
use crate::systemd::{PUBLISH_UNIT, STACK_NETWORK_UNIT, render_publish_unit};
use crate::{info, warn};

const WAIT_POLL: Duration = Duration::from_secs(1);

/// How the stack commands reach systemd; tests stand in for it.
pub trait Systemctl {
    /// Runs `systemctl ARGS`, returning its standard output.
    fn run(&mut self, args: &[&str]) -> Result<String>;

    /// The publish proxy's main process, by its process ID, as `/proc`
    /// shows it, while it runs.
    fn running_proxy(&mut self) -> Result<Option<(u32, RunningProxy)>> {
        let pid = self.run(&["show", "-P", "MainPID", PUBLISH_UNIT])?;
        let pid = pid.trim().parse().ok().filter(|p| *p != 0);
        Ok(pid.and_then(|pid| Some((pid, RunningProxy::read(pid)?))))
    }
}

pub struct HostSystemctl;

impl Systemctl for HostSystemctl {
    fn run(&mut self, args: &[&str]) -> Result<String> {
        Ok(Cmd::new("systemctl").args(args).run()?.stdout)
    }
}

/// Refuses a name that is not a stack's, before it can reach a path.
pub fn check_stack_name(name: &str) -> Result<()> {
    ensure!(
        valid_pool_name(name),
        "{name:?} is not a stack name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
    );
    Ok(())
}

fn unit_names(stack: &Stack) -> Vec<String> {
    stack.units().map(|(n, _, _)| n.to_string()).collect()
}

fn on_units(sd: &mut dyn Systemctl, verb: &[&str], stack: &str, units: &[String]) -> Result<()> {
    if units.is_empty() {
        return Ok(());
    }
    let instances: Vec<String> = units.iter().map(|u| instance(stack, u)).collect();
    let mut args = verb.to_vec();
    args.extend(instances.iter().map(String::as_str));
    sd.run(&args).map(drop)
}

/// systemd's view of the units, keyed by instance name.
pub fn unit_states(
    sd: &mut dyn Systemctl,
    stack: &str,
    units: &[String],
) -> Result<BTreeMap<String, UnitState>> {
    if units.is_empty() {
        return Ok(BTreeMap::new());
    }
    let instances: Vec<String> = units.iter().map(|u| instance(stack, u)).collect();
    let mut args = vec!["show", "-p", plan::SHOW_PROPERTIES];
    args.extend(instances.iter().map(String::as_str));
    Ok(plan::parse_show(&sd.run(&args)?))
}

/// Queues the units' starts without waiting for them: systemd orders them
/// by their drop-ins and pulls in what they start after.
pub fn start_units(sd: &mut dyn Systemctl, stack: &str, units: &[String]) -> Result<()> {
    on_units(sd, &["start", "--no-block"], stack, units)
}

/// Stops the units wave by wave, each wave once the one before has stopped,
/// so that every unit stops before the units in its `after` list. systemd
/// orders stops within one transaction, but each unit `systemctl stop`
/// names is a transaction of its own, which may start before the next is
/// queued.
// [spec:ars:req:stack.cli.down]
pub fn stop_units(sd: &mut dyn Systemctl, stack: &Stack, units: &[String]) -> Result<()> {
    for wave in stop_waves(stack, units) {
        info!("stack {}: stopping {}", stack.name, wave.join(", "));
        on_units(sd, &["stop"], &stack.name, &wave)?;
    }
    Ok(())
}

/// systemd has no unit file for the unit, as before the first `stack up`
/// on the host writes the template, and refuses to disable it or reset its
/// failure.
fn file_missing(state: &UnitState) -> bool {
    state.load == "not-found"
}

/// systemd refuses to stop a unit it has no unit file for unless something
/// still runs from a file since removed.
fn stoppable(state: &UnitState) -> bool {
    !file_missing(state) || !matches!(state.active.as_str(), "inactive" | "failed")
}

/// A unit systemd did not report on counts as one it has no unit file for.
fn units_where(
    states: &BTreeMap<String, UnitState>,
    stack: &str,
    units: &[String],
    keep: impl Fn(&UnitState) -> bool,
) -> Vec<String> {
    let unreported = UnitState::default();
    units
        .iter()
        .filter(|u| keep(states.get(&instance(stack, u)).unwrap_or(&unreported)))
        .cloned()
        .collect()
}

/// [`stop_units`], passing over the units systemd has nothing of: a
/// `stack up` that stopped before writing the units leaves a registration
/// naming units systemd never had.
// [spec:ars:req:stack.cli.down]
fn stop_present(sd: &mut dyn Systemctl, stack: &Stack, units: &[String]) -> Result<()> {
    let states = unit_states(sd, &stack.name, units)?;
    stop_units(
        sd,
        stack,
        &units_where(&states, &stack.name, units, stoppable),
    )
}

/// Writes the stack's unit files and reloads systemd, has `convert` convert
/// the stack's images, and only then enables its units and the network
/// unit, so that they start at boot. Written before the slow conversion,
/// the units are there for `stack start`, `stack ps` and `stack down` if a
/// first `stack up` fails or is interrupted during it, as they are when a
/// later one is. Enabled only after it, the units of a stack whose first
/// `stack up` failed do not start at the next boot.
// [spec:ars:def:stack.units]
// [spec:ars:req:stack.cli.up]
pub fn install_units(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    exe: &Path,
    config: &Path,
    stack: &Stack,
    convert: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    files.write(exe, config, stack)?;
    sd.run(&["daemon-reload"])?;
    convert()?;
    on_units(
        sd,
        &["enable", STACK_NETWORK_UNIT],
        &stack.name,
        &unit_names(stack),
    )
}

/// Writes, enables and starts the publish proxy's unit while the routes
/// the firewall was last loaded with route a port, and stops, disables and
/// removes it once they route none. A running proxy follows its routes
/// itself; it is reloaded when it runs a binary `exe` has replaced.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.reload]
// [spec:ars:req:stack.network.tls.reverse-path]
pub fn reconcile_publish(
    sd: &mut dyn Systemctl,
    dir: &Path,
    exe: &Path,
    config: &Path,
    state_dir: &Path,
) -> Result<()> {
    let routes_dir = routes_dir(state_dir);
    let path = dir.join(PUBLISH_UNIT);
    if !Routes::load(&routes_dir)?.ports.is_empty() {
        let (_, text) = render_publish_unit(exe, config, &routes_dir);
        if fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
            fs::write(&path, &text).with_context(|| format!("writing {}", path.display()))?;
            sd.run(&["daemon-reload"])?;
        }
        if let Some(warning) = strict_reverse_path(Path::new(super::proxy_wire::IPV4_CONF)) {
            warn!("publish: {warning}");
        }
        sd.run(&["enable", "--now", "--no-block", PUBLISH_UNIT])?;
        if let Err(e) = take_up_binary(sd, exe) {
            warn!("{PUBLISH_UNIT} runs another binary, and taking this one up failed: {e:#}");
        }
        return Ok(());
    }
    if path.exists() {
        sd.run(&["disable", "--now", "--no-block", PUBLISH_UNIT])?;
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        sd.run(&["daemon-reload"])?;
    }
    Ok(())
}

/// Reloads a running proxy whose binary `exe` has replaced, so that it
/// runs `exe` without cutting a connection, and restarts one that cannot
/// reload into it. The stack command goes on whatever becomes of it.
// [spec:ars:req:stack.network.tls.reload]
fn take_up_binary(sd: &mut dyn Systemctl, exe: &Path) -> Result<()> {
    let (Some((pid, running)), Ok(binary)) = (sd.running_proxy()?, fs::metadata(exe)) else {
        return Ok(());
    };
    match running.change(exe, (binary.dev(), binary.ino())) {
        ProxyChange::Keep => Ok(()),
        ProxyChange::Restart(why) => {
            warn!(
                "restarting {PUBLISH_UNIT}, which {why} and cannot reload into {}: \
                 the connections it carries are cut",
                exe.display()
            );
            sd.run(&["restart", "--no-block", PUBLISH_UNIT]).map(drop)
        }
        ProxyChange::Reload => {
            info!("reloading {PUBLISH_UNIT} into {}", exe.display());
            sd.run(&["reload", PUBLISH_UNIT])?;
            if sd.running_proxy()?.is_some_and(|(now, _)| now == pid) {
                warn!(
                    "{PUBLISH_UNIT} still runs its old binary; \
                     `journalctl -u {PUBLISH_UNIT}` says why the reload failed"
                );
            }
            Ok(())
        }
    }
}

// [spec:ars:req:stack.cli.down]
pub fn uninstall_units(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    stack: &str,
    units: &[String],
) -> Result<()> {
    if units.is_empty() {
        return Ok(());
    }
    let states = unit_states(sd, stack, units)?;
    let found = |s: &UnitState| !file_missing(s);
    let failed = units_where(&states, stack, units, |s| found(s) && s.active == "failed");
    on_units(sd, &["reset-failed"], stack, &failed)?;
    on_units(
        sd,
        &["disable"],
        stack,
        &units_where(&states, stack, units, found),
    )?;
    files.remove(stack, units)?;
    sd.run(&["daemon-reload"]).map(drop)
}

// [spec:ars:req:stack.cli.up]
pub fn execute_up(sd: &mut dyn Systemctl, stack: &Stack, plan: &UpPlan) -> Result<()> {
    stop_units(sd, stack, &plan.restart)?;
    let start: Vec<String> = plan.start.iter().chain(&plan.restart).cloned().collect();
    start_units(sd, &stack.name, &start)
}

// [spec:ars:req:stack.cli.up]
pub fn wait_until_up(
    sd: &mut dyn Systemctl,
    stack: &Stack,
    units: &[String],
    poll: Duration,
) -> Result<()> {
    let mut reported = None;
    loop {
        let states = unit_states(sd, &stack.name, units)?;
        match plan::wait_progress(stack, units, &states) {
            Progress::Done => return Ok(()),
            Progress::Failed(why) => {
                bail!(
                    "{why}; `arsonist stack logs {} <unit>` shows why",
                    stack.name
                )
            }
            Progress::Waiting(waiting) => {
                if reported.as_ref() != Some(&waiting) {
                    info!("waiting for {}", waiting.join(", "));
                    reported = Some(waiting);
                }
            }
        }
        std::thread::sleep(poll);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Start,
    Stop,
    Restart,
}

/// `stack start`, `stop` and `restart` on the units named. A unit that
/// requires a job stops and restarts with it, as systemd would make it.
// [spec:ars:req:stack.cli.ops]
pub fn act_on(sd: &mut dyn Systemctl, stack: &Stack, units: &[String], act: Act) -> Result<()> {
    let selected = plan::select(stack, units)?;
    match act {
        Act::Start => start_units(sd, &stack.name, &selected),
        Act::Stop => stop_units(sd, stack, &with_dependents(stack, &selected)),
        Act::Restart => {
            let all = with_dependents(stack, &selected);
            stop_units(sd, stack, &all)?;
            start_units(sd, &stack.name, &all)
        }
    }
}

/// Validates `stack` against the host and records it, under the stacks
/// lock: its addresses, its members' network addresses, its registration
/// and the firewall. Returns the registration it replaced.
// [spec:ars:req:stack.cli.up]
// [spec:ars:req:network.grant]
// [spec:ars:req:network.addressing]
// [spec:ars:req:network.balanced.address]
fn register(config: &Config, stack: &Stack) -> Result<Option<Stack>> {
    let host = config.stacks()?;
    check_grant(stack, host)?;
    check_network_grant(stack, config)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    check_subnet_unused(host.subnet)?;
    check_networks_unused(&joined_subnets(stack, config))?;
    let registered = registration::load_all(&lock)?;
    network::check_published(stack, &registered)?;
    check_member_names(stack, &registered)?;
    let previous = registered.into_iter().find(|s| s.name == stack.name);
    let before = Assignments::load(&lock)?;
    let mut assignments = before.clone();
    assignments.register(stack, host.subnet)?;
    if stack
        .units()
        .any(|(_, _, u)| u.publish().iter().any(|p| p.is_tls()))
    {
        assignments.register_publish(host.subnet)?;
    }
    assignments.register_members(stack, &config.network_blocks())?;
    let unassigned = assignments.assign_names(config, std::slice::from_ref(stack));
    if let Some(why) = unassigned.into_iter().next() {
        bail!("stack {}: {why}", stack.name);
    }
    registration::save(&lock, stack)?;
    assignments.save(&lock)?;
    if let Err(e) = network::apply(&lock, config) {
        restore(&lock, &stack.name, previous.as_ref(), &before)?;
        return Err(e);
    }
    Ok(previous)
}

/// Puts back the registration and addresses a failed `stack up` replaced,
/// so that the registrations stay those the firewall was loaded for.
// [spec:ars:req:stack.cli.up]
fn restore(
    lock: &StacksLock,
    stack: &str,
    previous: Option<&Stack>,
    assignments: &Assignments,
) -> Result<()> {
    match previous {
        Some(previous) => registration::save(lock, previous)?,
        None => drop(registration::remove(lock, stack)?),
    }
    assignments.save(lock)
}

/// Removes from the stacks' store whatever no registered unit pins.
// [spec:ars:req:stack.cli.up]
// [spec:ars:req:stack.cli.down]
fn prune(config: &Config, lock: &StacksLock) -> Result<()> {
    let registered = registration::load_all(lock)?;
    let pins: Vec<&str> = registered
        .iter()
        .flat_map(|s| s.units().map(|(_, _, u)| u.image.as_str()))
        .collect();
    prune_store(config, lock, &pins)
}

fn live_records(lock: &StacksLock, stack: &Stack) -> Result<BTreeMap<String, RunningRecord>> {
    let mut records = BTreeMap::new();
    for (name, _, _) in stack.units() {
        if let Some(record) = RunningRecord::load_live(lock, &stack.name, name)? {
            records.insert(name.to_string(), record);
        }
    }
    Ok(records)
}

/// What `stack up` does to the units named, from their running records,
/// read under the stacks lock, and systemd's view.
// [spec:ars:req:stack.cli.up]
fn observe(
    sd: &mut dyn Systemctl,
    config: &Config,
    stack: &Stack,
    units: &[String],
) -> Result<UpPlan> {
    let live: BTreeMap<String, String> = {
        let lock = StacksLock::acquire(&config.state_dir)?;
        live_records(&lock, stack)?
            .into_iter()
            .map(|(unit, record)| (unit, record.definition))
            .collect()
    };
    let states = unit_states(sd, &stack.name, &unit_names(stack))?;
    plan::plan_up(stack, units, &states, &live)
}

fn report(stack: &str, plan: &UpPlan) {
    for (what, units) in [
        ("starting", &plan.start),
        ("restarting", &plan.restart),
        ("leaving running", &plan.leave),
    ] {
        if !units.is_empty() {
            info!("stack {stack}: {what} {}", units.join(", "));
        }
    }
}

// [spec:ars:req:stack.cli.up]
pub fn up(config_path: &Path, file: &Path, wait: bool, units: &[String]) -> Result<()> {
    Backend::Firecracker.check_host()?;
    let config = Config::load(config_path)?;
    let stack = Stack::load(file)?;
    let selected = plan::select(&stack, units)?;
    let previous = register(&config, &stack)?;
    let (sd, files) = (&mut HostSystemctl, UnitFiles::host());
    let installed = files.installed(&stack.name)?;
    let removed = plan::removed_units(&stack, &installed, previous.as_ref());
    if !removed.is_empty() {
        stop_present(sd, previous.as_ref().unwrap_or(&stack), &removed)?;
        uninstall_units(sd, &files, &stack.name, &removed)?;
    }
    let exe = std::env::current_exe()?;
    let config_file = fs::canonicalize(&config.path)?;
    install_units(sd, &files, &exe, &config_file, &stack, &mut || {
        pull_stack(&config, &stack)?;
        prune(&config, &StacksLock::acquire(&config.state_dir)?)
    })?;
    reconcile_publish(sd, &files.dir, &exe, &config_file, &config.state_dir)?;
    let plan = observe(sd, &config, &stack, units)?;
    report(&stack.name, &plan);
    execute_up(sd, &stack, &plan)?;
    if wait {
        wait_until_up(sd, &stack, &selected, WAIT_POLL)?;
        info!("stack {}: every unit is ready or done", stack.name);
    }
    Ok(())
}

/// Forgets the stack's addresses, registration, running records and
/// jails. Its volumes stay.
// [spec:ars:req:stack.cli.down]
fn forget(lock: &StacksLock, config: &Config, stack: &str) -> Result<()> {
    let mut assignments = Assignments::load(lock)?;
    if assignments.release(stack) {
        assignments.save(lock)?;
    }
    registration::remove(lock, stack)?;
    let units = lock.dir().join(stack).join("units");
    for dir in [units, jail_base(&config.state_dir, stack)] {
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", dir.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

// [spec:ars:req:stack.cli.down]
fn remove_volumes(config: &Config, stack: &str) -> Result<()> {
    let volumes = StackVolumes::new(&config.state_dir, stack)?;
    for volume in volumes.list()? {
        volumes.remove(&volume.name)?;
        info!("stack {stack}: removed volume {}", volume.name);
    }
    remove_if_empty(volumes.dir())
}

fn remove_if_empty(dir: &Path) -> Result<()> {
    match fs::remove_dir(dir) {
        Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty) => {
            Err(e).with_context(|| format!("removing {}", dir.display()))
        }
        _ => Ok(()),
    }
}

/// The stack's registration and installed units, refusing a stack that
/// has neither.
fn registered_or_installed(
    config: &Config,
    files: &UnitFiles,
    name: &str,
) -> Result<(Stack, Vec<String>)> {
    let registered = registration::load(&StacksLock::acquire(&config.state_dir)?, name)?;
    let installed = files.installed(name)?;
    let Some(stack) = registered.or_else(|| {
        (!installed.is_empty()).then(|| Stack {
            name: name.to_string(),
            services: Default::default(),
            jobs: Default::default(),
        })
    }) else {
        bail!("stack {name} is not registered");
    };
    let mut units = unit_names(&stack);
    units.extend(installed);
    units.sort();
    units.dedup();
    Ok((stack, units))
}

// [spec:ars:req:stack.cli.down]
pub fn down(config_path: &Path, name: &str, volumes: bool) -> Result<()> {
    Backend::Firecracker.check_host()?;
    check_stack_name(name)?;
    let config = Config::load(config_path)?;
    config.stacks()?;
    let mut firewall = |lock: &StacksLock| network::apply(lock, &config);
    let files = UnitFiles::host();
    take_down(
        &mut HostSystemctl,
        &files,
        &config,
        name,
        volumes,
        &mut firewall,
    )?;
    let exe = std::env::current_exe()?;
    let config_file = fs::canonicalize(&config.path)?;
    reconcile_publish(
        &mut HostSystemctl,
        &files.dir,
        &exe,
        &config_file,
        &config.state_dir,
    )?;
    info!("stack {name}: down");
    Ok(())
}

/// `stack down` on a host already checked. `firewall` reloads the firewall
/// for the stacks still registered.
// [spec:ars:req:stack.cli.down]
fn take_down(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    config: &Config,
    name: &str,
    volumes: bool,
    firewall: &mut dyn FnMut(&StacksLock) -> Result<()>,
) -> Result<()> {
    let (stack, units) = registered_or_installed(config, files, name)?;
    stop_present(sd, &stack, &units)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let running: Vec<&String> = units
        .iter()
        .filter(|u| {
            matches!(
                RunningRecord::load_live(&lock, name, u),
                Ok(Some(_)) | Err(_)
            )
        })
        .collect();
    if let Some(unit) = running.first() {
        bail!("{name}:{unit} still runs after stopping; stack {name} stays registered");
    }
    uninstall_units(sd, files, name, &units)?;
    forget(&lock, config, name)?;
    firewall(&lock)?;
    prune(config, &lock)?;
    if volumes {
        remove_volumes(config, name)?;
    }
    remove_if_empty(&lock.dir().join(name))
}

fn load_registered(config: &Config, name: &str) -> Result<Stack> {
    check_stack_name(name)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    registration::load(&lock, name)?.with_context(|| format!("stack {name} is not registered"))
}

// [spec:ars:req:stack.cli.ops]
pub fn act(config_path: &Path, name: &str, units: &[String], act: Act) -> Result<()> {
    let stack = load_registered(&Config::load(config_path)?, name)?;
    act_on(&mut HostSystemctl, &stack, units, act)
}

type Line = fn(&Stack, Option<&BTreeMap<String, UnitState>>) -> String;

/// A line for each registered stack. A stack systemd cannot report on
/// still has one.
fn stack_lines(config: &Config, line: Line) -> Result<Vec<String>> {
    let stacks = registration::load_all(&StacksLock::acquire(&config.state_dir)?)?;
    let mut lines = vec![];
    for stack in stacks {
        let states = unit_states(&mut HostSystemctl, &stack.name, &unit_names(&stack));
        if let Err(e) = &states {
            warn!("stack {}: {e:#}", stack.name);
        }
        lines.push(line(&stack, states.ok().as_ref()));
    }
    Ok(lines)
}

// [spec:ars:req:stack.cli.ops]
pub fn ls(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    println!("{}", plan::ls_columns("NAME", "SERVICES", "JOBS", "ACTIVE"));
    for line in stack_lines(&config, plan::ls_line)? {
        println!("{line}");
    }
    Ok(())
}

pub fn status_lines(config: &Config) -> Result<Vec<String>> {
    stack_lines(config, plan::status_line)
}

// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:network.guest+1]
pub fn ps(config_path: &Path, name: Option<&str>) -> Result<()> {
    let config = Config::load(config_path)?;
    let host = config.stacks()?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let stacks = match name {
        Some(name) => {
            check_stack_name(name)?;
            vec![
                registration::load(&lock, name)?
                    .with_context(|| format!("stack {name} is not registered"))?,
            ]
        }
        None => registration::load_all(&lock)?,
    };
    let assignments = Assignments::load(&lock)?;
    let remote = remote_members(&lock).unwrap_or_else(|e| {
        warn!("{e:#}; other hosts' members show as unresolved");
        RemoteMembers::new()
    });
    let mut rows = vec![];
    for stack in &stacks {
        let mut addresses = BTreeMap::new();
        let mut unresolved = BTreeMap::new();
        for unit in unit_names(stack) {
            if let Some(block) = assignments.block(&stack.name, &unit) {
                addresses.insert(unit.clone(), unit_address(host, block)?.link.guest_ip);
            }
            let waiting = waiting_links(&config, &assignments, &remote, stack, &unit);
            if !waiting.is_empty() {
                unresolved.insert(unit, waiting);
            }
        }
        let records = live_records(&lock, stack)?;
        let states = unit_states(&mut HostSystemctl, &stack.name, &unit_names(stack))?;
        rows.extend(plan::ps_rows(
            stack,
            &addresses,
            &states,
            &records,
            &unresolved,
        ));
    }
    drop(lock);
    print!("{}", plan::format_ps(&rows));
    Ok(())
}

/// journalctl's arguments for `stack logs`: one unit's journal, or every
/// unit's of the stack, each line marked with its unit.
// [spec:ars:req:stack.cli.ops]
pub fn logs_args(
    stack: &str,
    unit: Option<&str>,
    follow: bool,
    since: Option<&str>,
) -> Result<Vec<String>> {
    check_stack_name(stack)?;
    let mut args = match unit {
        Some(unit) => {
            ensure!(valid_pool_name(unit), "{unit:?} is not a unit name");
            vec!["--unit".to_string(), instance(stack, unit)]
        }
        None => vec![
            "--unit".to_string(),
            instance(stack, "*"),
            "--output".into(),
            "with-unit".into(),
        ],
    };
    if follow {
        args.push("--follow".into());
    }
    if let Some(since) = since {
        args.extend(["--since".into(), since.to_string()]);
    }
    Ok(args)
}

// [spec:ars:req:stack.cli.ops]
pub fn logs(stack: &str, unit: Option<&str>, follow: bool, since: Option<&str>) -> Result<()> {
    let args = logs_args(stack, unit, follow, since)?;
    let status = Command::new("journalctl")
        .args(&args)
        .status()
        .context("running journalctl")?;
    ensure!(status.success(), "journalctl exited {status}");
    Ok(())
}

// [spec:ars:req:stack.cli.ops]
pub fn pull(config_path: &Path, file: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    pull_stack(&config, &Stack::load(file)?)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod publish_tests {
    use std::net::SocketAddrV4;

    use super::*;
    use crate::stack::testing::temp_dir;
    use crate::stack::tls_routes::{PortRoutes, Target};

    /// The commands run, and the proxy systemd runs, if any.
    struct Calls(Vec<String>, Option<(u32, RunningProxy)>);

    impl Systemctl for Calls {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            self.0.push(args.join(" "));
            let pid = self.1.as_ref().map_or(0, |(pid, _)| *pid);
            Ok(match args {
                ["show", "-P", "MainPID", _] => format!("{pid}\n"),
                ["reload", _] => {
                    if let Some((pid, _)) = &mut self.1 {
                        *pid += 1;
                    }
                    String::new()
                }
                _ => String::new(),
            })
        }

        fn running_proxy(&mut self) -> Result<Option<(u32, RunningProxy)>> {
            let pid = self.run(&["show", "-P", "MainPID", PUBLISH_UNIT])?;
            let pid: u32 = pid.trim().parse()?;
            Ok(self.1.clone().filter(|(p, _)| *p == pid))
        }
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn the_proxy_runs_while_a_port_is_routed() {
        let root = temp_dir("publish-unit");
        let (units, state) = (root.join("units"), root.join("state"));
        fs::create_dir_all(&units).unwrap();
        let (exe, config) = (Path::new("/bin/arsonist"), Path::new("/etc/a.toml"));
        let mut sd = Calls(vec![], None);
        let reconcile =
            |sd: &mut Calls| reconcile_publish(sd, &units, exe, config, &state).unwrap();
        reconcile(&mut sd);
        assert!(sd.0.is_empty(), "no routes, no proxy: {:?}", sd.0);

        let mut routes = Routes::default();
        let target = Target {
            unit: "s:ui".into(),
            address: SocketAddrV4::new([172, 31, 0, 2].into(), 443),
        };
        routes.ports.insert(
            443,
            PortRoutes {
                names: Default::default(),
                default: Some(target),
            },
        );
        routes.save(&routes_dir(&state)).unwrap();
        reconcile(&mut sd);
        let unit = units.join(PUBLISH_UNIT);
        let text = fs::read_to_string(&unit).unwrap();
        assert!(text.contains(&format!(
            "BindReadOnlyPaths={}:",
            routes_dir(&state).display()
        )));
        assert_eq!(
            sd.0,
            [
                "daemon-reload",
                "enable --now --no-block arsonist-publish.service",
                "show -P MainPID arsonist-publish.service"
            ]
        );
        sd.0.clear();
        reconcile(&mut sd);
        assert_eq!(
            sd.0,
            [
                "enable --now --no-block arsonist-publish.service",
                "show -P MainPID arsonist-publish.service"
            ],
            "no restart"
        );

        sd.0.clear();
        Routes::default().save(&routes_dir(&state)).unwrap();
        reconcile(&mut sd);
        assert_eq!(
            sd.0,
            [
                "disable --now --no-block arsonist-publish.service",
                "daemon-reload"
            ]
        );
        assert!(!unit.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_replaced_binary_reloads_the_running_proxy() -> Result<()> {
        struct Commands {
            current: String,
            replaced: String,
            before_reloads: String,
            moved: String,
        }
        fn reconcile() -> Commands {
            let root = temp_dir("publish-reload");
            let (units, state) = (root.join("units"), root.join("state"));
            fs::create_dir_all(&units).expect("the units' directory");
            let mut routes = Routes::default();
            routes.ports.insert(443, PortRoutes::default());
            routes.save(&routes_dir(&state)).expect("the routes");
            let exe = root.join("arsonist");
            fs::write(&exe, "new").expect("the binary");
            let meta = fs::metadata(&exe).expect("its inode");
            let config = Path::new("/etc/a.toml");
            reconcile_publish(&mut Calls(vec![], None), &units, &exe, config, &state)
                .expect("the unit written");
            let on = |binary, reloads, path: &Path| {
                let running = RunningProxy {
                    path: path.into(),
                    binary,
                    reloads,
                };
                let mut sd = Calls(vec![], Some((40, running)));
                reconcile_publish(&mut sd, &units, &exe, config, &state).expect("reconciled");
                sd.0.split_off(1).join("; ")
            };
            Commands {
                current: on((meta.dev(), meta.ino()), true, &exe),
                replaced: on((0, 1), true, &exe),
                before_reloads: on((0, 1), false, &exe),
                moved: on((0, 1), true, Path::new("/old/arsonist")),
            }
        }
        fn check(
            Commands {
                current,
                replaced,
                before_reloads,
                moved,
            }: Commands,
        ) -> Result<()> {
            let show = "show -P MainPID arsonist-publish.service";
            ensure!(current == show, "the binary it runs: {current}");
            let reload = format!("{show}; reload arsonist-publish.service; {show}");
            ensure!(replaced == reload, "replaced at its path: {replaced}");
            let restart = format!("{show}; restart --no-block arsonist-publish.service");
            ensure!(
                before_reloads == restart,
                "from before reloads: {before_reloads}"
            );
            ensure!(moved == restart, "started from another path: {moved}");
            Ok(())
        }
        check(reconcile())
    }
}
