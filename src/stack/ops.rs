//! Carrying out the stack commands: the registration, addresses and
//! firewall under the stacks lock, the image store, the unit files and
//! systemd.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use super::host::check_networks_unused;
use super::members::joined_subnets;
use super::plan::{self, Progress, UnitState, UpPlan};
use super::supervisor::{RunningRecord, jail_base};
use super::units::{UnitFiles, instance, stop_waves, with_dependents};
use super::{
    Assignments, Stack, StackVolumes, StacksLock, check_grant, check_member_names,
    check_network_grant, check_subnet_unused, network, prune_store, pull_stack, registration,
    unit_address,
};
use crate::backend::Backend;
use crate::cmd::Cmd;
use crate::config::{Config, MAX_POOL_NAME, valid_pool_name};
use crate::systemd::STACK_NETWORK_UNIT;
use crate::{info, warn};

const WAIT_POLL: Duration = Duration::from_secs(1);

/// How the stack commands reach systemd; tests stand in for it.
pub trait Systemctl {
    /// Runs `systemctl ARGS`, returning its standard output.
    fn run(&mut self, args: &[&str]) -> Result<String>;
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

/// Writes the stack's unit files and enables its units and the network
/// unit, so that they start at boot.
// [spec:ars:def:stack.units]
// [spec:ars:req:stack.cli.up]
pub fn install_units(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    exe: &Path,
    config: &Path,
    stack: &Stack,
) -> Result<()> {
    files.write(exe, config, stack)?;
    sd.run(&["daemon-reload"])?;
    on_units(
        sd,
        &["enable", STACK_NETWORK_UNIT],
        &stack.name,
        &unit_names(stack),
    )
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
    let failed: Vec<String> = units
        .iter()
        .filter(|u| {
            states
                .get(&instance(stack, u))
                .is_some_and(|s| s.active == "failed")
        })
        .cloned()
        .collect();
    on_units(sd, &["reset-failed"], stack, &failed)?;
    on_units(sd, &["disable"], stack, units)?;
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
    assignments.register_members(stack, &config.network_blocks())?;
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
        stop_units(sd, previous.as_ref().unwrap_or(&stack), &removed)?;
        uninstall_units(sd, &files, &stack.name, &removed)?;
    }
    pull_stack(&config, &stack)?;
    prune(&config, &StacksLock::acquire(&config.state_dir)?)?;
    let exe = std::env::current_exe()?;
    let config_file = fs::canonicalize(&config.path)?;
    install_units(sd, &files, &exe, &config_file, &stack)?;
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
    let (sd, files) = (&mut HostSystemctl, UnitFiles::host());
    let (stack, units) = registered_or_installed(&config, &files, name)?;
    stop_units(sd, &stack, &units)?;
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
    uninstall_units(sd, &files, name, &units)?;
    forget(&lock, &config, name)?;
    network::apply(&lock, &config)?;
    prune(&config, &lock)?;
    if volumes {
        remove_volumes(&config, name)?;
    }
    remove_if_empty(&lock.dir().join(name))?;
    info!("stack {name}: down");
    Ok(())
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
    let mut rows = vec![];
    for stack in &stacks {
        let mut addresses = BTreeMap::new();
        for unit in unit_names(stack) {
            if let Some(block) = assignments.block(&stack.name, &unit) {
                addresses.insert(unit, unit_address(host, block)?.link.guest_ip);
            }
        }
        let records = live_records(&lock, stack)?;
        let states = unit_states(&mut HostSystemctl, &stack.name, &unit_names(stack))?;
        rows.extend(plan::ps_rows(stack, &addresses, &states, &records));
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
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::stack::testing::{cicada, temp_dir};

    /// Records each call and answers `show` from a queue.
    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        shows: VecDeque<String>,
    }

    impl Systemctl for Fake {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            let call = args
                .join(" ")
                .replace("arsonist-stack@cicada:", "@")
                .replace(".service", "");
            self.calls.push(call);
            Ok(match args[0] {
                "show" => self.shows.pop_front().unwrap_or_default(),
                _ => String::new(),
            })
        }
    }

    fn stack() -> Stack {
        Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn show(units: &[(&str, &str, &str)]) -> String {
        units
            .iter()
            .map(|(unit, active, sub)| {
                format!(
                    "Id={}\nLoadState=loaded\nActiveState={active}\nSubState={sub}\nResult=success\nJob=\n",
                    instance("cicada", unit)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_stops_restarts_in_order_then_starts() {
        let mut sd = Fake::default();
        let plan = UpPlan {
            start: names(&["ui"]),
            restart: names(&["fdb", "server"]),
            leave: names(&["garage"]),
        };
        execute_up(&mut sd, &stack(), &plan).unwrap();
        assert_eq!(
            sd.calls,
            [
                "stop @server",
                "stop @fdb",
                "start --no-block @ui @fdb @server"
            ]
        );
        let mut idle = Fake::default();
        execute_up(&mut idle, &stack(), &UpPlan::default()).unwrap();
        assert!(idle.calls.is_empty());
    }

    // [spec:ars:req:stack.cli.ops/test]
    #[test]
    fn start_stop_restart_go_through_systemd() {
        let stack = stack();
        let run = |units: &[&str], act: Act| {
            let mut sd = Fake::default();
            act_on(&mut sd, &stack, &names(units), act).unwrap();
            sd.calls
        };
        assert_eq!(
            run(&[], Act::Start),
            ["start --no-block @fdb @garage @server @ui @garage-layout"]
        );
        assert_eq!(
            run(&[], Act::Stop),
            [
                "stop @ui",
                "stop @server",
                "stop @fdb @garage-layout",
                "stop @garage"
            ]
        );
        assert_eq!(
            run(&["garage-layout"], Act::Restart),
            [
                "stop @server",
                "stop @garage-layout",
                "start --no-block @server @garage-layout"
            ]
        );
        assert_eq!(run(&["ui"], Act::Stop), ["stop @ui"]);
        assert!(act_on(&mut Fake::default(), &stack, &names(&["x"]), Act::Start).is_err());
    }

    // [spec:ars:def:stack.units/test]
    // [spec:ars:req:stack.cli.up/test]
    // [spec:ars:req:stack.cli.down/test]
    #[test]
    fn units_install_enabled_and_uninstall() {
        let root = temp_dir("ops-units");
        let files = UnitFiles {
            dir: root.join("system"),
            wants: root.join("system/multi-user.target.wants"),
        };
        fs::create_dir_all(&files.wants).unwrap();
        let stack = stack();
        let mut sd = Fake::default();
        let exe = Path::new("/usr/local/bin/arsonist");
        install_units(&mut sd, &files, exe, Path::new("/etc/a.toml"), &stack).unwrap();
        assert_eq!(
            sd.calls,
            [
                "daemon-reload",
                "enable arsonist-stack-network @fdb @garage @server @ui @garage-layout"
            ]
        );
        assert_eq!(files.installed("cicada").unwrap().len(), 5);

        let mut sd = Fake::default();
        sd.shows.push_back(show(&[
            ("fdb", "inactive", "dead"),
            ("ui", "failed", "failed"),
        ]));
        uninstall_units(&mut sd, &files, "cicada", &names(&["fdb", "ui"])).unwrap();
        assert_eq!(
            sd.calls,
            [
                "show -p Id,LoadState,ActiveState,SubState,Result,Job @fdb @ui",
                "reset-failed @ui",
                "disable @fdb @ui",
                "daemon-reload"
            ]
        );
        assert_eq!(
            files.installed("cicada").unwrap(),
            ["garage", "garage-layout", "server"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_wait_polls_until_ready_or_failed() {
        let stack = stack();
        let units = names(&["fdb", "garage-layout"]);
        let mut sd = Fake::default();
        sd.shows.extend([
            show(&[
                ("fdb", "activating", "start"),
                ("garage-layout", "inactive", "dead"),
            ])
            .replace("Job=\n", "Job=7\n"),
            show(&[
                ("fdb", "active", "running"),
                ("garage-layout", "activating", "start"),
            ]),
            show(&[
                ("fdb", "active", "running"),
                ("garage-layout", "active", "exited"),
            ]),
        ]);
        wait_until_up(&mut sd, &stack, &units, Duration::ZERO).unwrap();
        assert_eq!(sd.calls.len(), 3);

        let mut sd = Fake::default();
        sd.shows.extend([
            show(&[
                ("fdb", "activating", "start"),
                ("garage-layout", "activating", "start"),
            ]),
            show(&[
                ("fdb", "activating", "auto-restart"),
                ("garage-layout", "active", "exited"),
            ]),
        ]);
        let e = wait_until_up(&mut sd, &stack, &units, Duration::ZERO).unwrap_err();
        assert!(e.to_string().contains("cicada:fdb exited"), "{e}");
        assert!(e.to_string().contains("stack logs cicada"), "{e}");
    }

    // [spec:ars:req:stack.cli.ops/test]
    #[test]
    fn logs_read_one_unit_or_the_whole_stack() {
        assert_eq!(
            logs_args("cicada", Some("server"), true, Some("-1h")).unwrap(),
            [
                "--unit",
                "arsonist-stack@cicada:server.service",
                "--follow",
                "--since",
                "-1h"
            ]
        );
        assert_eq!(
            logs_args("cicada", None, false, None).unwrap(),
            [
                "--unit",
                "arsonist-stack@cicada:*.service",
                "--output",
                "with-unit"
            ]
        );
        assert!(logs_args("cicada", Some("*"), false, None).is_err());
        assert!(logs_args("../x", None, false, None).is_err());
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn a_failed_up_restores_the_registration() {
        let state = temp_dir("ops-restore");
        let lock = StacksLock::acquire(&state).unwrap();
        let stack = stack();
        let subnet = "172.31.0.0/24".parse().unwrap();
        let mut before = Assignments::default();
        before.register(&stack, subnet).unwrap();
        let mut edited = stack.clone();
        edited.services["ui"]
            .env
            .insert("LOG".into(), "debug".into());
        let mut after = before.clone();
        after.register(&edited, subnet).unwrap();
        registration::save(&lock, &edited).unwrap();
        after.save(&lock).unwrap();

        restore(&lock, "cicada", Some(&stack), &before).unwrap();
        assert_eq!(registration::load(&lock, "cicada").unwrap(), Some(stack));
        assert_eq!(Assignments::load(&lock).unwrap(), before);
        restore(&lock, "cicada", None, &Assignments::default()).unwrap();
        assert_eq!(registration::load(&lock, "cicada").unwrap(), None);
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:stack.cli.down/test]
    #[test]
    fn forgetting_a_stack_keeps_its_volumes() {
        let state = temp_dir("ops-forget");
        let config = Config::parse(
            &format!(
                "state_dir = \"{}\"\n[stacks]\nkernel = \"k@{}\"\n",
                state.display(),
                crate::stack::testing::DIGEST
            ),
            Path::new("c.toml"),
            16,
        )
        .unwrap();
        let lock = StacksLock::acquire(&state).unwrap();
        let stack = stack();
        let mut other = stack.clone();
        other.name = "other".into();
        other.services["fdb"].address = None;
        let mut assignments = Assignments::default();
        for s in [&stack, &other] {
            registration::save(&lock, s).unwrap();
            assignments
                .register(s, config.stacks().unwrap().subnet)
                .unwrap();
        }
        assignments.save(&lock).unwrap();
        let dir = lock.dir().join("cicada");
        for sub in ["units/server", "jail/firecracker", "volumes"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        fs::write(dir.join("volumes/fdb-data.img"), "").unwrap();

        forget(&lock, &config, "cicada").unwrap();
        assert_eq!(registration::list(&lock).unwrap(), ["other"]);
        let assignments = Assignments::load(&lock).unwrap();
        assert!(assignments.stack("cicada").is_none());
        assert!(assignments.stack("other").is_some());
        assert!(!dir.join("units").exists() && !dir.join("jail").exists());
        assert!(dir.join("volumes/fdb-data.img").exists());
        remove_if_empty(&dir).unwrap();
        assert!(dir.exists(), "it still holds the volumes");
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }
}
