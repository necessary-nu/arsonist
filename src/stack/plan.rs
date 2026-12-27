//! What the stack commands decide from systemd's view of a stack's units
//! and their running records, apart from carrying it out: which units
//! `stack up` starts and restarts, whether `stack up --wait` is done, and
//! what `stack ls` and `stack ps` show.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};

use super::address::Slot;
use super::file::{Stack, UnitKind};
use super::member_guest::WaitingLink;
use super::supervisor::{RunningRecord, definition_hash};
use super::units::{instance, slot_instance};

/// The properties [`parse_show`] reads, for `systemctl show -p`.
pub const SHOW_PROPERTIES: &str = "Id,LoadState,ActiveState,SubState,Result,Job";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    pub load: String,
    pub active: String,
    pub sub: String,
    pub result: String,
    /// A start, stop or restart is queued for it.
    pub queued: bool,
}

impl Default for UnitState {
    fn default() -> UnitState {
        UnitState {
            load: "not-found".into(),
            active: "inactive".into(),
            sub: "dead".into(),
            result: "success".into(),
            queued: false,
        }
    }
}

impl UnitState {
    /// Waiting out its restart delay after an exit.
    fn restarting(&self) -> bool {
        self.sub.starts_with("auto-restart")
    }

    fn running(&self) -> bool {
        matches!(self.active.as_str(), "active" | "activating" | "reloading") && !self.restarting()
    }

    pub fn describe(&self) -> String {
        if self.load != "loaded" {
            return self.load.clone();
        }
        format!("{}/{}", self.active, self.sub)
    }
}

/// `systemctl show -p` output for several units, a blank line between
/// units, keyed by each unit's `Id`.
pub fn parse_show(text: &str) -> BTreeMap<String, UnitState> {
    let mut units = BTreeMap::new();
    for block in text.split("\n\n") {
        let mut id = None;
        let mut state = UnitState::default();
        for (key, value) in block.lines().filter_map(|l| l.split_once('=')) {
            let value = value.to_string();
            match key {
                "Id" => id = Some(value),
                "LoadState" => state.load = value,
                "ActiveState" => state.active = value,
                "SubState" => state.sub = value,
                "Result" => state.result = value,
                "Job" => state.queued = !value.is_empty() && value != "0",
                _ => {}
            }
        }
        if let Some(id) = id {
            units.insert(id, state);
        }
    }
    units
}

/// The units of `stack` a command names, all of them when it names none.
pub fn select(stack: &Stack, units: &[String]) -> Result<Vec<String>> {
    if units.is_empty() {
        return Ok(stack.units().map(|(n, _, _)| n.to_string()).collect());
    }
    for unit in units {
        if stack.unit(unit).is_none() {
            bail!("stack {} has no unit {unit}", stack.name);
        }
    }
    Ok(units.to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Restart,
    Leave,
}

/// What `stack up` does to one unit: start it unless it runs, restart a
/// running service whose live record holds another definition, and leave
/// it alone otherwise. A service waiting out its restart delay restarts at
/// once: a start would wait for the delay.
// [spec:ars:req:stack.cli.up]
pub fn decide(kind: UnitKind, state: &UnitState, live: Option<&str>, definition: &str) -> Action {
    if state.restarting() {
        return Action::Restart;
    }
    if !state.running() {
        return Action::Start;
    }
    match live {
        Some(live) if kind == UnitKind::Service && live != definition => Action::Restart,
        _ => Action::Leave,
    }
}

/// Units by what `stack up` does to them, each list in stack order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UpPlan {
    pub start: Vec<String>,
    pub restart: Vec<String>,
    pub leave: Vec<String>,
}

/// Decides each selected unit from its systemd state, keyed by instance
/// name, and the definition its live record holds, keyed by unit name.
// [spec:ars:req:stack.cli.up]
pub fn plan_up(
    stack: &Stack,
    selected: &[String],
    states: &BTreeMap<String, UnitState>,
    live: &BTreeMap<String, String>,
) -> Result<UpPlan> {
    plan_up_slots(stack, selected, &BTreeMap::new(), states, live)
}

// [spec:ars:req:stack.cli.up]
// [spec:ars:req:stack.deploy.slots]
pub fn plan_up_slots(
    stack: &Stack,
    selected: &[String],
    active_slots: &BTreeMap<String, Slot>,
    states: &BTreeMap<String, UnitState>,
    live: &BTreeMap<String, String>,
) -> Result<UpPlan> {
    let selected = select(stack, selected)?;
    let mut plan = UpPlan::default();
    for (name, kind, unit) in stack.units() {
        if !selected.iter().any(|s| s == name) {
            continue;
        }
        let slot = unit
            .is_overlap()
            .then(|| active_slots.get(name).copied().unwrap_or(Slot::A));
        let state = states
            .get(&slot_instance(&stack.name, name, slot))
            .cloned()
            .unwrap_or_default();
        let definition = definition_hash(kind, unit)?;
        let list = match decide(
            kind,
            &state,
            live.get(name).map(String::as_str),
            &definition,
        ) {
            Action::Start => &mut plan.start,
            Action::Restart => &mut plan.restart,
            Action::Leave => &mut plan.leave,
        };
        list.push(name.to_string());
    }
    Ok(plan)
}

/// Units installed in systemd, or listed by the stack's previous
/// registration, that the stack does not list.
// [spec:ars:req:stack.cli.up]
pub fn removed_units(stack: &Stack, installed: &[String], previous: Option<&Stack>) -> Vec<String> {
    let earlier = previous
        .into_iter()
        .flat_map(|s| s.units().map(|(n, _, _)| n.to_string()));
    let mut removed: Vec<String> = installed
        .iter()
        .cloned()
        .chain(earlier)
        .filter(|n| stack.unit(n).is_none())
        .collect();
    removed.sort();
    removed.dedup();
    removed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    Done,
    /// The units not ready yet.
    Waiting(Vec<String>),
    Failed(String),
}

/// Where `stack up --wait` stands. A service is ready once systemd reports
/// it active, which a notify service is only once the supervisor has said
/// so, and a job is done once active, which a oneshot that stays active is
/// only after a successful exit. A unit that failed, exited and waits to
/// restart, or lies inactive with nothing queued has failed the wait.
// [spec:ars:req:stack.cli.up]
pub fn wait_progress(
    stack: &Stack,
    units: &[String],
    states: &BTreeMap<String, UnitState>,
) -> Progress {
    wait_progress_slots(stack, units, &BTreeMap::new(), states)
}

// [spec:ars:req:stack.cli.up]
// [spec:ars:req:stack.deploy.slots]
pub fn wait_progress_slots(
    stack: &Stack,
    units: &[String],
    active_slots: &BTreeMap<String, Slot>,
    states: &BTreeMap<String, UnitState>,
) -> Progress {
    let mut waiting = vec![];
    // Ranked, so that a unit that failed is named before one that never
    // started because it requires that unit.
    let mut failures: Vec<(u8, String)> = vec![];
    for unit in units {
        let slot = stack
            .unit(unit)
            .is_some_and(|(_, u)| u.is_overlap())
            .then(|| active_slots.get(unit).copied().unwrap_or(Slot::A));
        let state = states
            .get(&slot_instance(&stack.name, unit, slot))
            .cloned()
            .unwrap_or_default();
        let name = format!("{}:{unit}", stack.name);
        let (active, result) = (state.active.as_str(), &state.result);
        match active {
            _ if state.queued => waiting.push(name),
            "failed" => failures.push((0, format!("{name} failed ({result})"))),
            _ if state.restarting() => {
                failures.push((1, format!("{name} exited ({result}) and waits to restart")));
            }
            "active" => {}
            "inactive" => failures.push((
                2,
                format!(
                    "{name} is {} with no start queued, as when a unit it requires fails",
                    state.describe()
                ),
            )),
            _ => waiting.push(name),
        }
    }
    if let Some((_, why)) = failures.into_iter().min_by_key(|(rank, _)| *rank) {
        return Progress::Failed(why);
    }
    if waiting.is_empty() {
        Progress::Done
    } else {
        Progress::Waiting(waiting)
    }
}

/// Whether a service is ready or a job has completed, as `stack ps` shows.
// [spec:ars:req:stack.cli.ops]
pub fn readiness(kind: UnitKind, state: &UnitState) -> &'static str {
    match (kind, state.active.as_str()) {
        (UnitKind::Service, "active") => "ready",
        (UnitKind::Job, "active") => "done",
        (UnitKind::Job, "failed") => "failed",
        _ if state.restarting() => "restarting",
        (_, "activating") => "starting",
        _ => "-",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsRow {
    pub unit: String,
    pub kind: &'static str,
    pub state: String,
    pub ready: &'static str,
    pub address: String,
    pub publish: String,
    pub image: String,
    /// The image the running VM boots, when not the pinned one.
    pub running: Option<String>,
    /// Active (and optional staging) slot label for `overlap` services.
    // [spec:ars:req:stack.deploy.slots]
    pub slot: Option<String>,
    /// The link targets an inactive unit waits for before it boots.
    pub waits_for: Vec<WaitingLink>,
}

/// What `stack ps` shows for each unit of `stack`, given each unit's guest
/// address, live record and unresolved link targets keyed by unit name,
/// and its systemd state keyed by instance name. A unit systemd reports
/// active has booted, so it waits for nothing.
// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:network.guest+1]
pub fn ps_rows(
    stack: &Stack,
    addresses: &BTreeMap<String, Ipv4Addr>,
    states: &BTreeMap<String, UnitState>,
    records: &BTreeMap<String, RunningRecord>,
    unresolved: &BTreeMap<String, Vec<WaitingLink>>,
) -> Vec<PsRow> {
    ps_rows_slots(
        stack,
        &BTreeMap::new(),
        &BTreeMap::new(),
        addresses,
        states,
        records,
        unresolved,
    )
}

// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:network.guest+1]
// [spec:ars:req:stack.deploy.slots]
pub fn ps_rows_slots(
    stack: &Stack,
    active_slots: &BTreeMap<String, Slot>,
    staging_slots: &BTreeMap<String, Slot>,
    addresses: &BTreeMap<String, Ipv4Addr>,
    states: &BTreeMap<String, UnitState>,
    records: &BTreeMap<String, RunningRecord>,
    unresolved: &BTreeMap<String, Vec<WaitingLink>>,
) -> Vec<PsRow> {
    let mut rows = vec![];
    for (name, kind, unit) in stack.units() {
        let slot = unit
            .is_overlap()
            .then(|| active_slots.get(name).copied().unwrap_or(Slot::A));
        let state = states
            .get(&slot_instance(&stack.name, name, slot))
            .cloned()
            .unwrap_or_default();
        let publish: Vec<String> = unit.publish().iter().map(|p| p.to_string()).collect();
        let running = records
            .get(name)
            .map(|r| &r.image)
            .filter(|image| **image != unit.image);
        let slot_label = slot.map(|active| match staging_slots.get(name) {
            Some(staging) => format!("slot {} (staging {})", active.as_str(), staging.as_str()),
            None => format!("slot {}", active.as_str()),
        });
        rows.push(PsRow {
            unit: format!("{}:{name}", stack.name),
            kind: match kind {
                UnitKind::Service => "service",
                UnitKind::Job => "job",
            },
            state: state.describe(),
            ready: readiness(kind, &state),
            address: addresses.get(name).map_or("-".into(), |a| a.to_string()),
            publish: if publish.is_empty() {
                "-".into()
            } else {
                publish.join(",")
            },
            image: unit.image.clone(),
            running: running.cloned(),
            slot: slot_label,
            waits_for: match unresolved.get(name) {
                Some(links) if state.active != "active" => links.clone(),
                _ => vec![],
            },
        });
    }
    rows
}

/// `stack ps`'s table, the image last since references run long.
// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:stack.deploy.slots]
pub fn format_ps(rows: &[PsRow]) -> String {
    let width = |f: fn(&PsRow) -> usize, title: &str| {
        rows.iter().map(f).chain([title.len()]).max().unwrap_or(0)
    };
    let unit = width(|r| r.unit.len(), "UNIT");
    let state = width(|r| r.state.len(), "STATE");
    let address = width(|r| r.address.len(), "ADDRESS");
    let publish = width(|r| r.publish.len(), "PUBLISH");
    let line = |cells: [&str; 7]| {
        let [u, k, s, r, a, p, i] = cells;
        format!("{u:<unit$}  {k:<7}  {s:<state$}  {r:<10}  {a:<address$}  {p:<publish$}  {i}")
    };
    let mut out = line([
        "UNIT", "KIND", "STATE", "READY", "ADDRESS", "PUBLISH", "IMAGE",
    ]);
    out.push('\n');
    for row in rows {
        out += &line([
            &row.unit,
            row.kind,
            &row.state,
            row.ready,
            &row.address,
            &row.publish,
            &row.image,
        ]);
        out.push('\n');
        if let Some(slot) = &row.slot {
            out += &format!("{:unit$}  {slot}\n", "");
        }
        if let Some(running) = &row.running {
            out += &format!("{:unit$}  runs {running}\n", "");
        }
        if !row.waits_for.is_empty() {
            let links: Vec<String> = row.waits_for.iter().map(|w| w.to_string()).collect();
            out += &format!("{:unit$}  waits for {}\n", "", links.join(", "));
        }
    }
    out
}

/// Of the stack's units, how many systemd reports active, or "unknown".
fn active(stack: &Stack, states: Option<&BTreeMap<String, UnitState>>) -> String {
    let Some(states) = states else {
        return "unknown".into();
    };
    let up = stack
        .units()
        .filter(|(n, _, u)| {
            if u.is_overlap() {
                [Slot::A, Slot::B].iter().any(|s| {
                    states
                        .get(&slot_instance(&stack.name, n, Some(*s)))
                        .is_some_and(|st| st.active == "active")
                })
            } else {
                states
                    .get(&instance(&stack.name, n))
                    .is_some_and(|s| s.active == "active")
            }
        })
        .count();
    format!("{up}/{}", stack.services.len() + stack.jobs.len())
}

// [spec:ars:req:stack.cli.ops]
pub fn ls_line(stack: &Stack, states: Option<&BTreeMap<String, UnitState>>) -> String {
    let (services, jobs) = (stack.services.len(), stack.jobs.len());
    let active = active(stack, states);
    ls_columns(
        &stack.name,
        &services.to_string(),
        &jobs.to_string(),
        &active,
    )
}

pub fn ls_columns(name: &str, services: &str, jobs: &str, active: &str) -> String {
    format!("{name:<32}  {services:>8}  {jobs:>4}  {active}")
}

pub fn status_line(stack: &Stack, states: Option<&BTreeMap<String, UnitState>>) -> String {
    format!(
        "stack   {}: {} service(s), {} job(s), {} active",
        stack.name,
        stack.services.len(),
        stack.jobs.len(),
        active(stack, states)
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::testing::cicada;

    fn stack() -> Stack {
        Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn state(active: &str, sub: &str) -> UnitState {
        UnitState {
            load: "loaded".into(),
            active: active.into(),
            sub: sub.into(),
            result: "success".into(),
            queued: false,
        }
    }

    fn states(list: &[(&str, UnitState)]) -> BTreeMap<String, UnitState> {
        list.iter()
            .map(|(unit, s)| (instance("cicada", unit), s.clone()))
            .collect()
    }

    fn hash(stack: &Stack, unit: &str) -> String {
        let (kind, definition) = stack.unit(unit).unwrap();
        definition_hash(kind, definition).unwrap()
    }

    #[test]
    fn systemctl_show_parses_per_unit() {
        let text = "Result=success\nId=arsonist-stack@cicada:fdb.service\nLoadState=loaded\n\
            ActiveState=active\nSubState=running\nJob=\n\n\
            Result=exit-code\nId=arsonist-stack@cicada:server.service\nLoadState=loaded\n\
            ActiveState=activating\nSubState=auto-restart\nJob=42\n\n\
            Id=arsonist-stack@cicada:ui.service\nLoadState=not-found\nActiveState=inactive\n\
            SubState=dead\nJob=\n";
        let parsed = parse_show(text);
        assert_eq!(parsed.len(), 3);
        let fdb = &parsed["arsonist-stack@cicada:fdb.service"];
        assert_eq!(fdb, &state("active", "running"));
        let server = &parsed["arsonist-stack@cicada:server.service"];
        assert!(server.queued && server.restarting() && !server.running());
        assert_eq!(server.result, "exit-code");
        let ui = &parsed["arsonist-stack@cicada:ui.service"];
        assert_eq!(ui.describe(), "not-found");
        assert!(parse_show("").is_empty());
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_decides_each_unit_from_state_and_record() {
        let service = UnitKind::Service;
        let new = "sha256:new";
        let running = state("active", "running");
        assert_eq!(decide(service, &running, Some(new), new), Action::Leave);
        assert_eq!(
            decide(service, &running, Some("sha256:old"), new),
            Action::Restart
        );
        assert_eq!(
            decide(service, &running, None, new),
            Action::Leave,
            "no record: it boots the registration it reads"
        );
        let starting = state("activating", "start");
        assert_eq!(decide(service, &starting, Some("x"), new), Action::Restart);
        assert_eq!(decide(service, &starting, None, new), Action::Leave);
        for stopped in [
            state("inactive", "dead"),
            state("failed", "failed"),
            state("deactivating", "stop-sigterm"),
            UnitState::default(),
        ] {
            assert_eq!(decide(service, &stopped, None, new), Action::Start);
            assert_eq!(decide(UnitKind::Job, &stopped, None, new), Action::Start);
        }
        let waiting = state("activating", "auto-restart");
        assert_eq!(decide(service, &waiting, None, new), Action::Restart);
        let done = state("active", "exited");
        assert_eq!(
            decide(UnitKind::Job, &done, Some("sha256:old"), new),
            Action::Leave,
            "only services restart for a new definition"
        );
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_plans_starts_restarts_and_leaves() {
        let stack = stack();
        let observed = states(&[
            ("fdb", state("active", "running")),
            ("garage", state("active", "running")),
            ("server", state("active", "running")),
            ("garage-layout", state("active", "exited")),
        ]);
        let live: BTreeMap<String, String> = [
            ("fdb", hash(&stack, "fdb")),
            ("garage", "sha256:old".to_string()),
            ("server", hash(&stack, "server")),
        ]
        .into_iter()
        .map(|(u, h)| (u.to_string(), h))
        .collect();
        let plan = plan_up(&stack, &[], &observed, &live).unwrap();
        assert_eq!(
            plan,
            UpPlan {
                start: names(&["ui"]),
                restart: names(&["garage"]),
                leave: names(&["fdb", "server", "garage-layout"]),
            }
        );
        let only = plan_up(&stack, &names(&["garage", "fdb"]), &observed, &live).unwrap();
        assert_eq!(only.restart, ["garage"]);
        assert_eq!(only.leave, ["fdb"]);
        assert!(only.start.is_empty());
        let e = plan_up(&stack, &names(&["nobody"]), &observed, &live).unwrap_err();
        assert_eq!(e.to_string(), "stack cicada has no unit nobody");
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_removes_units_the_stack_dropped() {
        let stack = stack();
        let mut previous = stack.clone();
        let old = previous.services["ui"].clone();
        previous.services.insert("old-ui".into(), old);
        let installed = names(&["fdb", "stray", "ui"]);
        assert_eq!(
            removed_units(&stack, &installed, Some(&previous)),
            ["old-ui", "stray"]
        );
        assert!(removed_units(&stack, &[], None).is_empty());
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn waiting_ends_when_services_ready_and_jobs_done() {
        let stack = stack();
        let units = names(&["fdb", "garage-layout"]);
        let progress = |list: &[(&str, UnitState)]| wait_progress(&stack, &units, &states(list));
        assert_eq!(
            progress(&[
                ("fdb", state("activating", "start")),
                ("garage-layout", state("activating", "start")),
            ]),
            Progress::Waiting(names(&["cicada:fdb", "cicada:garage-layout"]))
        );
        assert_eq!(
            progress(&[
                ("fdb", state("active", "running")),
                ("garage-layout", state("active", "exited")),
            ]),
            Progress::Done
        );
        let queued = UnitState {
            queued: true,
            ..state("failed", "failed")
        };
        assert_eq!(
            progress(&[
                ("fdb", queued.clone()),
                ("garage-layout", state("active", "exited"))
            ]),
            Progress::Waiting(names(&["cicada:fdb"])),
            "a failed unit with a start queued is starting again"
        );
        let failed = UnitState {
            result: "exit-code".into(),
            ..state("failed", "failed")
        };
        let Progress::Failed(why) = progress(&[
            ("fdb", state("active", "running")),
            ("garage-layout", failed),
        ]) else {
            panic!("a failed job fails the wait");
        };
        assert_eq!(why, "cicada:garage-layout failed (exit-code)");
        let Progress::Failed(why) = progress(&[("fdb", state("activating", "auto-restart"))])
        else {
            panic!("a service that exits before it is ready fails the wait");
        };
        assert!(why.starts_with("cicada:fdb exited"), "{why}");
        let Progress::Failed(why) = progress(&[
            ("fdb", state("active", "running")),
            ("garage-layout", state("inactive", "dead")),
        ]) else {
            panic!("an inactive unit with nothing queued never starts");
        };
        assert!(why.contains("no start queued"), "{why}");
        let Progress::Failed(why) = wait_progress(
            &stack,
            &names(&["server", "garage-layout"]),
            &states(&[
                ("server", state("inactive", "dead")),
                ("garage-layout", state("failed", "failed")),
            ]),
        ) else {
            panic!("a failed job fails the wait");
        };
        assert!(why.starts_with("cicada:garage-layout failed"), "{why}");
    }

    // [spec:ars:req:stack.cli.ops/test]
    #[test]
    fn ps_shows_state_readiness_address_and_images() {
        let stack = stack();
        let addresses: BTreeMap<String, Ipv4Addr> = [
            ("fdb", Ipv4Addr::new(172, 31, 0, 2)),
            ("server", Ipv4Addr::new(172, 31, 0, 10)),
        ]
        .into_iter()
        .map(|(u, a)| (u.to_string(), a))
        .collect();
        let observed = states(&[
            ("fdb", state("active", "running")),
            ("server", state("activating", "start")),
            ("garage-layout", state("active", "exited")),
        ]);
        let record = |image: &str| RunningRecord {
            image: image.into(),
            kernel: "k".into(),
            definition: "d".into(),
            booted_at_unix: 0,
        };
        let records: BTreeMap<String, RunningRecord> = [
            ("fdb", record(&stack.services["fdb"].image)),
            ("server", record("ghcr.io/divvun/cicada-server@sha256:old")),
        ]
        .into_iter()
        .map(|(u, r)| (u.to_string(), r))
        .collect();
        let rows = ps_rows(&stack, &addresses, &observed, &records, &BTreeMap::new());
        let row = |unit: &str| rows.iter().find(|r| r.unit == unit).unwrap();
        let fdb = row("cicada:fdb");
        assert_eq!(
            (fdb.kind, fdb.state.as_str(), fdb.ready),
            ("service", "active/running", "ready")
        );
        assert_eq!(
            (fdb.address.as_str(), fdb.publish.as_str()),
            ("172.31.0.2", "-")
        );
        assert_eq!(fdb.running, None, "it runs the pinned image");
        let server = row("cicada:server");
        assert_eq!(server.ready, "starting");
        assert_eq!(server.publish, "80/tcp,8433/tcp,4433/udp,4434/udp");
        assert_eq!(
            server.running.as_deref(),
            Some("ghcr.io/divvun/cicada-server@sha256:old")
        );
        let job = row("cicada:garage-layout");
        assert_eq!((job.kind, job.ready), ("job", "done"));
        let ui = row("cicada:ui");
        assert_eq!(
            (ui.state.as_str(), ui.ready, ui.address.as_str()),
            ("not-found", "-", "-")
        );

        let table = format_ps(&rows);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("UNIT ") && lines[0].ends_with("  IMAGE"));
        assert_eq!(lines.len(), 1 + rows.len() + 1, "{table}");
        let runs = lines.iter().position(|l| l.contains(" runs ")).unwrap();
        assert!(lines[runs - 1].starts_with("cicada:server "), "{table}");
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn ps_shows_a_unit_waiting_on_link_targets() {
        use crate::stack::member_guest::Unresolved;
        let stack = stack();
        let waiting = |target: &str| WaitingLink {
            network: "fdb".into(),
            target: target.parse().unwrap(),
            member: target.parse().ok(),
            why: Unresolved::Unknown,
        };
        let unresolved = BTreeMap::from([
            (
                "server".to_string(),
                vec![waiting("fdb-3.arson-3"), waiting("fdb-4.arson-3")],
            ),
            ("fdb".to_string(), vec![waiting("fdb-9.arson-2")]),
        ]);
        let observed = states(&[
            ("fdb", state("active", "running")),
            ("server", state("activating", "start")),
        ]);
        let none = BTreeMap::new();
        let rows = ps_rows(&stack, &none, &observed, &BTreeMap::new(), &unresolved);
        let row = |unit: &str| rows.iter().find(|r| r.unit == unit).unwrap();
        assert_eq!(row("cicada:server").waits_for.len(), 2);
        assert_eq!(row("cicada:fdb").waits_for, [], "it has booted");

        let table = format_ps(&rows);
        let lines: Vec<&str> = table.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.trim_start().starts_with("waits for "))
            .unwrap();
        assert!(lines[at - 1].starts_with("cicada:server "), "{table}");
        assert_eq!(
            lines[at].trim(),
            "waits for fdb-3.arson-3 on network fdb, fdb-4.arson-3 on network fdb"
        );
        assert_eq!(lines.len(), 1 + rows.len() + 1, "{table}");
    }

    // [spec:ars:req:stack.cli.ops/test]
    #[test]
    fn ls_counts_active_units() {
        let stack = stack();
        let observed = states(&[
            ("fdb", state("active", "running")),
            ("garage-layout", state("active", "exited")),
            ("server", state("failed", "failed")),
        ]);
        let line = ls_line(&stack, Some(&observed));
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            ["cicada", "4", "1", "2/5"]
        );
        assert!(ls_line(&stack, None).ends_with("unknown"));
        assert_eq!(
            status_line(&stack, Some(&observed)),
            "stack   cicada: 4 service(s), 1 job(s), 2/5 active"
        );
        let header = ls_columns("NAME", "SERVICES", "JOBS", "ACTIVE");
        assert_eq!(
            header.find("SERVICES").unwrap() + 7,
            line.find('4').unwrap()
        );
    }

    #[test]
    fn readiness_reads_kind_and_state() {
        let service = UnitKind::Service;
        assert_eq!(
            readiness(service, &state("activating", "auto-restart")),
            "restarting"
        );
        assert_eq!(readiness(service, &state("failed", "failed")), "-");
        assert_eq!(
            readiness(UnitKind::Job, &state("failed", "failed")),
            "failed"
        );
        assert_eq!(
            readiness(UnitKind::Job, &state("activating", "start")),
            "starting"
        );
        assert_eq!(readiness(UnitKind::Job, &UnitState::default()), "-");
    }
}
