//! Slot-aware helpers and stage/cutover/drain orchestration for
//! `deploy = "overlap"` services in stack operations.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use arsonist_client::remote::OverlapPhase;

use super::{Act, Systemctl, instance_states, on_instances, stop_units};
use crate::config::{Config, valid_pool_name};
use crate::info;
use crate::stack::plan::{self, UnitState, UpPlan};
use crate::stack::units::{UnitFiles, instance, slot_instance, with_dependents};
use crate::stack::{Assignments, Slot, Stack, StacksLock, registration};

pub(super) fn stack_active_slots(
    stack: &Stack,
    assignments: &Assignments,
) -> BTreeMap<String, Slot> {
    let mut out = BTreeMap::new();
    for (name, _, unit) in stack.units() {
        if unit.is_overlap() {
            let slot = assignments
                .active_slot(&stack.name, name)
                .unwrap_or(Slot::A);
            out.insert(name.to_string(), slot);
        }
    }
    out
}

pub(super) fn stack_staging_slots(
    stack: &Stack,
    assignments: &Assignments,
) -> BTreeMap<String, Slot> {
    let mut out = BTreeMap::new();
    for (name, _, unit) in stack.units() {
        if unit.is_overlap()
            && let Some(slot) = assignments.staging_slot(&stack.name, name)
        {
            out.insert(name.to_string(), slot);
        }
    }
    out
}

pub(super) fn active_instance(
    stack: &Stack,
    unit: &str,
    active_slots: &BTreeMap<String, Slot>,
) -> String {
    let slot = stack
        .unit(unit)
        .is_some_and(|(_, u)| u.is_overlap())
        .then(|| active_slots.get(unit).copied().unwrap_or(Slot::A));
    slot_instance(&stack.name, unit, slot)
}

// [spec:ars:req:stack.deploy.slots]
pub(super) fn stack_unit_states(
    sd: &mut dyn Systemctl,
    stack: &Stack,
    units: &[String],
) -> Result<BTreeMap<String, UnitState>> {
    let instances: Vec<String> = units
        .iter()
        .flat_map(|u| {
            if stack.unit(u).is_some_and(|(_, def)| def.is_overlap()) {
                vec![
                    slot_instance(&stack.name, u, Some(Slot::A)),
                    slot_instance(&stack.name, u, Some(Slot::B)),
                ]
            } else {
                vec![instance(&stack.name, u)]
            }
        })
        .collect();
    instance_states(sd, &instances)
}

// [spec:ars:req:stack.deploy.slots]
pub(super) fn start_units_slots(
    sd: &mut dyn Systemctl,
    stack: &Stack,
    units: &[String],
    active_slots: &BTreeMap<String, Slot>,
) -> Result<()> {
    let instances: Vec<String> = units
        .iter()
        .map(|u| active_instance(stack, u, active_slots))
        .collect();
    on_instances(sd, &["start", "--no-block"], &instances)
}

// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:stack.deploy.slots]
pub fn act_on_slots(
    sd: &mut dyn Systemctl,
    stack: &Stack,
    units: &[String],
    active_slots: &BTreeMap<String, Slot>,
    act: Act,
) -> Result<()> {
    let selected = plan::select(stack, units)?;
    match act {
        Act::Start => start_units_slots(sd, stack, &selected, active_slots),
        Act::Stop => stop_units(sd, stack, &with_dependents(stack, &selected)),
        Act::Restart => {
            let all = with_dependents(stack, &selected);
            stop_units(sd, stack, &all)?;
            start_units_slots(sd, stack, &all, active_slots)
        }
    }
}

// [spec:ars:req:stack.cli.ops]
// [spec:ars:req:stack.deploy.slots]
pub fn logs_args_for(
    stack: &str,
    unit: Option<&str>,
    overlap: bool,
    follow: bool,
    since: Option<&str>,
) -> Result<Vec<String>> {
    super::check_stack_name(stack)?;
    let mut args = match unit {
        Some(unit) => {
            ensure!(valid_pool_name(unit), "{unit:?} is not a unit name");
            if overlap {
                vec![
                    "--unit".to_string(),
                    slot_instance(stack, unit, Some(Slot::A)),
                    "--unit".to_string(),
                    slot_instance(stack, unit, Some(Slot::B)),
                    "--output".into(),
                    "with-unit".into(),
                ]
            } else {
                vec!["--unit".to_string(), instance(stack, unit)]
            }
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

/// Stops and disables any leftover inactive or staging slot left behind by an
/// interrupted `stack up`, and clears stale `staging` markers in `addresses.json`.
// [spec:ars:req:stack.deploy.cutover]
pub fn cleanup_inactive_slots(
    sd: &mut dyn Systemctl,
    config: &Config,
    stack: &Stack,
    active_slots: &BTreeMap<String, Slot>,
) -> Result<()> {
    let inactive: Vec<String> = active_slots
        .iter()
        .map(|(u, active)| slot_instance(&stack.name, u, Some(active.other())))
        .collect();
    if !inactive.is_empty() {
        let states = instance_states(sd, &inactive)?;
        let unreported = UnitState::default();
        let to_stop: Vec<String> = inactive
            .iter()
            .filter(|inst| {
                let s = states.get(*inst).unwrap_or(&unreported);
                !matches!(s.active.as_str(), "inactive" | "failed")
            })
            .cloned()
            .collect();
        let failed: Vec<String> = inactive
            .iter()
            .filter(|inst| {
                let s = states.get(*inst).unwrap_or(&unreported);
                s.load != "not-found" && s.active == "failed"
            })
            .cloned()
            .collect();
        let loaded: Vec<String> = inactive
            .iter()
            .filter(|inst| states.get(*inst).unwrap_or(&unreported).load != "not-found")
            .cloned()
            .collect();
        on_instances(sd, &["stop"], &to_stop)?;
        on_instances(sd, &["reset-failed"], &failed)?;
        on_instances(sd, &["disable"], &loaded)?;
    }
    let lock = StacksLock::acquire(&config.state_dir)?;
    let mut assignments = Assignments::load(&lock)?;
    let mut changed = false;
    for unit in active_slots.keys() {
        if let Some(ov) = assignments.overlap_mut(&stack.name, unit)
            && ov.staging.take().is_some()
        {
            changed = true;
        }
    }
    if changed {
        assignments.save(&lock)?;
    }
    Ok(())
}

/// Splits `plan.restart` into in-place restarts and live `overlap` services
/// whose active slot is currently `active` (serving) and should be cut over
/// without downtime.
// [spec:ars:req:stack.deploy.cutover]
pub fn partition_overlap_restarts(
    stack: &Stack,
    plan: &UpPlan,
    states: &BTreeMap<String, UnitState>,
    active_slots: &BTreeMap<String, Slot>,
) -> (Vec<String>, Vec<String>) {
    let mut replace = vec![];
    let mut overlap = vec![];
    for unit in &plan.restart {
        let is_live_overlap = stack.unit(unit).is_some_and(|(_, def)| def.is_overlap())
            && active_slots.get(unit).is_some_and(|slot| {
                states
                    .get(&slot_instance(&stack.name, unit, Some(*slot)))
                    .is_some_and(|s| s.active == "active")
            });
        if is_live_overlap {
            overlap.push(unit.clone());
        } else {
            replace.push(unit.clone());
        }
    }
    (replace, overlap)
}

/// Waits for a staging overlap slot to reach systemd `active` (which `Type=notify`
/// reaches only after its `ready` check passes), returning `Err` if it fails or stops.
// [spec:ars:req:stack.deploy.cutover]
fn wait_for_slot_ready(
    sd: &mut dyn Systemctl,
    stack: &str,
    unit: &str,
    slot: Slot,
    poll: Duration,
) -> Result<()> {
    let inst = slot_instance(stack, unit, Some(slot));
    let label = format!("{stack}:{unit}:{}", slot.as_str());
    let mut reported = false;
    loop {
        let states = instance_states(sd, std::slice::from_ref(&inst))?;
        let state = states.get(&inst).cloned().unwrap_or_default();
        if state.queued {
            if !reported {
                info!("stack {stack}: waiting for staging slot {label}");
                reported = true;
            }
        } else if state.active == "active" {
            return Ok(());
        } else if state.active == "failed" {
            bail!(
                "staging slot {label} failed ({}); `arsonist stack logs {stack} {unit}` shows why",
                state.result
            );
        } else if state.sub.starts_with("auto-restart") {
            bail!(
                "staging slot {label} exited ({}) and waits to restart; `arsonist stack logs {stack} {unit}` shows why",
                state.result
            );
        } else if state.active == "inactive" {
            bail!(
                "staging slot {label} is {} with no start queued",
                state.describe()
            );
        } else if !reported {
            info!("stack {stack}: waiting for staging slot {label}");
            reported = true;
        }
        std::thread::sleep(poll);
    }
}

/// Restores `unit`'s prior definition in `stack.json` and clears `staging` on
/// a failed overlap deploy so the live active slot remains registered.
#[allow(clippy::too_many_arguments)]
fn rollback_staging(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    exe: &Path,
    config_file: &Path,
    config: &Config,
    stack: &Stack,
    previous: Option<&Stack>,
    unit: &str,
    new_slot: Slot,
    active_slots: &BTreeMap<String, Slot>,
    apply_firewall: &mut dyn FnMut(&StacksLock, &Config) -> Result<()>,
    reconcile: &mut dyn FnMut(&mut dyn Systemctl) -> Result<()>,
) -> Result<()> {
    let new_inst = slot_instance(&stack.name, unit, Some(new_slot));
    let _ = on_instances(sd, &["stop"], std::slice::from_ref(&new_inst));
    let _ = on_instances(sd, &["reset-failed"], std::slice::from_ref(&new_inst));
    let _ = on_instances(sd, &["disable"], std::slice::from_ref(&new_inst));

    let lock = StacksLock::acquire(&config.state_dir)?;
    let mut assignments = Assignments::load(&lock)?;
    if let Some(ov) = assignments.overlap_mut(&stack.name, unit) {
        ov.staging = None;
    }
    assignments.save(&lock)?;

    let mut restored = registration::load(&lock, &stack.name)?.unwrap_or_else(|| stack.clone());
    if let Some(prev_def) = previous.and_then(|p| p.services.get(unit)) {
        restored.services.insert(unit.to_string(), prev_def.clone());
        registration::save(&lock, &restored)?;
    }
    apply_firewall(&lock, config)?;
    drop(lock);
    files.write_for(exe, config_file, &restored, active_slots)?;
    sd.run(&["daemon-reload"])?;
    reconcile(sd)?;
    Ok(())
}

/// Stages, cuts over, and drains each live `overlap` service whose definition
/// changed. On any staging failure, rolls back that unit and leaves its active
/// slot untouched.
// [spec:ars:req:stack.deploy.cutover]
#[allow(clippy::too_many_arguments)]
pub fn run_overlap_cutovers(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    exe: &Path,
    config_file: &Path,
    config: &Config,
    stack: &Stack,
    previous: Option<&Stack>,
    overlap_units: &[String],
    active_slots: &mut BTreeMap<String, Slot>,
    poll: Duration,
    apply_firewall: &mut dyn FnMut(&StacksLock, &Config) -> Result<()>,
    reconcile: &mut dyn FnMut(&mut dyn Systemctl) -> Result<()>,
) -> Result<()> {
    let mut noop = |_: &str, _: Slot, _: OverlapPhase, _: Option<&str>| {};
    run_overlap_cutovers_observed(
        sd,
        files,
        exe,
        config_file,
        config,
        stack,
        previous,
        overlap_units,
        active_slots,
        poll,
        apply_firewall,
        reconcile,
        &mut noop,
    )
}

/// Callback invoked as each `deploy = "overlap"` unit advances through phases.
pub type OverlapObserver<'a> = &'a mut dyn FnMut(&str, Slot, OverlapPhase, Option<&str>);

/// Same as [`run_overlap_cutovers`], emitting structured [`OverlapPhase`]
/// transitions (`Booting`, `Ready`, `Cutover`, `Draining`, `Complete`,
/// `Failed`) as each unit progresses.
// [spec:ars:req:stack.deploy.cutover]
// [spec:ars:req:remote.stacks]
#[allow(clippy::too_many_arguments)]
pub fn run_overlap_cutovers_observed(
    sd: &mut dyn Systemctl,
    files: &UnitFiles,
    exe: &Path,
    config_file: &Path,
    config: &Config,
    stack: &Stack,
    previous: Option<&Stack>,
    overlap_units: &[String],
    active_slots: &mut BTreeMap<String, Slot>,
    poll: Duration,
    apply_firewall: &mut dyn FnMut(&StacksLock, &Config) -> Result<()>,
    reconcile: &mut dyn FnMut(&mut dyn Systemctl) -> Result<()>,
    on_phase: OverlapObserver<'_>,
) -> Result<()> {
    for unit in overlap_units {
        let old_slot = active_slots.get(unit).copied().unwrap_or(Slot::A);
        let new_slot = old_slot.other();
        let old_inst = slot_instance(&stack.name, unit, Some(old_slot));
        let new_inst = slot_instance(&stack.name, unit, Some(new_slot));
        info!(
            "stack {}: staging {unit}:{} while {unit}:{} serves",
            stack.name,
            new_slot.as_str(),
            old_slot.as_str()
        );
        on_phase(unit, new_slot, OverlapPhase::Booting, None);

        {
            let lock = StacksLock::acquire(&config.state_dir)?;
            let mut assignments = Assignments::load(&lock)?;
            if let Some(ov) = assignments.overlap_mut(&stack.name, unit) {
                ov.staging = Some(new_slot);
            }
            assignments.save(&lock)?;
            apply_firewall(&lock, config)?;
        }

        if let Err(e) = on_instances(
            sd,
            &["start", "--no-block"],
            std::slice::from_ref(&new_inst),
        )
        .and_then(|()| wait_for_slot_ready(sd, &stack.name, unit, new_slot, poll))
        {
            let detail = format!("{e:#}");
            on_phase(unit, new_slot, OverlapPhase::Failed, Some(&detail));
            let _ = rollback_staging(
                sd,
                files,
                exe,
                config_file,
                config,
                stack,
                previous,
                unit,
                new_slot,
                active_slots,
                apply_firewall,
                reconcile,
            );
            return Err(e);
        }
        on_phase(unit, new_slot, OverlapPhase::Ready, None);

        info!(
            "stack {}: cutting {unit} over from {} to {}",
            stack.name,
            old_slot.as_str(),
            new_slot.as_str()
        );
        on_phase(unit, new_slot, OverlapPhase::Cutover, None);
        {
            let lock = StacksLock::acquire(&config.state_dir)?;
            let mut assignments = Assignments::load(&lock)?;
            if let Some(ov) = assignments.overlap_mut(&stack.name, unit) {
                ov.active = new_slot;
                ov.staging = None;
            }
            assignments.save(&lock)?;
            apply_firewall(&lock, config)?;
        }
        active_slots.insert(unit.clone(), new_slot);
        reconcile(sd)?;
        files.write_for(exe, config_file, stack, active_slots)?;
        sd.run(&["daemon-reload"])?;
        on_instances(sd, &["enable"], std::slice::from_ref(&new_inst))?;
        on_instances(sd, &["disable"], std::slice::from_ref(&old_inst))?;

        info!(
            "stack {}: draining and stopping {unit}:{}",
            stack.name,
            old_slot.as_str()
        );
        on_phase(unit, old_slot, OverlapPhase::Draining, None);
        on_instances(sd, &["stop"], std::slice::from_ref(&old_inst))?;
        on_phase(unit, new_slot, OverlapPhase::Complete, None);
    }
    Ok(())
}
