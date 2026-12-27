//! Slot-aware helpers for `deploy = "overlap"` services in stack operations.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};

use super::{Act, Systemctl, instance_states, on_instances, stop_units};
use crate::config::valid_pool_name;
use crate::stack::plan::{self, UnitState};
use crate::stack::units::{instance, slot_instance, with_dependents};
use crate::stack::{Assignments, Slot, Stack};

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
