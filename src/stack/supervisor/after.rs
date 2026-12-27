//! The `after` gate: a unit boots only once every service in its `after`
//! list is running and ready and every job in it has completed
//! successfully, as systemd reports them at the time.
//!
//! The drop-in's ordering does not hold a dependent back by itself. A
//! service in `after` is only wanted, and when its start job fails systemd
//! goes on to run the dependent's start job, which is this supervisor; a
//! start with `--job-mode=ignore-dependencies` skips the ordering
//! altogether. So the supervisor checks the units itself before it boots.

use std::collections::BTreeMap;

use anyhow::{Context, Result};

use crate::stack::ops::{Systemctl, instance_states};
use crate::stack::plan::UnitState;
use crate::stack::units::{instance, slot_instance};
use crate::stack::{Slot, Stack, Unit, UnitKind};

/// A unit of an `after` list that is not ready or complete yet, with the
/// state systemd reports for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Blocker {
    pub name: String,
    pub kind: UnitKind,
    pub state: String,
}

/// Whether a unit lets the units that list it in `after` boot. A notify
/// service is active and running only once its supervisor has sent
/// `READY=1`, and a oneshot job that stays active after it exits is active
/// and exited only after it exited successfully.
// [spec:ars:req:stack.after-gate]
fn satisfied(kind: UnitKind, state: &UnitState) -> bool {
    state.active == "active"
        && match kind {
            UnitKind::Service => state.sub == "running",
            UnitKind::Job => state.sub == "exited" && state.result == "success",
        }
}

fn after_units(stack: &Stack, unit: &Unit) -> Result<Vec<(String, UnitKind, bool)>> {
    unit.after
        .iter()
        .map(|name| {
            let (kind, def) = stack.unit(name).with_context(|| {
                format!("stack {} has no unit {name} to start after", stack.name)
            })?;
            Ok((name.clone(), kind, def.is_overlap()))
        })
        .collect()
}

/// The units of `after` not yet ready or complete, in list order, given
/// systemd's view keyed by instance name. A unit systemd does not report
/// is not running.
// [spec:ars:req:stack.after-gate]
// [spec:ars:req:stack.deploy.slots]
fn blockers(
    stack: &str,
    after: &[(String, UnitKind, bool)],
    states: &BTreeMap<String, UnitState>,
) -> Vec<Blocker> {
    after
        .iter()
        .filter_map(|(name, kind, overlap)| {
            if *overlap {
                let a = states
                    .get(&slot_instance(stack, name, Some(Slot::A)))
                    .cloned()
                    .unwrap_or_default();
                let b = states
                    .get(&slot_instance(stack, name, Some(Slot::B)))
                    .cloned()
                    .unwrap_or_default();
                if satisfied(*kind, &a) || satisfied(*kind, &b) {
                    return None;
                }
                let state = if a.load == "loaded" { a } else { b };
                return Some(Blocker {
                    name: name.clone(),
                    kind: *kind,
                    state: state.describe(),
                });
            }
            let state = states
                .get(&instance(stack, name))
                .cloned()
                .unwrap_or_default();
            (!satisfied(*kind, &state)).then(|| Blocker {
                name: name.clone(),
                kind: *kind,
                state: state.describe(),
            })
        })
        .collect()
}

/// What holds `unit` back from booting: the units of its `after` list
/// that are not ready or complete. An empty list asks systemd nothing.
// [spec:ars:req:stack.after-gate]
pub(super) fn blocking(sd: &mut dyn Systemctl, stack: &Stack, unit: &Unit) -> Result<Vec<Blocker>> {
    let after = after_units(stack, unit)?;
    if after.is_empty() {
        return Ok(vec![]);
    }
    let mut instances = Vec::new();
    for (name, _, overlap) in &after {
        if *overlap {
            instances.push(slot_instance(&stack.name, name, Some(Slot::A)));
            instances.push(slot_instance(&stack.name, name, Some(Slot::B)));
        } else {
            instances.push(instance(&stack.name, name));
        }
    }
    let states = instance_states(sd, &instances)?;
    Ok(blockers(&stack.name, &after, &states))
}

/// The journal's account of a wait, such as `acc:fdb to be ready
/// (activating/start)`.
pub(super) fn describe(stack: &str, blocking: &[Blocker]) -> String {
    blocking
        .iter()
        .map(|b| {
            let what = match b.kind {
                UnitKind::Service => "be ready",
                UnitKind::Job => "complete",
            };
            format!("{stack}:{} to {what} ({})", b.name, b.state)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::Path;

    use super::*;
    use crate::stack::testing::cicada;

    fn stack() -> Stack {
        Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
    }

    fn state(active: &str, sub: &str, result: &str) -> UnitState {
        UnitState {
            load: "loaded".into(),
            active: active.into(),
            sub: sub.into(),
            result: result.into(),
            queued: false,
        }
    }

    fn show(units: &[(&str, &str, &str, &str)]) -> String {
        units
            .iter()
            .map(|(unit, active, sub, result)| {
                format!(
                    "Id={}\nLoadState=loaded\nActiveState={active}\nSubState={sub}\nResult={result}\nJob=\n",
                    instance("cicada", unit)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        shows: VecDeque<String>,
    }

    impl Systemctl for Fake {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            self.calls.push(args.join(" "));
            Ok(self.shows.pop_front().unwrap_or_default())
        }
    }

    // [spec:ars:req:stack.after-gate/test]
    #[test]
    fn a_service_must_be_running_and_ready() {
        let service = UnitKind::Service;
        assert!(satisfied(service, &state("active", "running", "success")));
        for not_ready in [
            state("activating", "start", "success"),
            state("activating", "auto-restart", "exit-code"),
            state("failed", "failed", "exit-code"),
            state("inactive", "dead", "success"),
            state("deactivating", "stop-sigterm", "success"),
            state("active", "exited", "success"),
            UnitState::default(),
        ] {
            assert!(!satisfied(service, &not_ready), "{not_ready:?}");
        }
    }

    // [spec:ars:req:stack.after-gate/test]
    #[test]
    fn a_job_must_have_completed_successfully() {
        let job = UnitKind::Job;
        assert!(satisfied(job, &state("active", "exited", "success")));
        for not_done in [
            state("activating", "start", "success"),
            state("failed", "failed", "exit-code"),
            state("active", "exited", "exit-code"),
            state("inactive", "dead", "success"),
            state("active", "running", "success"),
            UnitState::default(),
        ] {
            assert!(!satisfied(job, &not_done), "{not_done:?}");
        }
    }

    // [spec:ars:req:stack.after-gate/test]
    #[test]
    fn every_unit_in_after_holds_the_boot() {
        let stack = stack();
        let server = &stack.services["server"];
        let mut sd = Fake::default();
        sd.shows.push_back(show(&[
            ("fdb", "active", "running", "success"),
            ("garage", "activating", "auto-restart", "exit-code"),
            ("garage-layout", "failed", "failed", "exit-code"),
        ]));
        let held = blocking(&mut sd, &stack, server).unwrap();
        assert_eq!(
            sd.calls,
            [format!(
                "show -p Id,LoadState,ActiveState,SubState,Result,Job {} {} {}",
                instance("cicada", "fdb"),
                instance("cicada", "garage"),
                instance("cicada", "garage-layout"),
            )]
        );
        assert_eq!(
            held,
            [
                Blocker {
                    name: "garage".into(),
                    kind: UnitKind::Service,
                    state: "activating/auto-restart".into(),
                },
                Blocker {
                    name: "garage-layout".into(),
                    kind: UnitKind::Job,
                    state: "failed/failed".into(),
                },
            ]
        );
        assert_eq!(
            describe("cicada", &held),
            "cicada:garage to be ready (activating/auto-restart), \
             cicada:garage-layout to complete (failed/failed)"
        );

        sd.shows.push_back(show(&[
            ("fdb", "active", "running", "success"),
            ("garage", "active", "running", "success"),
            ("garage-layout", "active", "exited", "success"),
        ]));
        assert!(blocking(&mut sd, &stack, server).unwrap().is_empty());

        sd.shows
            .push_back(show(&[("fdb", "active", "running", "success")]));
        let missing = blocking(&mut sd, &stack, server).unwrap();
        let names: Vec<&str> = missing.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(
            names,
            ["garage", "garage-layout"],
            "a unit systemd does not report is not running"
        );
        assert_eq!(missing[0].state, "not-found");
    }

    // [spec:ars:req:stack.after-gate/test]
    #[test]
    fn a_unit_without_after_never_asks_systemd() {
        let stack = stack();
        let mut sd = Fake::default();
        assert!(
            blocking(&mut sd, &stack, &stack.services["fdb"])
                .unwrap()
                .is_empty()
        );
        assert!(sd.calls.is_empty());

        let mut stray = stack.services["ui"].clone();
        stray.after = vec!["nobody".into()];
        let e = blocking(&mut sd, &stack, &stray).unwrap_err();
        assert_eq!(
            e.to_string(),
            "stack cicada has no unit nobody to start after"
        );
    }
}
