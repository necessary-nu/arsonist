//! The systemd units that run a stack's units: one instance of the
//! `arsonist-stack@.service` template per unit, named
//! `arsonist-stack@<stack>:<unit>.service`, with a drop-in beside it that
//! `stack up` writes from the registration, and the order a stack's units
//! stop in.
//!
//! Stack and unit names are lowercase letters, digits and hyphens, all
//! valid in a unit name as they stand, and the template passes the
//! instance on with `%i`, which systemd leaves escaped. (`%I` would turn
//! each hyphen into a slash.)
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use arsonist_config::valid_pool_name;

use super::address::Slot;
use super::file::{Stack, UnitKind};
use super::supervisor::DEFAULT_STOP_TIMEOUT_SECS;
use crate::systemd;
use crate::systemd::STACK_NETWORK_UNIT;

pub const TEMPLATE_UNIT: &str = "arsonist-stack@.service";
const INSTANCE_PREFIX: &str = "arsonist-stack@";
const SERVICE_SUFFIX: &str = ".service";
const DROP_IN_SUFFIX: &str = ".d";
const DROP_IN_FILE: &str = "stack.conf";
/// How long after the supervisor forces a VM off systemd waits before its
/// own SIGKILL, so the supervisor can still dispose of the VM.
const STOP_GRACE_SECS: u64 = 30;

// [spec:ars:def:stack.units]
pub fn instance(stack: &str, unit: &str) -> String {
    format!("{INSTANCE_PREFIX}{stack}:{unit}{SERVICE_SUFFIX}")
}

/// Systemd instance name for a unit, including `:a` or `:b` for overlap slots.
// [spec:ars:req:stack.deploy.slots]
pub fn slot_instance(stack: &str, unit: &str, slot: Option<Slot>) -> String {
    match slot {
        None => instance(stack, unit),
        Some(slot) => format!(
            "{INSTANCE_PREFIX}{stack}:{unit}:{}{SERVICE_SUFFIX}",
            slot.as_str()
        ),
    }
}

/// All systemd instance names a unit may ever use (unslotted, `:a`, `:b`).
// [spec:ars:req:stack.deploy.slots]
pub fn all_slot_instances(stack: &str, unit: &str) -> [String; 3] {
    [
        instance(stack, unit),
        slot_instance(stack, unit, Some(Slot::A)),
        slot_instance(stack, unit, Some(Slot::B)),
    ]
}

/// The stack, unit and optional overlap slot of an instance's unit name or
/// drop-in directory.
// [spec:ars:req:stack.deploy.slots]
pub fn parse_instance_slot(name: &str) -> Option<(&str, &str, Option<Slot>)> {
    let name = name.strip_suffix(DROP_IN_SUFFIX).unwrap_or(name);
    let target = name
        .strip_prefix(INSTANCE_PREFIX)?
        .strip_suffix(SERVICE_SUFFIX)?;
    let (stack, rest) = target.split_once(':')?;
    if !valid_pool_name(stack) {
        return None;
    }
    match rest.split_once(':') {
        None if valid_pool_name(rest) => Some((stack, rest, None)),
        Some((unit, slot_str)) if valid_pool_name(unit) => {
            Some((stack, unit, Some(Slot::parse(slot_str)?)))
        }
        _ => None,
    }
}

/// The stack and unit of an instance's unit name or drop-in directory.
pub fn parse_instance(name: &str) -> Option<(&str, &str)> {
    let (stack, unit, _) = parse_instance_slot(name)?;
    Some((stack, unit))
}

// [spec:ars:def:stack.units]
pub fn render_template(exe: &Path, config: &Path) -> (&'static str, String) {
    (
        TEMPLATE_UNIT,
        format!(
            "# Written by `arsonist stack up`.

[Unit]
Description=arsonist: stack unit %i
Requires={STACK_NETWORK_UNIT}
After={STACK_NETWORK_UNIT}

[Service]
Type=notify
NotifyAccess=main
ExecStart={} --config {} stack run %i
Restart=always
RestartSec=5
RestartSteps=6
RestartMaxDelaySec=300
# SIGTERM to the supervisor alone: it asks the guest to stop, and forces
# the VM off at the unit's stop timeout.
KillMode=mixed
# The supervisor bounds readiness itself, and may first wait for images.
TimeoutStartSec=infinity
# A graceful stop. Forced off (137) and not ready in time (69) are failures.
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target
",
            exe.display(),
            config.display()
        ),
    )
}

/// The seconds systemd gives a unit to stop: its own stop timeout, after
/// which the supervisor forces the VM off, and time to dispose of it.
// [spec:ars:def:stack.units]
pub fn stop_timeout_secs(stack: &Stack, unit: &str) -> u64 {
    let own = stack.unit(unit).and_then(|(_, u)| u.stop_timeout_secs);
    own.unwrap_or(DEFAULT_STOP_TIMEOUT_SECS) + STOP_GRACE_SECS
}

/// A unit's drop-in: its kind, its stop timeout, and the units it starts
/// after. A service in `after` is wanted, so that a dependent keeps running
/// while it restarts; a job is required, so that a dependent starts only
/// once it has succeeded. Services are `Type=notify` and ready only once
/// the supervisor says so, so ordering after one waits for readiness.
// [spec:ars:def:stack.units]
pub fn render_drop_in(stack: &Stack, unit: &str) -> Result<String> {
    render_drop_in_for(stack, unit, &BTreeMap::new())
}

// [spec:ars:def:stack.units]
// [spec:ars:req:stack.deploy.slots]
pub fn render_drop_in_for(
    stack: &Stack,
    unit: &str,
    active_slots: &BTreeMap<String, Slot>,
) -> Result<String> {
    let (kind, definition) = stack
        .unit(unit)
        .with_context(|| format!("stack {} has no unit {unit}", stack.name))?;
    let (mut wants, mut requires, mut after) = (vec![], vec![], vec![]);
    for dependency in &definition.after {
        let (dependency_kind, dep_unit) = stack
            .unit(dependency)
            .with_context(|| format!("{}:{unit} starts after no unit", stack.name))?;
        let dep_slot = dep_unit
            .is_overlap()
            .then(|| active_slots.get(dependency).copied().unwrap_or(Slot::A));
        let name = slot_instance(&stack.name, dependency, dep_slot);
        match dependency_kind {
            UnitKind::Service => wants.push(name.clone()),
            UnitKind::Job => requires.push(name.clone()),
        }
        after.push(name);
    }
    let mut text = format!(
        "# Written by `arsonist stack up` from the registration of stack {}.\n",
        stack.name
    );
    if !after.is_empty() {
        text.push_str("\n[Unit]\n");
        for (key, names) in [("Wants", wants), ("Requires", requires), ("After", after)] {
            if !names.is_empty() {
                writeln!(text, "{key}={}", names.join(" "))?;
            }
        }
    }
    text.push_str("\n[Service]\n");
    if kind == UnitKind::Job {
        text.push_str("Type=oneshot\nRemainAfterExit=yes\nRestart=no\n");
    }
    writeln!(text, "TimeoutStopSec={}", stop_timeout_secs(stack, unit))?;
    Ok(text)
}

/// `names` once each, those the stack lists first and in its order.
fn in_stack_order<'a>(stack: &'a Stack, names: &'a [String]) -> Vec<&'a str> {
    let listed = stack.units().map(|(n, _, _)| n);
    let unlisted = names.iter().map(String::as_str);
    let mut seen = BTreeSet::new();
    listed
        .filter(|n| names.iter().any(|m| m == n))
        .chain(unlisted)
        .filter(|n| seen.insert(*n))
        .collect()
}

/// `units` and every unit that requires one of them, however indirectly.
/// A unit requires each job in its `after` list, and systemd stops or
/// restarts it whenever that job is.
// [spec:ars:def:stack.units]
pub fn with_dependents(stack: &Stack, units: &[String]) -> Vec<String> {
    let mut set: BTreeSet<&str> = units.iter().map(String::as_str).collect();
    loop {
        let requires = |after: &String| {
            set.contains(after.as_str()) && matches!(stack.unit(after), Some((UnitKind::Job, _)))
        };
        let more: Vec<&str> = stack
            .units()
            .filter(|(name, _, unit)| !set.contains(name) && unit.after.iter().any(requires))
            .map(|(name, _, _)| name)
            .collect();
        if more.is_empty() {
            break;
        }
        set.extend(more);
    }
    let all: Vec<String> = set.into_iter().map(String::from).collect();
    in_stack_order(stack, &all)
        .into_iter()
        .map(String::from)
        .collect()
}

/// The order to stop `units` in, wave by wave: every unit stops in a wave
/// before any unit it lists in `after`, and the units of one wave may stop
/// together. Units the stack does not list stop in the first wave.
// [spec:ars:req:stack.cli.down]
pub fn stop_waves(stack: &Stack, units: &[String]) -> Vec<Vec<String>> {
    let after = |name: &str| {
        stack
            .unit(name)
            .map_or(&[][..], |(_, u)| u.after.as_slice())
    };
    let mut left = in_stack_order(stack, units);
    let mut waves = vec![];
    while !left.is_empty() {
        let needed = |name: &&str| {
            left.iter()
                .any(|other| after(other).iter().any(|a| a == name))
        };
        let (mut wave, rest): (Vec<&str>, Vec<&str>) = left.iter().partition(|n| !needed(n));
        if wave.is_empty() {
            // Validation refuses `after` cycles; stop whatever forms one at once.
            wave = std::mem::take(&mut left);
        } else {
            left = rest;
        }
        waves.push(wave.into_iter().map(String::from).collect());
    }
    waves
}

/// Where the stack units' files live: the template, the network unit and a
/// drop-in directory per unit in `dir`, and the links that enable them in
/// `wants`.
pub struct UnitFiles {
    pub dir: PathBuf,
    pub wants: PathBuf,
}

impl UnitFiles {
    pub fn host() -> UnitFiles {
        UnitFiles {
            dir: PathBuf::from(systemd::UNIT_DIR),
            wants: PathBuf::from(systemd::WANTS_DIR),
        }
    }

    fn drop_in_dir(&self, stack: &str, unit: &str, slot: Option<Slot>) -> PathBuf {
        let name = format!("{}{DROP_IN_SUFFIX}", slot_instance(stack, unit, slot));
        self.dir.join(name)
    }

    fn remove_drop_in(&self, stack: &str, unit: &str, slot: Option<Slot>) -> Result<()> {
        let dir = self.drop_in_dir(stack, unit, slot);
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", dir.display()))
            }
            _ => Ok(()),
        }
    }

    // [spec:ars:def:stack.units]
    // [spec:ars:req:stack.cli.up]
    pub fn write(&self, exe: &Path, config: &Path, stack: &Stack) -> Result<()> {
        self.write_for(exe, config, stack, &BTreeMap::new())
    }

    // [spec:ars:def:stack.units]
    // [spec:ars:req:stack.cli.up]
    // [spec:ars:req:stack.deploy.slots]
    pub fn write_for(
        &self,
        exe: &Path,
        config: &Path,
        stack: &Stack,
        active_slots: &BTreeMap<String, Slot>,
    ) -> Result<()> {
        let network = systemd::render_stack_network_unit(exe, config);
        for (name, text) in [render_template(exe, config), network] {
            write_file(&self.dir.join(name), &text)?;
        }
        for (unit, _, def) in stack.units() {
            let text = render_drop_in_for(stack, unit, active_slots)?;
            if def.is_overlap() {
                self.remove_drop_in(&stack.name, unit, None)?;
                for slot in [Slot::A, Slot::B] {
                    let dir = self.drop_in_dir(&stack.name, unit, Some(slot));
                    fs::create_dir_all(&dir)
                        .with_context(|| format!("creating {}", dir.display()))?;
                    write_file(&dir.join(DROP_IN_FILE), &text)?;
                }
            } else {
                self.remove_drop_in(&stack.name, unit, Some(Slot::A))?;
                self.remove_drop_in(&stack.name, unit, Some(Slot::B))?;
                let dir = self.drop_in_dir(&stack.name, unit, None);
                fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
                write_file(&dir.join(DROP_IN_FILE), &text)?;
            }
        }
        Ok(())
    }

    // [spec:ars:req:stack.cli.down]
    // [spec:ars:req:stack.deploy.slots]
    pub fn remove(&self, stack: &str, units: &[String]) -> Result<()> {
        for unit in units {
            for slot in [None, Some(Slot::A), Some(Slot::B)] {
                self.remove_drop_in(stack, unit, slot)?;
            }
        }
        Ok(())
    }

    /// The systemd instance names for `unit` of `stack`: `[:a, :b]` when
    /// `overlap`, else `[unslotted]`, plus any other slot form still present
    /// on disk (from switching between `replace` and `overlap`).
    // [spec:ars:req:stack.deploy.slots]
    pub fn slot_instances_for(&self, stack: &str, unit: &str, overlap: bool) -> Vec<String> {
        let mut out: Vec<String> = if overlap {
            vec![
                slot_instance(stack, unit, Some(Slot::A)),
                slot_instance(stack, unit, Some(Slot::B)),
            ]
        } else {
            vec![instance(stack, unit)]
        };
        for slot in [None, Some(Slot::A), Some(Slot::B)] {
            let inst = slot_instance(stack, unit, slot);
            if !out.contains(&inst)
                && (self.drop_in_dir(stack, unit, slot).exists()
                    || self.wants.join(&inst).symlink_metadata().is_ok())
            {
                out.push(inst);
            }
        }
        out
    }

    /// The stack's units that have a drop-in or are enabled, sorted.
    pub fn installed(&self, stack: &str) -> Result<Vec<String>> {
        let mut units = BTreeSet::new();
        for dir in [&self.dir, &self.wants] {
            let entries = match fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
            };
            for entry in entries {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if let Some((owner, unit)) = parse_instance(&name)
                    && owner == stack
                {
                    units.insert(unit.to_string());
                }
            }
        }
        Ok(units.into_iter().collect())
    }
}

fn write_file(path: &Path, text: &str) -> Result<()> {
    fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    arsonist_base::info!("wrote {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{cicada, temp_dir};

    fn stack() -> Stack {
        Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    // [spec:ars:def:stack.units/test]
    #[test]
    fn instances_name_the_stack_and_unit() {
        assert_eq!(
            instance("cicada", "garage-layout"),
            "arsonist-stack@cicada:garage-layout.service"
        );
        for name in [
            "arsonist-stack@cicada:garage-layout.service",
            "arsonist-stack@cicada:garage-layout.service.d",
        ] {
            assert_eq!(parse_instance(name), Some(("cicada", "garage-layout")));
        }
        for other in [
            "arsonist-stack@.service",
            "arsonist-stack-network.service",
            "arsonist@cicada.service",
            "arsonist-stack@cicada.service",
            "arsonist-stack@cicada:../x.service",
            "arsonist-stack@cicada:server.timer",
        ] {
            assert_eq!(parse_instance(other), None, "{other}");
        }
    }

    // [spec:ars:def:stack.units/test]
    #[test]
    fn the_template_runs_one_unit_and_backs_off() {
        let (name, unit) = render_template(
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/arsonist/config.toml"),
        );
        assert_eq!(name, "arsonist-stack@.service");
        let expected = "# Written by `arsonist stack up`.

[Unit]
Description=arsonist: stack unit %i
Requires=arsonist-stack-network.service
After=arsonist-stack-network.service

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/bin/arsonist --config /etc/arsonist/config.toml stack run %i
Restart=always
RestartSec=5
RestartSteps=6
RestartMaxDelaySec=300
# SIGTERM to the supervisor alone: it asks the guest to stop, and forces
# the VM off at the unit's stop timeout.
KillMode=mixed
# The supervisor bounds readiness itself, and may first wait for images.
TimeoutStartSec=infinity
# A graceful stop. Forced off (137) and not ready in time (69) are failures.
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target
";
        assert_eq!(unit, expected);
        assert!(!unit.contains("%I"), "%I would turn hyphens into slashes");
    }

    // [spec:ars:def:stack.units/test]
    #[test]
    fn drop_ins_order_units_after_their_dependencies() {
        let stack = stack();
        let server = render_drop_in(&stack, "server").unwrap();
        assert_eq!(
            server,
            "# Written by `arsonist stack up` from the registration of stack cicada.

[Unit]
Wants=arsonist-stack@cicada:fdb.service arsonist-stack@cicada:garage.service
Requires=arsonist-stack@cicada:garage-layout.service
After=arsonist-stack@cicada:fdb.service arsonist-stack@cicada:garage.service arsonist-stack@cicada:garage-layout.service

[Service]
TimeoutStopSec=90
"
        );
        let job = render_drop_in(&stack, "garage-layout").unwrap();
        assert_eq!(
            job,
            "# Written by `arsonist stack up` from the registration of stack cicada.

[Unit]
Wants=arsonist-stack@cicada:garage.service
After=arsonist-stack@cicada:garage.service

[Service]
Type=oneshot
RemainAfterExit=yes
Restart=no
TimeoutStopSec=60
"
        );
        let fdb = render_drop_in(&stack, "fdb").unwrap();
        assert!(!fdb.contains("[Unit]"), "{fdb}");
        assert!(fdb.ends_with("\n[Service]\nTimeoutStopSec=60\n"), "{fdb}");
        assert!(render_drop_in(&stack, "nobody").is_err());
    }

    // [spec:ars:def:stack.units/test]
    #[test]
    fn restarting_a_job_restarts_units_requiring_it() {
        let stack = stack();
        let all = |list: &[&str]| with_dependents(&stack, &names(list));
        assert_eq!(all(&["garage-layout"]), ["server", "garage-layout"]);
        assert_eq!(all(&["garage"]), ["garage"], "services are only wanted");
        assert_eq!(all(&["ui", "fdb"]), ["fdb", "ui"]);
        assert_eq!(all(&["gone", "fdb"]), ["fdb", "gone"]);
        assert!(all(&[]).is_empty());
    }

    // [spec:ars:req:stack.cli.down/test]
    #[test]
    fn units_stop_before_what_they_start_after() {
        let stack = stack();
        let every: Vec<String> = stack.units().map(|(n, _, _)| n.to_string()).collect();
        let waves = stop_waves(&stack, &every);
        assert_eq!(
            waves,
            [
                names(&["ui"]),
                names(&["server"]),
                names(&["fdb", "garage-layout"]),
                names(&["garage"]),
            ]
        );
        // Every unit stops in an earlier wave than each unit in its `after`.
        let wave_of = |n: &str| waves.iter().position(|w| w.iter().any(|m| m == n));
        for (name, _, unit) in stack.units() {
            for after in &unit.after {
                assert!(wave_of(name) < wave_of(after), "{name} after {after}");
            }
        }
        assert_eq!(
            stop_waves(&stack, &names(&["garage", "old", "fdb"])),
            [names(&["fdb", "garage", "old"])]
        );
        assert!(stop_waves(&stack, &[]).is_empty());
    }

    // [spec:ars:def:stack.units/test]
    // [spec:ars:req:stack.cli.up/test]
    // [spec:ars:req:stack.cli.down/test]
    #[test]
    fn unit_files_are_written_found_and_removed() {
        let root = temp_dir("unit-files");
        let files = UnitFiles {
            dir: root.join("system"),
            wants: root.join("system/multi-user.target.wants"),
        };
        fs::create_dir_all(&files.wants).unwrap();
        assert!(files.installed("cicada").unwrap().is_empty());
        let stack = stack();
        let exe = Path::new("/usr/local/bin/arsonist");
        files
            .write(exe, Path::new("/etc/arsonist/config.toml"), &stack)
            .unwrap();
        let read = |p: &str| fs::read_to_string(files.dir.join(p)).unwrap();
        assert!(read("arsonist-stack@.service").contains("stack run %i"));
        assert!(read("arsonist-stack-network.service").contains("stack network up"));
        assert_eq!(
            read("arsonist-stack@cicada:server.service.d/stack.conf"),
            render_drop_in(&stack, "server").unwrap()
        );
        // Enabled instances count too, and other stacks and slots do not.
        for link in [
            "arsonist-stack@cicada:old.service",
            "arsonist-stack@other:fdb.service",
            "arsonist@cicada.service",
        ] {
            std::os::unix::fs::symlink("../arsonist-stack@.service", files.wants.join(link))
                .unwrap();
        }
        let installed = files.installed("cicada").unwrap();
        assert_eq!(
            installed,
            ["fdb", "garage", "garage-layout", "old", "server", "ui"]
        );
        files
            .remove("cicada", &names(&["server", "absent"]))
            .unwrap();
        assert!(
            !files
                .dir
                .join("arsonist-stack@cicada:server.service.d")
                .exists()
        );
        assert!(
            files
                .dir
                .join("arsonist-stack@cicada:ui.service.d")
                .exists()
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
