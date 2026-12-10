//! The systemd units that run arsonist on a host.

use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::cmd::Cmd;
use crate::config::Config;
use crate::info;

pub const UNIT_DIR: &str = "/etc/systemd/system";
pub const WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";
const NETWORK_UNIT: &str = "arsonist-network.service";
const IMAGES_UNIT: &str = "arsonist-images.service";
const IMAGES_TIMER: &str = "arsonist-images.timer";
const SERVE_UNIT: &str = "arsonist-serve.service";
pub const STACK_NETWORK_UNIT: &str = "arsonist-stack-network.service";

pub fn slot_unit(slot: &str) -> String {
    format!("arsonist@{slot}.service")
}

// [spec:ars:def:host.operations.slot-unit]
// [spec:ars:sem:host.operations.image-timer]
pub fn render_units(exe: &Path, config: &Path, include_serve: bool) -> Vec<(&'static str, String)> {
    let run = |args: &str| format!("{} --config {} {args}", exe.display(), config.display());
    let header = "# Written by `arsonist install`; run it again after changing the config.\n";
    let mut units = vec![
        (
            NETWORK_UNIT,
            format!(
                "{header}
[Unit]
Description=arsonist: host networking for the microVMs
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={}
ExecStop={}

[Install]
WantedBy=multi-user.target
",
                run("network up"),
                run("network down")
            ),
        ),
        (
            "arsonist@.service",
            format!(
                "{header}
[Unit]
Description=arsonist: microVM slot %i
Requires={NETWORK_UNIT}
After={NETWORK_UNIT}

[Service]
ExecStart={}
Restart=always
RestartSec=10
# SIGTERM to arsonist alone: it asks the guest to finish its job and shut
# down, which can take as long as the job does.
KillMode=mixed
TimeoutStopSec=infinity

[Install]
WantedBy=multi-user.target
",
                run("slot run %i")
            ),
        ),
        (
            IMAGES_UNIT,
            format!(
                "{header}
[Unit]
Description=arsonist: convert new kernel and image releases for the microVMs
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={}
",
                run("images update")
            ),
        ),
        (
            IMAGES_TIMER,
            format!(
                "{header}
[Unit]
Description=arsonist: look for new kernel and image releases

[Timer]
OnBootSec=1min
OnUnitInactiveSec=5min

[Install]
WantedBy=timers.target
"
            ),
        ),
    ];
    if include_serve {
        units.push((
            SERVE_UNIT,
            format!(
                "{header}
[Unit]
Description=arsonist: local Unix-socket daemon for on-demand sandboxes
Requires={NETWORK_UNIT}
After={NETWORK_UNIT}

[Service]
ExecStart={}
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=infinity

[Install]
WantedBy=multi-user.target
",
                run("serve")
            ),
        ));
    }
    units
}

/// The unit that loads the stack firewall, which every stack unit requires
/// and starts after. Stopping it stops them first; its stop command still
/// refuses while any unit's tap exists.
// [spec:ars:req:stack.network.rules]
pub fn render_stack_network_unit(exe: &Path, config: &Path) -> (&'static str, String) {
    let run = |args: &str| format!("{} --config {} {args}", exe.display(), config.display());
    (
        STACK_NETWORK_UNIT,
        format!(
            "# Written by `arsonist stack up`.

[Unit]
Description=arsonist: firewall for stack units
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={}
ExecStop={}

[Install]
WantedBy=multi-user.target
",
            run("stack network up"),
            run("stack network down")
        ),
    )
}

/// The slot an enabled unit's name runs. Stack units, also enabled in
/// the wants directory, are not slots, so reconciling slots leaves them be.
// [spec:ars:req:host.operations.reconcile]
fn slot_of(unit: &str) -> Option<&str> {
    unit.strip_prefix("arsonist@")?.strip_suffix(".service")
}

fn enabled_slots() -> Result<Vec<String>> {
    let mut slots = vec![];
    let entries = match fs::read_dir(WANTS_DIR) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(slots),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(slot) = slot_of(&name) {
            slots.push(slot.to_string());
        }
    }
    Ok(slots)
}

/// Write the units, then make the enabled slots exactly the configured
/// ones. Slots that went away stop without waiting here, since a graceful
/// stop lasts as long as the job in it.
// [spec:ars:req:host.operations.reconcile]
pub fn install(config: &Config) -> Result<()> {
    let exe = std::env::current_exe()?;
    let config_path = fs::canonicalize(&config.path)?;
    for (name, text) in render_units(&exe, &config_path, config.sandbox.is_some()) {
        let path = Path::new(UNIT_DIR).join(name);
        fs::write(&path, text)?;
        info!("wrote {}", path.display());
    }
    Cmd::new("systemctl").arg("daemon-reload").run()?;
    Cmd::new("systemctl")
        .args(["enable", "--now", NETWORK_UNIT, IMAGES_TIMER])
        .run()?;
    Cmd::new("systemctl")
        .args(["start", "--no-block", IMAGES_UNIT])
        .run()?;
    if config.sandbox.is_some() {
        Cmd::new("systemctl")
            .args(["enable", "--now", "--no-block", SERVE_UNIT])
            .run()?;
    } else if Path::new(UNIT_DIR).join(SERVE_UNIT).exists() {
        Cmd::new("systemctl")
            .args(["disable", "--now", "--no-block", SERVE_UNIT])
            .ok_codes(&[1])
            .run()?;
        let _ = fs::remove_file(Path::new(UNIT_DIR).join(SERVE_UNIT));
    }

    for name in enabled_slots()? {
        if !config.slots.iter().any(|s| s.name == name) {
            info!("removing slot {name} once its job finishes");
            Cmd::new("systemctl")
                .args(["disable", "--now", "--no-block"])
                .arg(slot_unit(&name))
                .run()?;
        }
    }
    for slot in &config.slots {
        Cmd::new("systemctl")
            .args(["enable", "--now", "--no-block"])
            .arg(slot_unit(&slot.name))
            .run()?;
    }
    let names: Vec<_> = config.slots.iter().map(|s| s.name.as_str()).collect();
    info!("enabled {} slot(s): {}", names.len(), names.join(", "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:def:host.operations.slot-unit/test]
    #[test]
    fn units_run_this_binary_with_the_hosts_config() {
        let units = render_units(
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/arsonist/config.toml"),
            false,
        );
        let names: Vec<_> = units.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "arsonist-network.service",
                "arsonist@.service",
                "arsonist-images.service",
                "arsonist-images.timer"
            ]
        );
        let slot = &units[1].1;
        assert!(slot.contains(
            "ExecStart=/usr/local/bin/arsonist --config /etc/arsonist/config.toml slot run %i\n"
        ));
        assert!(slot.contains("TimeoutStopSec=infinity"));
        assert!(slot.contains("KillMode=mixed"));

        let with_serve = render_units(
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/arsonist/config.toml"),
            true,
        );
        assert_eq!(with_serve.last().unwrap().0, SERVE_UNIT);
        assert!(with_serve.last().unwrap().1.contains(" serve\n"));
    }

    // [spec:ars:req:host.operations.reconcile/test]
    #[test]
    fn slot_reconcile_leaves_stack_units_enabled() {
        assert_eq!(slot_of("arsonist@build-1.service"), Some("build-1"));
        for stack_unit in [
            "arsonist-stack@cicada:server.service",
            "arsonist-stack@.service",
            STACK_NETWORK_UNIT,
            NETWORK_UNIT,
        ] {
            assert_eq!(slot_of(stack_unit), None, "{stack_unit}");
        }
    }

    // [spec:ars:req:stack.network.rules/test]
    #[test]
    fn stack_network_unit_runs_network_up_and_down() {
        let (name, unit) = render_stack_network_unit(
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/arsonist/config.toml"),
        );
        assert_eq!(name, "arsonist-stack-network.service");
        let run = "/usr/local/bin/arsonist --config /etc/arsonist/config.toml";
        assert!(unit.contains(&format!("\nExecStart={run} stack network up\n")));
        assert!(unit.contains(&format!("\nExecStop={run} stack network down\n")));
        assert!(unit.contains("\nType=oneshot\nRemainAfterExit=yes\n"));
        assert!(
            !unit.contains(NETWORK_UNIT),
            "independent of the slot network"
        );
    }
}
