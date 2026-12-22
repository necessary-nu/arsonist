//! The systemd units that run arsonist on a host.

use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, Result};

use crate::cmd::Cmd;
use crate::config::{Config, Mesh};
use crate::info;
use crate::stack::host::{MESH_DEVICES, WIREGUARD_DEVICE};

pub const UNIT_DIR: &str = "/etc/systemd/system";
pub const WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";
const NETWORK_UNIT: &str = "arsonist-network.service";
const IMAGES_UNIT: &str = "arsonist-images.service";
const IMAGES_TIMER: &str = "arsonist-images.timer";
const SERVE_UNIT: &str = "arsonist-serve.service";
pub const STACK_NETWORK_UNIT: &str = "arsonist-stack-network.service";
pub const PUBLISH_UNIT: &str = "arsonist-publish.service";
/// Where the publish proxy finds its routes, bound read-only from the
/// stacks' state directory, which it may not enter.
pub const PUBLISH_ROUTES: &str = "/run/arsonist-publish";
const MESH_UNIT: &str = "arsonist-mesh.service";
/// Where `arsonist install` keeps the mesh devices' kernel settings. A
/// file in /etc replaces one of the same name under /run or /usr/lib, and
/// among files that set the same key the one whose name sorts last wins:
/// 90 sorts after the vendors' files, 50-default.conf among them.
pub const SYSCTL_DIR: &str = "/etc/sysctl.d";
pub const MESH_SYSCTL: &str = "90-arsonist-mesh.conf";
/// What systemd's ProtectHome= and PrivateTmp= hide.
const HOMES: [&str; 3] = ["/home", "/root", "/run/user"];
const TMPS: [&str; 2] = ["/tmp", "/var/tmp"];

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

/// The unit that runs the publish proxy, `arsonist stack publish run`:
/// after the stack firewall, which it requires, in a network namespace of
/// its own that `stack publish wire`, run as root, joins to the host. The
/// proxy runs as a user of its own, with capabilities only in its
/// namespace: opening connections from its clients' addresses takes
/// CAP_NET_RAW, and tls ports below 1024 CAP_NET_BIND_SERVICE. It reads
/// nothing but its routes. A reload hands its listening sockets to a new
/// process from the same path, in the same namespace and sandbox, which
/// systemd then knows as the main process.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.reload]
pub fn render_publish_unit(exe: &Path, config: &Path, routes: &Path) -> (&'static str, String) {
    let run = format!("{} --config {}", exe.display(), config.display());
    (
        PUBLISH_UNIT,
        format!(
            "# Written by `arsonist stack up` while a stack publishes a tls port.

[Unit]
Description=arsonist: the publish proxy, which passes tls publishes to their units by server name
Requires={STACK_NETWORK_UNIT}
After={STACK_NETWORK_UNIT}

[Service]
Type=notify
# The reload command says a reload has begun, and the proxy that it has
# ended; the process the proxy starts reports to the proxy alone.
NotifyAccess=exec
ExecStart={run} stack publish run --routes {PUBLISH_ROUTES}
# As root, outside this sandbox but in the proxy's network namespace,
# which `+` leaves in place: the command moves to the host's, PID 1's,
# then makes the veth from the host to the proxy's namespace and the
# routes that bring it its answers.
ExecStartPost=+{run} stack publish wire $MAINPID
# The proxy starts the binary at ExecStart's path beside itself, hands it
# its listening sockets, and finishes the connections it carries: a reload
# cuts and refuses none.
ExecReload={run} stack publish reload $MAINPID
Restart=always
RestartSec=2
PrivateNetwork=yes
DynamicUser=yes
BindReadOnlyPaths={}:{PUBLISH_ROUTES}
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
# Each connection holds two sockets and two pipes.
LimitNOFILE=524288
UMask=0077

[Install]
WantedBy=multi-user.target
",
            routes.display()
        ),
    )
}

/// The unit that runs the mesh, `arsonist mesh run`, given the host's
/// `[mesh]` and state directory: after host networking and the stack
/// firewall, which it requires, restarted when it fails, and sandboxed
/// down to what opening its TUN device, managing routes and nftables, and
/// writing its state takes.
pub fn render_mesh_unit(
    exe: &Path,
    config: &Path,
    mesh: &Mesh,
    state_dir: &Path,
) -> (&'static str, String) {
    let mut needed = vec![exe, config, &mesh.key_file, state_dir];
    needed.extend(mesh.relay_ca.as_deref());
    let under = |dirs: &[&str]| needed.iter().any(|p| dirs.iter().any(|d| p.starts_with(d)));
    let home = if under(&HOMES) { "read-only" } else { "yes" };
    let tmp = if under(&TMPS) { "no" } else { "yes" };
    let bind = if mesh.port < 1024 {
        " CAP_NET_BIND_SERVICE"
    } else {
        ""
    };
    (
        MESH_UNIT,
        format!(
            "# Written by `arsonist install`; run it again after changing the config.

[Unit]
Description=arsonist: the host mesh, which carries stack networks between hosts
Wants=network-online.target
After=network-online.target {NETWORK_UNIT} {STACK_NETWORK_UNIT}
# The mesh makes its device only while the stack firewall is loaded, and
# the firewall is not unloaded while the device exists: stopping the
# firewall stops the mesh first.
Requires={STACK_NETWORK_UNIT}

[Service]
Type=exec
ExecStart={} --config {} mesh run
# The mesh takes its WireGuard device away when it stops; a run that was
# killed leaves it, with routes to the peers' blocks, until this does.
ExecStopPost=-/bin/sh -c 'ip link show dev {WIREGUARD_DEVICE} >/dev/null 2>&1 && ip link delete dev {WIREGUARD_DEVICE}'
Restart=on-failure
RestartSec=5
# The device, its routes and the stack firewall take CAP_NET_ADMIN. A raw
# socket, with which the mesh ends the connections of units that wait for a
# member of a balanced name that has gone, takes CAP_NET_RAW.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW{bind}
NoNewPrivileges=yes
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
ProtectSystem=strict
ReadWritePaths={}
ProtectHome={home}
PrivateTmp={tmp}
# Not ProtectKernelTunables=: the mesh turns IPv6 and the kernel's
# reverse-path filter off on its devices in /proc/sys.
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
KeyringMode=private
UMask=0077

[Install]
WantedBy=multi-user.target
",
            exe.display(),
            config.display(),
            state_dir.display()
        ),
    )
}

/// Every unit `arsonist install` writes for `config`: the host's, and
/// with `[mesh]`, the mesh's and the stack firewall's it requires.
pub fn host_units(exe: &Path, config_path: &Path, config: &Config) -> Vec<(&'static str, String)> {
    let mut units = render_units(exe, config_path, config.sandbox.is_some());
    if let Some(mesh) = &config.mesh {
        units.push(render_stack_network_unit(exe, config_path));
        units.push(render_mesh_unit(exe, config_path, mesh, &config.state_dir));
    }
    units
}

/// The sysctl.d file that keeps the kernel's reverse-path filter off the
/// mesh's devices. systemd's 50-default.conf sets
/// `net.ipv4.conf.*.rp_filter = 2`, and udev applies it to each device as
/// it appears, after the mesh has made it. A key named outright keeps its
/// device out of every glob, in whichever file the glob is (sysctl.d(5)),
/// so udev writes 0 there instead.
// [spec:ars:req:network.wireguard]
pub fn render_mesh_sysctl() -> String {
    let mut text = String::from(
        "# Written by `arsonist install` on a host with [mesh], and removed without it.
# The mesh's devices carry no IPv4 address, so the kernel's reverse-path
# filter drops a peer's packets on the one its routes do not name, as they
# do while the pair moves between the two. The stack firewall checks their
# sources instead, and the mesh writes 0 here itself; this keeps udev from
# writing systemd's net.ipv4.conf.*.rp_filter = 2 over it.
",
    );
    for device in MESH_DEVICES {
        text.push_str(&format!("net.ipv4.conf.{device}.rp_filter = 0\n"));
    }
    text
}

/// Writes the mesh devices' sysctl.d file into `dir` when the host has
/// `[mesh]`, before the mesh starts and makes them, or removes it when it
/// has not.
// [spec:ars:req:network.wireguard]
fn reconcile_mesh_sysctl(dir: &Path, config: &Config) -> Result<()> {
    let path = dir.join(MESH_SYSCTL);
    if config.mesh.is_some() {
        fs::create_dir_all(dir)?;
        fs::write(&path, render_mesh_sysctl())
            .with_context(|| format!("writing {}", path.display()))?;
        info!("wrote {}", path.display());
        return Ok(());
    }
    match fs::remove_file(&path) {
        Ok(()) => info!("removed {}", path.display()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
    }
    Ok(())
}

/// Enables and starts the mesh when the host has `[mesh]`, or stops and
/// removes its unit when it has not.
fn reconcile_mesh(config: &Config) -> Result<()> {
    reconcile_mesh_sysctl(Path::new(SYSCTL_DIR), config)?;
    if config.mesh.is_some() {
        let mut dir = DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        dir.mode(0o711);
        dir.create(&config.state_dir)?;
        Cmd::new("systemctl")
            .args([
                "enable",
                "--now",
                "--no-block",
                STACK_NETWORK_UNIT,
                MESH_UNIT,
            ])
            .run()?;
    } else if Path::new(UNIT_DIR).join(MESH_UNIT).exists() {
        Cmd::new("systemctl")
            .args(["disable", "--now", "--no-block", MESH_UNIT])
            .ok_codes(&[1])
            .run()?;
        let _ = fs::remove_file(Path::new(UNIT_DIR).join(MESH_UNIT));
    }
    Ok(())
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
    for (name, text) in host_units(&exe, &config_path, config) {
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
    reconcile_mesh(config)?;
    // A running publish proxy goes over to this binary without cutting a
    // connection.
    #[cfg(target_os = "linux")]
    crate::stack::ops::reconcile_publish(
        &mut crate::stack::ops::HostSystemctl,
        Path::new(UNIT_DIR),
        &exe,
        &config_path,
        &config.state_dir,
    )?;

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

    #[test]
    fn mesh_unit_follows_the_stack_firewall_sandboxed() {
        let exe = Path::new("/usr/local/bin/arsonist");
        let config = crate::stack::testing::network_host("");
        let names = |c: &Config| -> Vec<&str> {
            let units = host_units(exe, Path::new("/etc/arsonist/config.toml"), c);
            units.into_iter().map(|(n, _)| n).collect()
        };
        assert_eq!(
            names(&config)[names(&config).len() - 2..],
            [STACK_NETWORK_UNIT, MESH_UNIT]
        );
        let mut plain = crate::stack::testing::network_host("");
        plain.mesh = None;
        assert!(!names(&plain).contains(&MESH_UNIT));

        let mesh = config.mesh.as_ref().unwrap();
        let (name, unit) = render_mesh_unit(
            exe,
            Path::new("/etc/arsonist/config.toml"),
            mesh,
            Path::new("/var/lib/arsonist"),
        );
        assert_eq!(name, "arsonist-mesh.service");
        for line in [
            "ExecStart=/usr/local/bin/arsonist --config /etc/arsonist/config.toml mesh run",
            "Requires=arsonist-stack-network.service",
            "After=network-online.target arsonist-network.service arsonist-stack-network.service",
            "Restart=on-failure",
            "ExecStopPost=-/bin/sh -c 'ip link show dev arswg0 >/dev/null 2>&1 && ip link delete dev arswg0'",
            "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/net/tun rw",
            "ProtectSystem=strict",
            "ReadWritePaths=/var/lib/arsonist",
            "ProtectHome=yes",
            "NoNewPrivileges=yes",
            "WantedBy=multi-user.target",
        ] {
            assert!(unit.contains(&format!("\n{line}\n")), "{line} in\n{unit}");
        }
        assert!(
            !unit.contains("\nProtectKernelTunables"),
            "it writes /proc/sys"
        );

        let mut low = mesh.clone();
        low.port = 443;
        low.key_file = "/root/mesh.key".into();
        let (_, unit) = render_mesh_unit(exe, Path::new("/etc/a.toml"), &low, Path::new("/s"));
        assert!(
            unit.contains(
                "\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE\n"
            )
        );
        assert!(
            unit.contains("\nProtectHome=read-only\n"),
            "the key is under /root"
        );
        assert!(unit.contains("\nPrivateTmp=yes\n"));
        let (_, unit) = render_mesh_unit(exe, Path::new("/tmp/a.toml"), mesh, Path::new("/s"));
        assert!(
            unit.contains("\nPrivateTmp=no\n"),
            "the config is under /tmp"
        );
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn publish_unit_runs_the_proxy_confined() {
        let (name, unit) = render_publish_unit(
            Path::new("/usr/local/bin/arsonist"),
            Path::new("/etc/arsonist/config.toml"),
            Path::new("/var/lib/arsonist/stacks/publish"),
        );
        assert_eq!(name, "arsonist-publish.service");
        let run = "/usr/local/bin/arsonist --config /etc/arsonist/config.toml";
        for line in [
            &format!("ExecStart={run} stack publish run --routes /run/arsonist-publish"),
            &format!("ExecStartPost=+{run} stack publish wire $MAINPID"),
            "Requires=arsonist-stack-network.service",
            "After=arsonist-stack-network.service",
            "PrivateNetwork=yes",
            "DynamicUser=yes",
            "BindReadOnlyPaths=/var/lib/arsonist/stacks/publish:/run/arsonist-publish",
            "AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE",
            "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "RestrictAddressFamilies=AF_INET AF_UNIX",
            "SystemCallFilter=~@privileged",
            "WantedBy=multi-user.target",
        ] {
            assert!(unit.contains(&format!("\n{line}\n")), "{line} in\n{unit}");
        }
        assert!(
            !unit.contains("CAP_NET_ADMIN"),
            "nothing beyond its namespace"
        );
        assert!(!unit.contains("ReadWritePaths"), "it writes nothing");
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn publish_unit_reloads_through_the_proxy() -> Result<()> {
        struct Unit {
            lines: Vec<String>,
        }
        fn render() -> Unit {
            let (_, text) = render_publish_unit(
                Path::new("/usr/local/bin/arsonist"),
                Path::new("/etc/arsonist/config.toml"),
                Path::new("/var/lib/arsonist/stacks/publish"),
            );
            Unit {
                lines: text.lines().map(String::from).collect(),
            }
        }
        fn check(Unit { lines }: Unit) -> Result<()> {
            let run = "/usr/local/bin/arsonist --config /etc/arsonist/config.toml";
            for line in [
                "Type=notify".to_string(),
                "NotifyAccess=exec".to_string(),
                format!("ExecReload={run} stack publish reload $MAINPID"),
                "PrivateNetwork=yes".to_string(),
                "DynamicUser=yes".to_string(),
            ] {
                anyhow::ensure!(lines.contains(&line), "{line} in {lines:#?}");
            }
            anyhow::ensure!(
                !lines.iter().any(|l| l.starts_with("Type=exec")),
                "systemd waits for the proxy to listen"
            );
            Ok(())
        }
        check(render())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn mesh_sysctl_names_both_devices_outright() {
        let text = render_mesh_sysctl();
        let keys: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            keys,
            [
                "net.ipv4.conf.arsmesh0.rp_filter = 0",
                "net.ipv4.conf.arswg0.rp_filter = 0"
            ]
        );
        assert!(MESH_SYSCTL.ends_with(".conf"), "systemd reads only .conf");
        assert!(MESH_SYSCTL > "50-default.conf", "sorts after systemd's own");
    }

    // [spec:ars:req:network.wireguard/test]
    #[cfg(unix)]
    #[test]
    fn install_writes_mesh_sysctl_and_removes_it() {
        let root = crate::stack::testing::temp_dir("mesh-sysctl");
        let dir = root.join("sysctl.d");
        let config = crate::stack::testing::network_host("");
        reconcile_mesh_sysctl(&dir, &config).unwrap();
        let path = dir.join(MESH_SYSCTL);
        assert_eq!(fs::read_to_string(&path).unwrap(), render_mesh_sysctl());
        let other = dir.join("50-other.conf");
        fs::write(&other, "kernel.x = 1\n").unwrap();
        let mut plain = crate::stack::testing::network_host("");
        plain.mesh = None;
        reconcile_mesh_sysctl(&dir, &plain).unwrap();
        assert!(!path.exists(), "a host without [mesh] keeps no file");
        assert!(other.exists(), "and only arsonist's goes");
        reconcile_mesh_sysctl(&dir, &plain).unwrap();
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
