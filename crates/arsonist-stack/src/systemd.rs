//! The systemd units every stack on a host shares: the one that loads their
//! firewall, and the one that runs their publish proxy.

use std::path::Path;

pub const UNIT_DIR: &str = "/etc/systemd/system";
pub const WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";
pub const STACK_NETWORK_UNIT: &str = "arsonist-stack-network.service";
pub const PUBLISH_UNIT: &str = "arsonist-publish.service";
/// Where the publish proxy finds its routes, bound read-only from the
/// stacks' state directory, which it may not enter.
pub const PUBLISH_ROUTES: &str = "/run/arsonist-publish";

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

#[cfg(test)]
mod tests {
    use anyhow::{Result, ensure};

    use super::*;

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn publish_unit_runs_the_proxy_confined() -> Result<()> {
        struct Unit {
            name: &'static str,
            lines: Vec<String>,
        }
        fn render() -> Unit {
            let (name, text) = render_publish_unit(
                Path::new("/usr/local/bin/arsonist"),
                Path::new("/etc/arsonist/config.toml"),
                Path::new("/var/lib/arsonist/stacks/publish"),
            );
            Unit {
                name,
                lines: text.lines().map(String::from).collect(),
            }
        }
        fn check(Unit { name, lines }: Unit) -> Result<()> {
            ensure!(name == "arsonist-publish.service", "{name}");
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
                ensure!(lines.iter().any(|l| l == line), "{line} in {lines:#?}");
            }
            for (never, why) in [
                ("CAP_NET_ADMIN", "nothing beyond its namespace"),
                ("ReadWritePaths", "it writes nothing"),
            ] {
                ensure!(!lines.iter().any(|l| l.contains(never)), "{never}: {why}");
            }
            Ok(())
        }
        check(render())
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
                ensure!(lines.contains(&line), "{line} in {lines:#?}");
            }
            ensure!(
                !lines.iter().any(|l| l.starts_with("Type=exec")),
                "systemd waits for the proxy to listen"
            );
            Ok(())
        }
        check(render())
    }

    // [spec:ars:req:stack.network.rules/test]
    #[test]
    fn stack_network_unit_runs_network_up_and_down() -> Result<()> {
        struct Unit {
            name: &'static str,
            text: String,
        }
        fn render() -> Unit {
            let (name, text) = render_stack_network_unit(
                Path::new("/usr/local/bin/arsonist"),
                Path::new("/etc/arsonist/config.toml"),
            );
            Unit { name, text }
        }
        fn check(Unit { name, text }: Unit) -> Result<()> {
            ensure!(name == "arsonist-stack-network.service", "{name}");
            let run = "/usr/local/bin/arsonist --config /etc/arsonist/config.toml";
            ensure!(text.contains(&format!("\nExecStart={run} stack network up\n")));
            ensure!(text.contains(&format!("\nExecStop={run} stack network down\n")));
            ensure!(text.contains("\nType=oneshot\nRemainAfterExit=yes\n"));
            ensure!(
                !text.contains("arsonist-network.service"),
                "independent of the slot network"
            );
            Ok(())
        }
        check(render())
    }
}
