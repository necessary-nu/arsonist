//! Declarative `tailscale serve` and opt-in `tailscale funnel` route
//! reconciliation for stack grants, preserving strict outbound `100.64.0.0/10`
//! guest isolation.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::file::Stack;
use super::port::PublishProto;
use super::{StacksLock, write_private_file};
use crate::cmd::Cmd;
use crate::config::Config;

const ROUTES_STATE_FILE: &str = "tailscale-routes.json";

/// One reconciled Tailscale exposure route owned by a stack.
// [spec:ars:syn:stack.tailscale+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciledRoute {
    pub stack: String,
    pub unit: String,
    pub local_port: u16,
    pub route: String,
    pub funnel: bool,
}

/// Host CLI abstraction for `tailscale serve` / `tailscale funnel` calls.
pub trait TailscaleCli {
    fn run(&mut self, args: &[&str]) -> Result<String>;
}

pub struct HostTailscaleCli;

impl TailscaleCli for HostTailscaleCli {
    fn run(&mut self, args: &[&str]) -> Result<String> {
        Ok(Cmd::new("tailscale").args(args).run()?.stdout)
    }
}

fn state_path(lock: &StacksLock) -> PathBuf {
    lock.dir().join(ROUTES_STATE_FILE)
}

fn load_state(lock: &StacksLock) -> Result<Vec<ReconciledRoute>> {
    let path = state_path(lock);
    match fs::read(&path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Builds the desired normalized routes for `stack` from `[stacks.grants.<stack>]`.
pub fn routes_for_stack(config: &Config, stack: &Stack) -> Result<Vec<ReconciledRoute>> {
    let Ok(stacks) = config.stacks() else {
        return Ok(Vec::new());
    };
    let Some(grant) = stacks.grants.get(&stack.name) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(grant.tailscale.len());
    for entry in &grant.tailscale {
        let route = entry.normalized_route()?;
        out.push(ReconciledRoute {
            stack: stack.name.clone(),
            unit: entry.unit.clone(),
            local_port: entry.local_port,
            route,
            funnel: entry.funnel,
        });
    }
    Ok(out)
}

/// Refuses stack registration if any declared `tailscale` grant targets a unit
/// that does not publish `local_port` over TCP or conflicts with a route
/// declared by another registered stack.
// [spec:ars:req:stack.tailscale.serve]
pub fn check_tailscale_grants(config: &Config, stack: &Stack, registered: &[Stack]) -> Result<()> {
    let desired = routes_for_stack(config, stack)?;
    if desired.is_empty() {
        return Ok(());
    }

    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    for other in registered.iter().filter(|s| s.name != stack.name) {
        for route in routes_for_stack(config, other)? {
            owners.insert(route.route, format!("{}:{}", other.name, route.unit));
        }
    }

    let mut seen_local: BTreeMap<String, String> = BTreeMap::new();
    for entry in &desired {
        let (_, unit) = stack.unit(&entry.unit).with_context(|| {
            format!(
                "stacks.grants.{}.tailscale: stack {} has no unit {}",
                stack.name, stack.name, entry.unit
            )
        })?;
        let publishes_tcp = unit
            .publish()
            .iter()
            .any(|p| p.host_port == entry.local_port && p.proto == PublishProto::Tcp);
        ensure!(
            publishes_tcp,
            "stacks.grants.{}.tailscale: unit {} does not publish {}/tcp",
            stack.name,
            entry.unit,
            entry.local_port
        );
        if let Some(other) = owners.get(&entry.route) {
            bail!(
                "tailscale route {:?} for {}:{} conflicts with {other}",
                entry.route,
                stack.name,
                entry.unit
            );
        }
        if let Some(prev) = seen_local.insert(entry.route.clone(), entry.unit.clone()) {
            bail!(
                "tailscale route {:?} is declared twice for stack {} ({prev} and {})",
                entry.route,
                stack.name,
                entry.unit
            );
        }
    }
    Ok(())
}

fn apply_args(route: &ReconciledRoute) -> Vec<String> {
    let verb = if route.funnel { "funnel" } else { "serve" };
    if let Some(port) = route.route.strip_prefix("tcp:") {
        vec![
            verb.into(),
            "--bg".into(),
            format!("--tcp={port}"),
            format!("tcp://127.0.0.1:{}", route.local_port),
        ]
    } else {
        vec![
            verb.into(),
            "--bg".into(),
            "--https=443".into(),
            format!("--set-path={}", route.route),
            format!("http://127.0.0.1:{}", route.local_port),
        ]
    }
}

fn remove_args(route: &ReconciledRoute) -> Vec<String> {
    let verb = if route.funnel { "funnel" } else { "serve" };
    if let Some(port) = route.route.strip_prefix("tcp:") {
        vec![verb.into(), format!("--tcp={port}"), "off".into()]
    } else {
        vec![
            verb.into(),
            "--https=443".into(),
            format!("--set-path={}", route.route),
            "off".into(),
        ]
    }
}

/// Reconciles the host's `tailscale serve` / `tailscale funnel` configuration
/// against all currently registered stacks and persists the active route set.
// [spec:ars:req:stack.tailscale.serve]
pub fn reconcile_routes(
    lock: &StacksLock,
    config: &Config,
    registered: &[Stack],
    cli: &mut dyn TailscaleCli,
) -> Result<Vec<ReconciledRoute>> {
    let previous = load_state(lock)?;
    let mut desired = Vec::new();
    for stack in registered {
        desired.extend(routes_for_stack(config, stack)?);
    }
    if previous.is_empty() && desired.is_empty() {
        return Ok(desired);
    }

    for old in &previous {
        if !desired.contains(old) {
            let args = remove_args(old);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            cli.run(&refs)
                .with_context(|| format!("removing tailscale route {}", old.route))?;
        }
    }
    for route in &desired {
        if !previous.contains(route) {
            let args = apply_args(route);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            cli.run(&refs)
                .with_context(|| format!("applying tailscale route {}", route.route))?;
        }
    }
    write_private_file(&state_path(lock), &serde_json::to_vec_pretty(&desired)?)?;
    Ok(desired)
}

/// Reconciles host Tailscale routes using the system `tailscale` binary.
#[cfg(target_os = "linux")]
pub fn reconcile_host(lock: &StacksLock, config: &Config) -> Result<()> {
    let registered = super::registration::load_all(lock)?;
    let mut cli = HostTailscaleCli;
    reconcile_routes(lock, config, &registered, &mut cli).map(drop)
}

/// Verifies that an `ip arsonist_stacks` nftables ruleset keeps `100.64.0.0/10`
/// blocked for `unit_tap` unless the stack grant explicitly added a `reach`
/// rule for tailnet addresses.
// [spec:ars:req:stack.tailscale.isolation]
pub fn verify_tailscale_isolation(ruleset: &str, unit_tap: &str) -> Result<()> {
    ensure!(
        ruleset.contains("100.64.0.0/10") && ruleset.contains("drop"),
        "stack firewall ruleset does not drop 100.64.0.0/10 for guest taps"
    );
    let leaky_allow = ruleset.lines().any(|line| {
        line.contains(unit_tap) && line.contains("100.64.0.0/10") && line.contains("accept")
    });
    ensure!(
        !leaky_allow,
        "tailscale serve/funnel exposure must not open outbound 100.64.0.0/10 access for {unit_tap}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::address::Assignments;
    use crate::stack::network::{stack_ruleset, unit_rules};
    use crate::stack::networks::RemoteMembers;
    use crate::stack::testing::{DIGEST, temp_dir};

    struct RecordingCli {
        calls: Vec<Vec<String>>,
    }

    impl TailscaleCli for RecordingCli {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            self.calls
                .push(args.iter().map(|s| (*s).to_owned()).collect());
            Ok(String::new())
        }
    }

    // [spec:ars:syn:stack.tailscale+1/test]
    // [spec:ars:req:stack.tailscale.serve/test]
    // [spec:ars:req:stack.tailscale.isolation/test]
    #[test]
    fn tailscale_routes_reconcile_and_preserve_isolation() -> Result<(), String> {
        struct Facts {
            invalid_route_rejected: bool,
            conflict_rejected: bool,
            up_calls: Vec<Vec<String>>,
            down_calls: Vec<Vec<String>>,
            isolation_verified: bool,
        }
        fn produce() -> Facts {
            let state = temp_dir("tailscale");
            let bad_toml = format!(
                r#"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.app]
vcpus = 2
memory = "1G"
publish = ["8080/tcp"]
tailscale = [{{ unit = "web", local_port = 8080, route = "no-leading-slash" }}]
"#
            );
            let invalid_route_rejected =
                Config::parse(&bad_toml, Path::new("bad.toml"), 4).is_err();

            let cfg_toml = format!(
                r#"
state_dir = '{state}'
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.app]
vcpus = 2
memory = "1G"
egress = true
publish = ["8080/tcp", "9000/tcp"]
tailscale = [
  {{ unit = "web", local_port = 8080, route = "/app" }},
  {{ unit = "web", local_port = 9000, route = "tcp:9443", funnel = true }},
]
[stacks.grants.other]
vcpus = 2
memory = "1G"
publish = ["8081/tcp"]
tailscale = [
  {{ unit = "web", local_port = 8081, route = "/app" }},
]
"#,
                state = state.display(),
            );
            let cfg = Config::parse(&cfg_toml, Path::new("c.toml"), 4).unwrap();
            let app = Stack::parse(
                &format!(
                    r#"
name = "app"
[services.web]
image = "ghcr.io/example/web@{DIGEST}"
network = "egress"
publish = ["8080/tcp", "9000/tcp"]
"#
                ),
                Path::new("/srv/app/stack.toml"),
            )
            .unwrap();
            let other = Stack::parse(
                &format!(
                    r#"
name = "other"
[services.web]
image = "ghcr.io/example/web@{DIGEST}"
publish = ["8081/tcp"]
"#
                ),
                Path::new("/srv/other/stack.toml"),
            )
            .unwrap();

            let conflict_rejected =
                check_tailscale_grants(&cfg, &other, std::slice::from_ref(&app)).is_err();
            check_tailscale_grants(&cfg, &app, &[]).unwrap();

            let lock = StacksLock::acquire(&state).unwrap();
            let mut cli = RecordingCli { calls: Vec::new() };
            reconcile_routes(&lock, &cfg, std::slice::from_ref(&app), &mut cli).unwrap();
            let up_calls = std::mem::take(&mut cli.calls);

            // Tearing down `app` removes both serve and funnel routes.
            reconcile_routes(&lock, &cfg, &[], &mut cli).unwrap();
            let down_calls = std::mem::take(&mut cli.calls);

            // Real nftables ruleset keeps 100.64.0.0/10 blocked even for egress unit with tailscale serve/funnel.
            let mut assignments = Assignments::default();
            assignments
                .register(&app, cfg.stacks().unwrap().subnet)
                .unwrap();
            let units = unit_rules(&cfg, &[app], &assignments, &RemoteMembers::new()).unwrap();
            let rules = stack_ruleset(cfg.stacks().unwrap().subnet, "eth0", &[], &[], &units, None);
            let isolation_verified = verify_tailscale_isolation(&rules, &units[0].tap).is_ok();

            drop(lock);
            let _ = fs::remove_dir_all(&state);
            Facts {
                invalid_route_rejected,
                conflict_rejected,
                up_calls,
                down_calls,
                isolation_verified,
            }
        }
        fn check(
            Facts {
                invalid_route_rejected,
                conflict_rejected,
                up_calls,
                down_calls,
                isolation_verified,
            }: Facts,
        ) -> Result<(), String> {
            if !invalid_route_rejected {
                return Err("expected invalid tailscale route to be rejected".into());
            }
            if !conflict_rejected {
                return Err("expected conflicting tailscale route across stacks to fail".into());
            }
            if up_calls.len() != 2
                || up_calls[0][0] != "serve"
                || !up_calls[0].iter().any(|a| a == "--set-path=/app")
                || up_calls[1][0] != "funnel"
                || !up_calls[1].iter().any(|a| a == "--tcp=9443")
            {
                return Err(format!("unexpected tailscale up calls: {up_calls:?}"));
            }
            if down_calls.len() != 2
                || !down_calls
                    .iter()
                    .all(|c| c.last().map(String::as_str) == Some("off"))
            {
                return Err(format!("unexpected tailscale down calls: {down_calls:?}"));
            }
            if !isolation_verified {
                return Err("tailscale exposure relaxed 100.64.0.0/10 guest isolation".into());
            }
            Ok(())
        }
        check(produce())
    }
}
