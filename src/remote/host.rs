//! Read-only host summary (`GET /v1/host`) for the remote control API:
//! backend kind, readiness, VM counts, resource limits, and parsed managed
//! firewall rules with zero secret exposure.

use std::fs;
use std::path::Path;

use arsonist_client::remote::{HostSummary, ManagedFirewallRule};
use arsonist_client::{BackendStatus, HealthStatus};

use crate::backend::Backend;
use crate::config::Config;

/// Parses rendered nftables text into read-only structured firewall rules.
// [spec:ars:req:remote.host]
pub fn parse_nft_rules(ruleset: &str) -> Vec<ManagedFirewallRule> {
    let mut rules = Vec::new();
    let mut current_table: Option<String> = None;
    let mut current_chain: Option<String> = None;

    for raw in ruleset.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("table ") {
            if let Some(name) = rest.strip_suffix('{') {
                current_table = Some(name.trim().to_owned());
                current_chain = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("chain ") {
            if let Some(name) = rest.strip_suffix('{') {
                current_chain = Some(name.trim().to_owned());
            }
            continue;
        }
        if line == "}" {
            if current_chain.is_some() {
                current_chain = None;
            } else {
                current_table = None;
            }
            continue;
        }
        if line.starts_with("type ") || line.starts_with("delete ") {
            continue;
        }
        if let (Some(table), Some(chain)) = (&current_table, &current_chain) {
            let (rule_text, comment) = split_nft_comment(line);
            rules.push(ManagedFirewallRule {
                table: table.clone(),
                chain: chain.clone(),
                rule: rule_text.to_owned(),
                comment,
            });
        }
    }

    rules
}

fn split_nft_comment(line: &str) -> (&str, Option<String>) {
    if let Some((before, after)) = line.split_once(" comment \"") {
        let comment = after.trim_end_matches('"').to_owned();
        (before.trim(), Some(comment))
    } else {
        (line, None)
    }
}

/// Counts registered stack units under `state_dir/stacks` without requiring
/// root or taking a mutating lock.
pub fn count_stack_units(state_dir: &Path) -> usize {
    let stacks_root = state_dir.join("stacks");
    let Ok(entries) = fs::read_dir(stacks_root) else {
        return 0;
    };
    let mut units = 0usize;
    for entry in entries.flatten() {
        let reg = entry.path().join("stack.json");
        let Ok(bytes) = fs::read(reg) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let services = val
            .get("services")
            .and_then(|v| v.as_object())
            .map_or(0, serde_json::Map::len);
        let jobs = val
            .get("jobs")
            .and_then(|v| v.as_object())
            .map_or(0, serde_json::Map::len);
        units += services + jobs;
    }
    units
}

fn backend_kind(backend: Backend) -> &'static str {
    match backend {
        Backend::Firecracker => "firecracker",
        Backend::Crabapple => "crabapple",
        Backend::WindowsContainer | Backend::WindowsHyperv | Backend::WindowsKvm => "arrowslit",
    }
}

/// Builds a read-only [`HostSummary`] for `GET /v1/host`, combining daemon
/// health/readiness, slot/stack counts, and the host's managed firewall rules.
// [spec:ars:req:remote.host]
pub fn build_host_summary(config: &Config, health: &HealthStatus) -> HostSummary {
    let mut backend = health.backend.clone().unwrap_or(BackendStatus {
        name: backend_kind(config.backend).into(),
        kernel: None,
        init: None,
    });
    backend.name = backend_kind(config.backend).into();

    let firewall_rules = managed_firewall_rules(config);
    let active_stack_units = count_stack_units(&config.state_dir);

    HostSummary {
        version: health.version.clone(),
        api_version: health.api_version,
        min_client_api_version: health.min_client_api_version,
        backend,
        active_slots: config.slots.len(),
        active_sandbox_runs: health.active_runs,
        active_stack_units,
        capacity: health.capacity.clone(),
        firewall_rules,
        problems: health.problems.clone(),
    }
}

fn managed_firewall_rules(config: &Config) -> Vec<ManagedFirewallRule> {
    if config.backend != Backend::Firecracker {
        return Vec::new();
    }
    let uplink = config.network.uplink.as_deref().unwrap_or("eth0");
    let mut ruleset = crate::net::nft_ruleset(config.network.subnet, uplink, &[], &[]);
    ruleset.push_str(&crate::net::nft_ipv6_ruleset());
    parse_nft_rules(&ruleset)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arsonist_client::{API_VERSION, Capacity, MIN_CLIENT_API_VERSION};

    use super::*;
    use crate::config::RemoteConfig;
    use crate::remote::auth::RemotePrincipal;
    use crate::remote::https::{BackendRemoteHandler, RemoteHandler, RemoteRequest};
    use crate::sandbox::daemon::SandboxBackend;
    use crate::sandbox::daemon::admission::{Admission, Limits};
    use crate::sandbox::runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest, Started};
    use crate::sandbox::trust::{Peer, Scope};
    use crate::sandbox::volumes::VolumeInfo;

    struct StubBackend(HealthStatus);

    impl SandboxBackend for StubBackend {
        fn run(
            &self,
            _peer: &Peer,
            _request: &RunRequest,
            _io: RunIo,
            _on_started: Box<dyn FnOnce(&Started) + Send>,
        ) -> anyhow::Result<RunOutcome> {
            anyhow::bail!("unused")
        }
        fn cancel(&self, _scope: &Scope, _id: &str, _force: bool) -> bool {
            false
        }
        fn cancel_all(&self, _force: bool) {}
        fn list_runs(&self, _scope: &Scope) -> Vec<ActiveRunInfo> {
            vec![]
        }
        fn list_volumes(&self, _scope: &Scope) -> anyhow::Result<Vec<VolumeInfo>> {
            Ok(vec![])
        }
        fn delete_volume(&self, _scope: &Scope, _name: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn health(&self, _scope: &Scope) -> HealthStatus {
            self.0.clone()
        }
    }

    // [spec:ars:req:remote.host/test]
    #[test]
    fn host_endpoint_returns_readiness_counts_and_redacted_firewall() -> Result<(), String> {
        struct HostFacts {
            http_200: bool,
            backend_name: String,
            api_version: u32,
            active_slots: usize,
            active_sandbox_runs: usize,
            active_stack_units: usize,
            has_capacity: bool,
            firewall_rule_count: usize,
            has_arsonist_table: bool,
            leaks_secret: bool,
        }
        fn produce() -> HostFacts {
            let dir =
                std::env::temp_dir().join(format!("arsonist-remote-host-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let stack_dir = dir.join("stacks").join("cicada");
            fs::create_dir_all(&stack_dir).unwrap();
            fs::write(
                stack_dir.join("stack.json"),
                r#"{"name":"cicada","services":{"web":{},"worker":{}},"jobs":{"migrate":{}}}"#,
            )
            .unwrap();

            let secret_marker = "TOP-SECRET-BEARER-VALUE-999";
            let toml = format!(
                r#"
state_dir = "{}"
[network]
uplink = "vmbr0"
[runner]
command = ["/bin/true"]
[runner.env]
API_SECRET = "{secret_marker}"
[pools.ci]
image = "ghcr.io/example/ci:latest"
count = 2
memory = "512M"
"#,
                dir.display()
            );
            let mut config = Config::parse(&toml, Path::new("test.toml"), 4).unwrap();
            config.remote = Some(RemoteConfig {
                bearer_tokens: vec![secret_marker.into()],
                ..Default::default()
            });

            let health = HealthStatus {
                ok: true,
                version: "0.2.0".into(),
                api_version: API_VERSION,
                min_client_api_version: MIN_CLIENT_API_VERSION,
                active_runs: 3,
                ready: true,
                problems: vec![],
                backend: None,
                capacity: Some(Capacity {
                    max_concurrent: 8,
                    active_runs: 3,
                    active_runs_total: Some(3),
                    max_vcpus: 4,
                    max_memory_mib: 4096,
                    max_scratch_mib: 10240,
                }),
            };

            let handler = BackendRemoteHandler {
                config: Arc::new(config),
                backend: Arc::new(StubBackend(health)),
                builds: Arc::new(crate::remote::BuildRegistry::new()),
            };
            let admission = Admission::new(Limits {
                requests: 2,
                streams: 2,
                request_timeout: std::time::Duration::from_secs(5),
            });
            let mut permit = admission.requests.try_acquire().unwrap();
            let req = RemoteRequest {
                method: "GET".into(),
                path: "/v1/host".into(),
                query: String::new(),
                body: vec![],
                api_version: API_VERSION,
                authorization: None,
                tailscale_user: None,
            };
            let mut raw = Vec::new();
            handler
                .handle(
                    &RemotePrincipal::BearerToken,
                    &req,
                    &mut raw,
                    &admission,
                    &mut permit,
                )
                .unwrap();
            let _ = fs::remove_dir_all(&dir);

            let text = String::from_utf8(raw).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let summary: HostSummary = serde_json::from_str(body).unwrap();

            HostFacts {
                http_200: head.starts_with("HTTP/1.1 200 "),
                backend_name: summary.backend.name,
                api_version: summary.api_version,
                active_slots: summary.active_slots,
                active_sandbox_runs: summary.active_sandbox_runs,
                active_stack_units: summary.active_stack_units,
                has_capacity: summary.capacity.is_some(),
                firewall_rule_count: summary.firewall_rules.len(),
                has_arsonist_table: summary
                    .firewall_rules
                    .iter()
                    .any(|r| r.table == "ip arsonist"),
                leaks_secret: text.contains(secret_marker),
            }
        }
        fn check(
            HostFacts {
                http_200,
                backend_name,
                api_version,
                active_slots,
                active_sandbox_runs,
                active_stack_units,
                has_capacity,
                firewall_rule_count,
                has_arsonist_table,
                leaks_secret,
            }: HostFacts,
        ) -> Result<(), String> {
            if !http_200 {
                return Err("GET /v1/host did not return HTTP 200".into());
            }
            if backend_name != "firecracker" || api_version != API_VERSION {
                return Err(format!(
                    "unexpected backend {backend_name} or API version {api_version}"
                ));
            }
            if active_slots != 2 || active_sandbox_runs != 3 || active_stack_units != 3 {
                return Err(format!(
                    "unexpected counts: slots={active_slots} runs={active_sandbox_runs} stacks={active_stack_units}"
                ));
            }
            if !has_capacity || firewall_rule_count == 0 || !has_arsonist_table {
                return Err("missing capacity or managed nftables rules".into());
            }
            if leaks_secret {
                return Err("GET /v1/host leaked configured secret material".into());
            }
            Ok(())
        }
        check(produce())
    }
}
