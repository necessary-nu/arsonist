//! Versioned `/v1` wire types and transport-neutral client for remote host
//! control (host summary, stacks, releases, builds, mesh, volumes, and exec).

use std::fmt;

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{BackendStatus, Capacity, DaemonError, HealthStatus, Problem, UnsupportedDaemon};

// [spec:ars:def:remote.api]
pub const IROH_CONTROL_ALPN: &[u8] = b"arsonist/control/v1";

pub const TAILSCALE_USER_HEADER: &str = "Tailscale-User-Login";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Delete,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

// [spec:ars:def:remote.api]
pub trait RemoteTransport {
    fn exchange(
        &self,
        method: HttpMethod,
        path_and_query: &str,
        body: Option<&[u8]>,
    ) -> Result<RawResponse>;

    fn stream(
        &self,
        method: HttpMethod,
        path_and_query: &str,
        body: Option<&[u8]>,
        on_line: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<u16>;
}

// [spec:ars:def:remote.api]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedFirewallRule {
    pub table: String,
    pub chain: String,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

// [spec:ars:def:remote.api]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSummary {
    pub version: String,
    pub api_version: u32,
    pub min_client_api_version: u32,
    pub backend: BackendStatus,
    pub active_slots: usize,
    pub active_sandbox_runs: usize,
    pub active_stack_units: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<Capacity>,
    #[serde(default)]
    pub firewall_rules: Vec<ManagedFirewallRule>,
    #[serde(default)]
    pub problems: Vec<Problem>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeployStrategy {
    #[default]
    Replace,
    Overlap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackUnitKind {
    Service,
    Job,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_release: Option<u64>,
    pub unit_count: usize,
    pub ready_units: usize,
    #[serde(default)]
    pub deploy_strategy: DeployStrategy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SecretSource {
    EnvFile { path: String },
    OpenBao { path: String, key: String },
    PlainEnv,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    pub name: String,
    pub source: SecretSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleRouteInfo {
    pub unit: String,
    pub local_port: u16,
    pub route: String,
    #[serde(default)]
    pub funnel: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackUnitInfo {
    pub name: String,
    pub kind: StackUnitKind,
    pub state: String,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub image: String,
    #[serde(default)]
    pub publishes: Vec<String>,
    #[serde(default)]
    pub deploy: DeployStrategy,
}

// [spec:ars:def:remote.api]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackDetail {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_release: Option<u64>,
    #[serde(default)]
    pub units: Vec<StackUnitInfo>,
    #[serde(default)]
    pub env_refs: Vec<SecretRef>,
    #[serde(default)]
    pub tailscale_routes: Vec<TailscaleRouteInfo>,
    pub resolved_definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackUpRequest {
    pub stack_styx: String,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub wait: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackLifecycleAction {
    Down,
    Start,
    Stop,
    Restart,
}

impl StackLifecycleAction {
    pub const fn path_segment(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackActionRequest {
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub volumes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OverlapPhase {
    Booting,
    Ready,
    Cutover,
    Draining,
    Complete,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum StackUpEvent {
    Overlap {
        unit: String,
        slot: String,
        phase: OverlapPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    UnitState {
        unit: String,
        state: String,
        ready: bool,
    },
    Release {
        release: u64,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackLogEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    pub line: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StackLogsQuery {
    pub unit: Option<String>,
    pub follow: bool,
    pub since: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackReleaseInfo {
    pub release: u64,
    pub created_at: String,
    #[serde(default)]
    pub deploy: DeployStrategy,
    #[serde(default)]
    pub image_digests: IndexMap<String, String>,
    pub definition_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackDiff {
    pub stack: String,
    pub from_release: u64,
    pub to_release: u64,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackRollbackRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackExecRequest {
    pub unit: String,
    pub command: Vec<String>,
    pub cols: u16,
    pub rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "kebab-case")]
pub enum ExecFrame {
    Input { data_b64: String },
    Output { data_b64: String },
    Resize { cols: u16, rows: u16 },
    Exit { code: i32 },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRequest {
    pub recipe_styx: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default)]
    pub args: IndexMap<String, String>,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub load: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuildState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSummary {
    pub id: String,
    pub image: String,
    pub state: BuildState,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildStepStatus {
    pub name: String,
    pub cached: bool,
    pub duration_ms: u64,
    pub state: BuildState,
}

// [spec:ars:def:remote.api]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDetail {
    pub summary: BuildSummary,
    #[serde(default)]
    pub steps: Vec<BuildStepStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_styx: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum BuildEvent {
    StepStarted {
        step: String,
    },
    StepLog {
        step: String,
        line: String,
    },
    StepFinished {
        step: String,
        cached: bool,
        duration_ms: u64,
        ok: bool,
    },
    Completed {
        digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lock_styx: Option<String>,
    },
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNetworkInfo {
    pub name: String,
    pub cidr: String,
    pub member_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeshCarriage {
    IrohDirect,
    IrohRelay,
    WireGuard,
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerInfo {
    pub name: String,
    pub endpoint_id: String,
    pub carriage: MeshCarriage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub alive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancedNameInfo {
    pub network: String,
    pub name: String,
    pub address: String,
    pub healthy_members: usize,
    pub total_members: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsPublishRoute {
    pub port: u16,
    pub server_name: String,
    pub stack: String,
    pub unit: String,
    #[serde(default)]
    pub default: bool,
}

// [spec:ars:def:remote.api]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub networks: Vec<MeshNetworkInfo>,
    #[serde(default)]
    pub peers: Vec<MeshPeerInfo>,
    #[serde(default)]
    pub balanced_names: Vec<BalancedNameInfo>,
    #[serde(default)]
    pub tls_routes: Vec<TlsPublishRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeBackupRequest {
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeBackupResult {
    pub snapshot: String,
    pub bytes_uploaded: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeRestoreRequest {
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub snapshot: String,
}

// [spec:ars:def:remote.api]
pub struct RemoteClient<T> {
    transport: T,
    verified: std::sync::OnceLock<()>,
}

impl<T: fmt::Debug> fmt::Debug for RemoteClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClient")
            .field("transport", &self.transport)
            .field("verified", &self.verified.get().is_some())
            .finish()
    }
}

impl<T: RemoteTransport> RemoteClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            verified: std::sync::OnceLock::new(),
        }
    }

    pub fn health(&self) -> Result<HealthStatus> {
        let resp = self
            .transport
            .exchange(HttpMethod::Get, "/v1/health", None)?;
        let health: HealthStatus = decode_json(&resp)?;
        if !health.supported() {
            return Err(UnsupportedDaemon { health }.into());
        }
        let _ = self.verified.set(());
        Ok(health)
    }

    fn require_supported(&self) -> Result<()> {
        if self.verified.get().is_none() {
            self.health()?;
        }
        Ok(())
    }

    fn get_json<R: DeserializeOwned>(&self, path_and_query: &str) -> Result<R> {
        self.require_supported()?;
        let resp = self
            .transport
            .exchange(HttpMethod::Get, path_and_query, None)?;
        decode_json(&resp)
    }

    fn post_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
    ) -> Result<R> {
        self.require_supported()?;
        let encoded = serde_json::to_vec(body)?;
        let resp = self
            .transport
            .exchange(HttpMethod::Post, path_and_query, Some(&encoded))?;
        decode_json(&resp)
    }

    fn stream_ndjson<E: DeserializeOwned>(
        &self,
        method: HttpMethod,
        path_and_query: &str,
        body: Option<&[u8]>,
        mut on_event: impl FnMut(E) -> Result<()>,
    ) -> Result<()> {
        self.require_supported()?;
        let mut handler = |line: &str| -> Result<()> {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            let event: E = serde_json::from_str(trimmed)
                .with_context(|| format!("decoding NDJSON event from {path_and_query}"))?;
            on_event(event)
        };
        let status = self
            .transport
            .stream(method, path_and_query, body, &mut handler)?;
        if !(200..300).contains(&status) {
            return Err(DaemonError {
                status,
                message: format!("stream {path_and_query} returned HTTP {status}"),
            }
            .into());
        }
        Ok(())
    }

    // [spec:ars:def:remote.api]
    pub fn host(&self) -> Result<HostSummary> {
        self.get_json("/v1/host")
    }

    // [spec:ars:def:remote.api]
    pub fn list_stacks(&self) -> Result<Vec<StackSummary>> {
        self.get_json("/v1/stacks")
    }

    pub fn stack(&self, name: &str) -> Result<StackDetail> {
        validate_segment("stack", name)?;
        self.get_json(&format!("/v1/stacks/{name}"))
    }

    pub fn stack_up(
        &self,
        name: &str,
        request: &StackUpRequest,
        on_event: impl FnMut(StackUpEvent) -> Result<()>,
    ) -> Result<()> {
        validate_segment("stack", name)?;
        let encoded = serde_json::to_vec(request)?;
        self.stream_ndjson(
            HttpMethod::Post,
            &format!("/v1/stacks/{name}/up"),
            Some(&encoded),
            on_event,
        )
    }

    pub fn stack_action(
        &self,
        name: &str,
        action: StackLifecycleAction,
        request: &StackActionRequest,
    ) -> Result<()> {
        validate_segment("stack", name)?;
        self.require_supported()?;
        let encoded = serde_json::to_vec(request)?;
        let path = format!("/v1/stacks/{name}/{}", action.path_segment());
        let resp = self
            .transport
            .exchange(HttpMethod::Post, &path, Some(&encoded))?;
        ensure_ok(&resp)
    }

    pub fn stack_logs(
        &self,
        name: &str,
        query: &StackLogsQuery,
        on_event: impl FnMut(StackLogEvent) -> Result<()>,
    ) -> Result<()> {
        validate_segment("stack", name)?;
        let mut path = format!("/v1/stacks/{name}/logs");
        let mut sep = '?';
        if let Some(unit) = &query.unit {
            validate_segment("unit", unit)?;
            path.push(sep);
            sep = '&';
            path.push_str("unit=");
            path.push_str(unit);
        }
        if query.follow {
            path.push(sep);
            sep = '&';
            path.push_str("follow=1");
        }
        if let Some(since) = &query.since {
            ensure!(
                !since.contains(['\r', '\n']),
                "invalid control character in since query"
            );
            path.push(sep);
            path.push_str("since=");
            push_percent_encoded(&mut path, since);
        }
        self.stream_ndjson(HttpMethod::Get, &path, None, on_event)
    }

    pub fn stack_releases(&self, name: &str) -> Result<Vec<StackReleaseInfo>> {
        validate_segment("stack", name)?;
        self.get_json(&format!("/v1/stacks/{name}/releases"))
    }

    pub fn stack_diff(&self, name: &str, from_release: u64, to_release: u64) -> Result<StackDiff> {
        validate_segment("stack", name)?;
        self.get_json(&format!(
            "/v1/stacks/{name}/diff?from={from_release}&to={to_release}"
        ))
    }

    pub fn stack_rollback(
        &self,
        name: &str,
        request: &StackRollbackRequest,
        on_event: impl FnMut(StackUpEvent) -> Result<()>,
    ) -> Result<()> {
        validate_segment("stack", name)?;
        let encoded = serde_json::to_vec(request)?;
        self.stream_ndjson(
            HttpMethod::Post,
            &format!("/v1/stacks/{name}/rollback"),
            Some(&encoded),
            on_event,
        )
    }

    // [spec:ars:def:remote.api]
    pub fn start_build(&self, request: &BuildRequest) -> Result<BuildSummary> {
        self.post_json("/v1/builds", request)
    }

    pub fn list_builds(&self) -> Result<Vec<BuildSummary>> {
        self.get_json("/v1/builds")
    }

    pub fn build(&self, id: &str) -> Result<BuildDetail> {
        validate_segment("build id", id)?;
        self.get_json(&format!("/v1/builds/{id}"))
    }

    pub fn build_events(
        &self,
        id: &str,
        on_event: impl FnMut(BuildEvent) -> Result<()>,
    ) -> Result<()> {
        validate_segment("build id", id)?;
        self.stream_ndjson(
            HttpMethod::Get,
            &format!("/v1/builds/{id}/events"),
            None,
            on_event,
        )
    }

    // [spec:ars:def:remote.api]
    pub fn mesh(&self) -> Result<MeshSnapshot> {
        self.get_json("/v1/mesh")
    }

    pub fn backup_volume(
        &self,
        stack: &str,
        volume: &str,
        request: &VolumeBackupRequest,
    ) -> Result<VolumeBackupResult> {
        validate_segment("stack", stack)?;
        validate_segment("volume", volume)?;
        self.post_json(
            &format!("/v1/stacks/{stack}/volumes/{volume}/backup"),
            request,
        )
    }

    pub fn restore_volume(
        &self,
        stack: &str,
        volume: &str,
        request: &VolumeRestoreRequest,
    ) -> Result<()> {
        validate_segment("stack", stack)?;
        validate_segment("volume", volume)?;
        self.require_supported()?;
        let encoded = serde_json::to_vec(request)?;
        let resp = self.transport.exchange(
            HttpMethod::Post,
            &format!("/v1/stacks/{stack}/volumes/{volume}/restore"),
            Some(&encoded),
        )?;
        ensure_ok(&resp)
    }
}

fn ensure_ok(resp: &RawResponse) -> Result<()> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    Err(DaemonError::from_body(resp.status, &resp.body).into())
}

fn decode_json<T: DeserializeOwned>(resp: &RawResponse) -> Result<T> {
    ensure_ok(resp)?;
    serde_json::from_slice(&resp.body).context("decoding JSON response from daemon")
}

pub fn validate_segment(label: &str, value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{label} must not be empty");
    ensure!(value.len() <= 64, "{label} {value:?} exceeds 64 bytes");
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || value == "."
        || value == ".."
    {
        bail!("{label} {value:?} contains invalid path characters");
    }
    Ok(())
}

fn push_percent_encoded(out: &mut String, value: &str) {
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{API_VERSION, MIN_CLIENT_API_VERSION};

    struct MockTransport {
        health: HealthStatus,
        paths: Arc<Mutex<Vec<String>>>,
        stream_lines: Vec<String>,
    }

    impl MockTransport {
        fn new(health: HealthStatus, stream_lines: Vec<String>) -> (Self, Arc<Mutex<Vec<String>>>) {
            let paths = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    health,
                    paths: Arc::clone(&paths),
                    stream_lines,
                },
                paths,
            )
        }

        fn sample_host() -> HostSummary {
            HostSummary {
                version: "0.2.0".into(),
                api_version: API_VERSION,
                min_client_api_version: MIN_CLIENT_API_VERSION,
                backend: BackendStatus {
                    name: "firecracker".into(),
                    kernel: None,
                    init: None,
                },
                active_slots: 2,
                active_sandbox_runs: 1,
                active_stack_units: 4,
                capacity: None,
                firewall_rules: vec![ManagedFirewallRule {
                    table: "ip arsonist_stacks".into(),
                    chain: "forward".into(),
                    rule: "iifname \"arsvc*\" drop".into(),
                    comment: Some("default deny".into()),
                }],
                problems: vec![],
            }
        }

        fn sample_stack_detail() -> StackDetail {
            StackDetail {
                name: "cicada".into(),
                active_release: Some(4),
                units: vec![StackUnitInfo {
                    name: "web".into(),
                    kind: StackUnitKind::Service,
                    state: "running".into(),
                    ready: true,
                    active_slot: Some("b".into()),
                    staging_slot: None,
                    address: Some("172.31.0.2".into()),
                    image: "ghcr.io/necessary-nu/cicada@sha256:abc".into(),
                    publishes: vec!["443/tls".into()],
                    deploy: DeployStrategy::Overlap,
                }],
                env_refs: vec![SecretRef {
                    name: "DB_PASSWORD".into(),
                    source: SecretSource::OpenBao {
                        path: "kv/data/cicada".into(),
                        key: "db_password".into(),
                    },
                    digest_sha256: Some("deadbeef".into()),
                }],
                tailscale_routes: vec![TailscaleRouteInfo {
                    unit: "web".into(),
                    local_port: 8080,
                    route: "https://cicada.ts.net/".into(),
                    funnel: false,
                }],
                resolved_definition: "name cicada\n".into(),
            }
        }

        fn sample_mesh() -> MeshSnapshot {
            MeshSnapshot {
                endpoint_id: Some("ed25519-node-a".into()),
                networks: vec![MeshNetworkInfo {
                    name: "garage".into(),
                    cidr: "10.200.0.0/16".into(),
                    member_count: 3,
                }],
                peers: vec![MeshPeerInfo {
                    name: "pve-02".into(),
                    endpoint_id: "ed25519-node-b".into(),
                    carriage: MeshCarriage::WireGuard,
                    rtt_ms: Some(1),
                    alive: true,
                }],
                balanced_names: vec![BalancedNameInfo {
                    network: "garage".into(),
                    name: "s3.garage".into(),
                    address: "10.200.255.1".into(),
                    healthy_members: 3,
                    total_members: 3,
                }],
                tls_routes: vec![TlsPublishRoute {
                    port: 443,
                    server_name: "cicada.necessary.nu".into(),
                    stack: "cicada".into(),
                    unit: "web".into(),
                    default: false,
                }],
            }
        }
    }

    impl RemoteTransport for MockTransport {
        fn exchange(
            &self,
            method: HttpMethod,
            path_and_query: &str,
            _body: Option<&[u8]>,
        ) -> Result<RawResponse> {
            self.paths.lock().unwrap().push(path_and_query.to_owned());
            let json = match (method, path_and_query) {
                (HttpMethod::Get, "/v1/health") => serde_json::to_vec(&self.health)?,
                (HttpMethod::Get, "/v1/host") => serde_json::to_vec(&Self::sample_host())?,
                (HttpMethod::Get, "/v1/stacks") => serde_json::to_vec(&vec![StackSummary {
                    name: "cicada".into(),
                    active_release: Some(4),
                    unit_count: 1,
                    ready_units: 1,
                    deploy_strategy: DeployStrategy::Overlap,
                }])?,
                (HttpMethod::Get, "/v1/stacks/cicada") => {
                    serde_json::to_vec(&Self::sample_stack_detail())?
                }
                (HttpMethod::Get, "/v1/stacks/cicada/releases") => {
                    let mut digests = IndexMap::new();
                    digests.insert("web".into(), "sha256:abc".into());
                    serde_json::to_vec(&vec![StackReleaseInfo {
                        release: 4,
                        created_at: "2026-12-30T22:00:00Z".into(),
                        deploy: DeployStrategy::Overlap,
                        image_digests: digests,
                        definition_sha256: "cafebabe".into(),
                    }])?
                }
                (HttpMethod::Get, "/v1/stacks/cicada/diff?from=3&to=4") => {
                    serde_json::to_vec(&StackDiff {
                        stack: "cicada".into(),
                        from_release: 3,
                        to_release: 4,
                        unified_diff: "-old\n+new\n".into(),
                    })?
                }
                (HttpMethod::Post, "/v1/stacks/cicada/restart") => Vec::new(),
                (HttpMethod::Post, "/v1/builds") => serde_json::to_vec(&BuildSummary {
                    id: "b-150".into(),
                    image: "cicada".into(),
                    state: BuildState::Running,
                    started_at: "2026-12-30T22:00:00Z".into(),
                    finished_at: None,
                    digest: None,
                })?,
                (HttpMethod::Get, "/v1/builds") => serde_json::to_vec(&vec![BuildSummary {
                    id: "b-150".into(),
                    image: "cicada".into(),
                    state: BuildState::Succeeded,
                    started_at: "2026-12-30T22:00:00Z".into(),
                    finished_at: Some("2026-12-30T22:01:00Z".into()),
                    digest: Some("sha256:1234".into()),
                }])?,
                (HttpMethod::Get, "/v1/builds/b-150") => serde_json::to_vec(&BuildDetail {
                    summary: BuildSummary {
                        id: "b-150".into(),
                        image: "cicada".into(),
                        state: BuildState::Succeeded,
                        started_at: "2026-12-30T22:00:00Z".into(),
                        finished_at: Some("2026-12-30T22:01:00Z".into()),
                        digest: Some("sha256:1234".into()),
                    },
                    steps: vec![BuildStepStatus {
                        name: "compile".into(),
                        cached: false,
                        duration_ms: 4200,
                        state: BuildState::Succeeded,
                    }],
                    lock_styx: Some("version 1\n".into()),
                })?,
                (HttpMethod::Get, "/v1/mesh") => serde_json::to_vec(&Self::sample_mesh())?,
                (HttpMethod::Post, "/v1/stacks/cicada/volumes/pgdata/backup") => {
                    serde_json::to_vec(&VolumeBackupResult {
                        snapshot: "host/cicada/2026-12-30T22:00:00Z".into(),
                        bytes_uploaded: 65536,
                    })?
                }
                (HttpMethod::Post, "/v1/stacks/cicada/volumes/pgdata/restore") => Vec::new(),
                _ => {
                    return Ok(RawResponse {
                        status: 404,
                        body: br#"{"error":"not found"}"#.to_vec(),
                    });
                }
            };
            Ok(RawResponse {
                status: 200,
                body: json,
            })
        }

        fn stream(
            &self,
            _method: HttpMethod,
            path_and_query: &str,
            _body: Option<&[u8]>,
            on_line: &mut dyn FnMut(&str) -> Result<()>,
        ) -> Result<u16> {
            self.paths.lock().unwrap().push(path_and_query.to_owned());
            for line in &self.stream_lines {
                on_line(line)?;
            }
            Ok(200)
        }
    }

    fn supported_health() -> HealthStatus {
        HealthStatus {
            ok: true,
            version: "0.2.0".into(),
            api_version: API_VERSION,
            min_client_api_version: MIN_CLIENT_API_VERSION,
            active_runs: 0,
            ready: true,
            problems: vec![],
            backend: None,
            capacity: None,
        }
    }

    // [spec:ars:def:remote.api/test]
    #[test]
    fn remote_client_covers_endpoints_and_streams() -> Result<(), String> {
        struct RemoteApiFacts {
            alpn_ok: bool,
            host_backend: String,
            stack_count: usize,
            unit_count: usize,
            release_count: usize,
            diff_non_empty: bool,
            overlap_events: usize,
            log_events: usize,
            rollback_events: usize,
            build_step_count: usize,
            build_events: usize,
            mesh_peer_count: usize,
            backup_bytes: u64,
            exec_roundtrip_ok: bool,
            traversal_rejected: bool,
            unsupported_rejected: bool,
            health_checked_once: bool,
        }
        fn produce() -> RemoteApiFacts {
            let up_lines = vec![
                serde_json::to_string(&StackUpEvent::Overlap {
                    unit: "web".into(),
                    slot: "b".into(),
                    phase: OverlapPhase::Cutover,
                    detail: None,
                })
                .unwrap(),
                serde_json::to_string(&StackUpEvent::Release { release: 5 }).unwrap(),
            ];
            let (transport, calls) = MockTransport::new(supported_health(), up_lines);
            let client = RemoteClient::new(transport);

            let host = client.host().unwrap();
            let stacks = client.list_stacks().unwrap();
            let detail = client.stack("cicada").unwrap();
            let releases = client.stack_releases("cicada").unwrap();
            let diff = client.stack_diff("cicada", 3, 4).unwrap();
            client
                .stack_action(
                    "cicada",
                    StackLifecycleAction::Restart,
                    &StackActionRequest::default(),
                )
                .unwrap();

            let mut overlap = Vec::new();
            client
                .stack_up(
                    "cicada",
                    &StackUpRequest {
                        stack_styx: "name cicada\n".into(),
                        units: vec![],
                        wait: true,
                    },
                    |ev| {
                        overlap.push(ev);
                        Ok(())
                    },
                )
                .unwrap();

            let mut rollback = Vec::new();
            client
                .stack_rollback("cicada", &StackRollbackRequest { release: Some(3) }, |ev| {
                    rollback.push(ev);
                    Ok(())
                })
                .unwrap();

            let started = client
                .start_build(&BuildRequest {
                    recipe_styx: "images {}\n".into(),
                    image: Some("cicada".into()),
                    platform: None,
                    args: IndexMap::new(),
                    push: false,
                    load: true,
                })
                .unwrap();
            let _builds = client.list_builds().unwrap();
            let build_detail = client.build(&started.id).unwrap();
            let mesh = client.mesh().unwrap();
            let backup = client
                .backup_volume(
                    "cicada",
                    "pgdata",
                    &VolumeBackupRequest {
                        repository: "pbs@pbs-oslo:8007:backups".into(),
                        namespace: Some("prod".into()),
                        backup_id: None,
                    },
                )
                .unwrap();
            client
                .restore_volume(
                    "cicada",
                    "pgdata",
                    &VolumeRestoreRequest {
                        repository: "pbs@pbs-oslo:8007:backups".into(),
                        namespace: Some("prod".into()),
                        snapshot: backup.snapshot.clone(),
                    },
                )
                .unwrap();

            let traversal_rejected = client.stack("../etc").is_err();

            let (log_transport, _) = MockTransport::new(
                supported_health(),
                vec![
                    serde_json::to_string(&StackLogEvent {
                        timestamp: Some("2026-12-30T22:00:00Z".into()),
                        unit: "web".into(),
                        slot: Some("b".into()),
                        line: "listening".into(),
                    })
                    .unwrap(),
                ],
            );
            let log_client = RemoteClient::new(log_transport);
            let mut logs = Vec::new();
            log_client
                .stack_logs(
                    "cicada",
                    &StackLogsQuery {
                        unit: Some("web".into()),
                        follow: true,
                        since: Some("-1h".into()),
                    },
                    |ev| {
                        logs.push(ev);
                        Ok(())
                    },
                )
                .unwrap();

            let (build_ev_transport, _) = MockTransport::new(
                supported_health(),
                vec![
                    serde_json::to_string(&BuildEvent::StepStarted {
                        step: "compile".into(),
                    })
                    .unwrap(),
                ],
            );
            let build_ev_client = RemoteClient::new(build_ev_transport);
            let mut build_evs = Vec::new();
            build_ev_client
                .build_events("b-150", |ev| {
                    build_evs.push(ev);
                    Ok(())
                })
                .unwrap();

            let exec_req = StackExecRequest {
                unit: "web".into(),
                command: vec!["/bin/sh".into()],
                cols: 120,
                rows: 32,
                term: Some("xterm-256color".into()),
            };
            let exec_frame = ExecFrame::Resize { cols: 80, rows: 24 };
            let exec_roundtrip_ok =
                serde_json::from_slice::<StackExecRequest>(&serde_json::to_vec(&exec_req).unwrap())
                    .unwrap()
                    == exec_req
                    && serde_json::from_slice::<ExecFrame>(
                        &serde_json::to_vec(&exec_frame).unwrap(),
                    )
                    .unwrap()
                        == exec_frame;

            let mut old_health = supported_health();
            old_health.api_version = 1;
            let (bad_transport, _) = MockTransport::new(old_health, vec![]);
            let bad_client = RemoteClient::new(bad_transport);
            let unsupported_rejected = bad_client
                .host()
                .err()
                .and_then(|e| e.downcast::<UnsupportedDaemon>().ok())
                .is_some();

            let health_checked_once = calls
                .lock()
                .unwrap()
                .iter()
                .filter(|p| p.as_str() == "/v1/health")
                .count()
                == 1;

            RemoteApiFacts {
                alpn_ok: IROH_CONTROL_ALPN == b"arsonist/control/v1",
                host_backend: host.backend.name,
                stack_count: stacks.len(),
                unit_count: detail.units.len(),
                release_count: releases.len(),
                diff_non_empty: !diff.unified_diff.is_empty(),
                overlap_events: overlap.len(),
                log_events: logs.len(),
                rollback_events: rollback.len(),
                build_step_count: build_detail.steps.len(),
                build_events: build_evs.len(),
                mesh_peer_count: mesh.peers.len(),
                backup_bytes: backup.bytes_uploaded,
                exec_roundtrip_ok,
                traversal_rejected,
                unsupported_rejected,
                health_checked_once,
            }
        }
        fn check(
            RemoteApiFacts {
                alpn_ok,
                host_backend,
                stack_count,
                unit_count,
                release_count,
                diff_non_empty,
                overlap_events,
                log_events,
                rollback_events,
                build_step_count,
                build_events,
                mesh_peer_count,
                backup_bytes,
                exec_roundtrip_ok,
                traversal_rejected,
                unsupported_rejected,
                health_checked_once,
            }: RemoteApiFacts,
        ) -> Result<(), String> {
            if !alpn_ok {
                return Err("unexpected iroh control ALPN".into());
            }
            if host_backend != "firecracker" {
                return Err(format!("expected firecracker backend, got {host_backend}"));
            }
            if stack_count != 1 || unit_count != 1 || release_count != 1 || !diff_non_empty {
                return Err("stack endpoints did not decode expected payloads".into());
            }
            if overlap_events != 2 || log_events != 1 || rollback_events != 2 {
                return Err("stack streaming endpoints dropped events".into());
            }
            if build_step_count != 1 || build_events != 1 {
                return Err("build endpoints did not decode expected payloads".into());
            }
            if mesh_peer_count != 1 || backup_bytes != 65536 {
                return Err("mesh or volume backup payload mismatch".into());
            }
            if !exec_roundtrip_ok
                || !traversal_rejected
                || !unsupported_rejected
                || !health_checked_once
            {
                return Err("exec roundtrip, path validation, or version gate failed".into());
            }
            Ok(())
        }
        check(produce())
    }
}
