//! What `GET /v1/health` reports: the daemon's API version, whether its
//! backend could boot a run as it answers, and the room it has for runs.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The daemon API this crate speaks, raised on every incompatible change.
/// A daemon reports its own in [`HealthStatus::api_version`].
// [spec:ars:req:sandbox.daemon.api-version]
pub const API_VERSION: u32 = 2;

/// The oldest client API a daemon at [`API_VERSION`] serves: version 2 only
/// added to what version 1 sends and accepts.
// [spec:ars:req:sandbox.daemon.api-version]
pub const MIN_CLIENT_API_VERSION: u32 = 1;

/// The oldest daemon API this client uses: version 1 reports no readiness
/// and accepts none of the run settings version 2 added.
// [spec:ars:req:sandbox.daemon.api-version]
pub const MIN_DAEMON_API_VERSION: u32 = 2;

/// The request header naming the client's API version. A request without
/// it comes from a version 1 client.
pub const API_VERSION_HEADER: &str = "X-Arsonist-Api-Version";

fn first_api_version() -> u32 {
    1
}

/// The daemon's answer to `GET /v1/health`. A version 1 daemon sends only
/// `ok`, `version` and `active_runs`.
// [spec:ars:req:sandbox.daemon.api-version]
// [spec:ars:req:sandbox.daemon.readiness]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    /// The daemon answered.
    pub ok: bool,
    /// The daemon's arsonist version.
    pub version: String,
    #[serde(default = "first_api_version")]
    pub api_version: u32,
    #[serde(default = "first_api_version")]
    pub min_client_api_version: u32,
    /// The runs the caller may see.
    pub active_runs: usize,
    /// No problem keeps the backend from booting a run as it answers.
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub problems: Vec<Problem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<Capacity>,
}

impl HealthStatus {
    /// Whether this client can use the daemon: the daemon is new enough for
    /// the client, and still serves a client this old.
    // [spec:ars:req:sandbox.daemon.api-version]
    pub fn supported(&self) -> bool {
        self.api_version >= MIN_DAEMON_API_VERSION && self.min_client_api_version <= API_VERSION
    }
}

/// One thing that keeps the backend from booting a run, named by the check
/// that found it: `host`, `kernel`, `init` or `capacity`.
// [spec:ars:req:sandbox.daemon.readiness]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub check: String,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.check, self.message)
    }
}

/// The backend, and on Linux the kernel and guest init a run would boot.
// [spec:ars:req:sandbox.daemon.readiness]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    /// As `backend` in the configuration: `firecracker`, `crabapple`,
    /// `windows-container`, `windows-hyperv` or `windows-kvm`.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init: Option<InitStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelStatus {
    /// The kernel image the configuration names.
    pub image: String,
    /// The generation a run would boot, `registry/repository@sha256:…`;
    /// none before the kernel is converted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitStatus {
    pub path: String,
    /// The init's SHA-256, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The boot protocol it speaks, when it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_protocol: Option<u32>,
    /// What `boot_protocol` must be for a run to boot.
    pub expected_boot_protocol: u32,
}

/// The room the daemon has for runs, and what one run may ask for.
// [spec:ars:req:sandbox.daemon.readiness]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    /// Runs the daemon boots at once, across all its peers.
    pub max_concurrent: u32,
    /// The runs the caller may see.
    pub active_runs: usize,
    /// Every peer's runs, told only to a system principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_runs_total: Option<usize>,
    pub max_vcpus: u32,
    pub max_memory_mib: u64,
    pub max_scratch_mib: u64,
}

/// A daemon whose API this client does not support. The client sends it
/// nothing after asking for its health.
// [spec:ars:req:sandbox.daemon.api-version]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedDaemon {
    pub health: HealthStatus,
}

impl fmt::Display for UnsupportedDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = &self.health;
        write!(
            f,
            "the daemon (arsonist {}) speaks API {} and serves clients from API {}; \
             this client speaks API {API_VERSION} and needs a daemon of API {MIN_DAEMON_API_VERSION} or later",
            h.version, h.api_version, h.min_client_api_version
        )
    }
}

impl std::error::Error for UnsupportedDaemon {}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.daemon.api-version/test]
    #[test]
    fn a_first_daemon_is_unsupported() {
        let v1: HealthStatus =
            serde_json::from_str(r#"{"ok":true,"version":"0.1.0","active_runs":0}"#).unwrap();
        assert_eq!((v1.api_version, v1.min_client_api_version), (1, 1));
        assert!(!v1.ready && v1.problems.is_empty());
        assert!(!v1.supported());

        let current = HealthStatus {
            api_version: API_VERSION,
            min_client_api_version: MIN_CLIENT_API_VERSION,
            ..v1.clone()
        };
        assert!(current.supported());
        let newer_compatible = HealthStatus {
            api_version: API_VERSION + 1,
            ..current.clone()
        };
        assert!(newer_compatible.supported());
        let drops_us = HealthStatus {
            api_version: API_VERSION + 1,
            min_client_api_version: API_VERSION + 1,
            ..current
        };
        assert!(!drops_us.supported());
        let err = UnsupportedDaemon { health: v1 }.to_string();
        assert!(err.contains("speaks API 1"), "{err}");
    }
}
