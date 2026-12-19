//! What crosses the daemon's wire: run requests, the events and outcome of
//! a run, and the daemon's health and listings.

use std::{collections::BTreeMap, fmt};

use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::Labels;

pub use arsonist_boot::GuestEndpoint;

const MAX_VOLUME_NAME: usize = 64;
const DEFAULT_VOLUME_MIB: u64 = 1024;

/// One run of a command in a fresh microVM. Build one with [`RunRequest::new`]
/// and struct update syntax, so that fields added later keep their defaults.
/// Its `Debug` leaves out the environment's values and the files' contents.
// [spec:ars:req:sandbox.run]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub env: IndexMap<String, String>,
    #[serde(default)]
    pub files: Vec<InlineFile>,
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    #[serde(default)]
    pub bridges: Vec<BridgeSpec>,
    #[serde(default)]
    pub network: NetworkMode,
    #[serde(default = "default_stdio")]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// The size of the run's scratch disk; the sandbox's `scratch` unless
    /// set, and never more.
    // [spec:ars:req:sandbox.run.scratch]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_mib: Option<u64>,
    /// Returned unchanged in the run's `started` event and in listings.
    // [spec:ars:req:sandbox.run.labels]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: Labels,
    /// Keep the run going when its client disconnects, with its events
    /// kept for the client to re-attach to. Detached runs stream NDJSON.
    // [spec:ars:req:sandbox.run.detach]
    #[serde(default, skip_serializing_if = "is_false")]
    pub detach: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

// [spec:ars:req:sandbox.run.secrets-at-rest+1]
impl fmt::Debug for RunRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunRequest")
            .field("image", &self.image)
            .field("platform", &self.platform)
            .field("command", &self.command)
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("files", &self.files)
            .field("volumes", &self.volumes)
            .field("bridges", &self.bridges)
            .field("network", &self.network)
            .field("stdio", &self.stdio)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("timeout_secs", &self.timeout_secs)
            .field("scratch_mib", &self.scratch_mib)
            .field("labels", &self.labels)
            .field("detach", &self.detach)
            .finish()
    }
}

fn default_stdio() -> bool {
    true
}

impl RunRequest {
    /// A run of `image`'s own command with the daemon's defaults: egress
    /// networking, stdio carried, and nothing else set.
    pub fn new(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            platform: None,
            command: None,
            env: IndexMap::new(),
            files: Vec::new(),
            volumes: Vec::new(),
            bridges: Vec::new(),
            network: NetworkMode::default(),
            stdio: default_stdio(),
            vcpus: None,
            memory_mib: None,
            timeout_secs: None,
            scratch_mib: None,
            labels: Labels::new(),
            detach: false,
        }
    }
}

/// A file written into the guest before its command starts, given as text
/// or as base64. Its `Debug` leaves out the contents.
// [spec:ars:req:sandbox.run]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineFile {
    pub guest_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    #[serde(default = "default_file_mode")]
    pub mode: u32,
}

fn default_file_mode() -> u32 {
    0o644
}

// [spec:ars:req:sandbox.run.secrets-at-rest+1]
impl fmt::Debug for InlineFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InlineFile")
            .field("guest_path", &self.guest_path)
            .field("mode", &format_args!("{:o}", self.mode))
            .finish_non_exhaustive()
    }
}

impl InlineFile {
    /// Sent as base64, so `data` need not be text.
    pub fn new(guest_path: impl Into<String>, data: &[u8], mode: u32) -> Self {
        Self {
            guest_path: guest_path.into(),
            content: None,
            content_base64: Some(STANDARD.encode(data)),
            mode,
        }
    }

    /// The file's bytes, from whichever of its two contents it sets.
    pub fn data(&self) -> Result<Vec<u8>> {
        match (&self.content, &self.content_base64) {
            (Some(text), None) => Ok(text.as_bytes().to_vec()),
            // The decoder's error quotes the content where it stopped.
            // [spec:ars:req:sandbox.run.secrets-at-rest+1]
            (None, Some(b64)) => STANDARD.decode(b64).map_err(|_| {
                anyhow::anyhow!(
                    "file {:?}: content_base64 is not valid base64",
                    self.guest_path
                )
            }),
            (Some(_), Some(_)) => bail!(
                "file {:?}: set content or content_base64, not both",
                self.guest_path
            ),
            (None, None) => bail!(
                "file {:?}: content or content_base64 is required",
                self.guest_path
            ),
        }
    }
}

/// A named volume mounted at `guest_path`, created at `size_mib` if new.
// [spec:ars:req:sandbox.volumes+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    pub name: String,
    pub guest_path: String,
    #[serde(default = "default_volume_mib")]
    pub size_mib: u64,
}

fn default_volume_mib() -> u64 {
    DEFAULT_VOLUME_MIB
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub name: String,
    pub bytes: u64,
    pub locked: bool,
}

/// Whether `name` may name a volume: it becomes a file name on the host
/// and a part of a request's path.
// [spec:ars:req:sandbox.volumes+1]
pub fn validate_volume_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_VOLUME_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "volume name {name:?}: use 1..={MAX_VOLUME_NAME} lowercase ASCII letters, digits, hyphens or underscores"
    );
    Ok(())
}

/// Whether `id` may name a run in a request's path, as the daemon's
/// `run-<n>-<lease>` IDs do.
pub fn validate_run_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "run id {id:?}: use 1..=128 ASCII letters, digits, hyphens or underscores"
    );
    Ok(())
}

/// Caller request binding a host allowlisted bridge name to a guest endpoint.
// [spec:ars:req:sandbox.bridges+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeSpec {
    pub name: String,
    pub guest: GuestEndpoint,
}

// [spec:ars:req:sandbox.network]
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkMode {
    None,
    #[default]
    Egress,
    Allowlist {
        #[serde(default)]
        cidrs: Vec<String>,
        #[serde(default)]
        hosts: Vec<String>,
    },
}

/// One line of a run's NDJSON stream. Output is base64.
// [spec:ars:req:sandbox.daemon]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunEvent {
    Started(Started),
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exited {
        code: i32,
        timed_out: bool,
        cancelled: bool,
    },
    Error {
        message: String,
    },
    /// Events `from` up to `to` (not included) were dropped from a detached
    /// run's buffer before the client re-attached for them.
    // [spec:ars:req:sandbox.run.detach]
    Dropped {
        from: u64,
        to: u64,
    },
}

/// A line of a run's NDJSON stream with its number, from 0 for `started`.
/// Re-attaching to a detached run from a number replays the events kept
/// from there on; a `dropped` event has no number of its own.
// [spec:ars:req:sandbox.run.detach]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumberedEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<u64>,
    #[serde(flatten)]
    pub event: RunEvent,
}

/// A run that has started, told before its guest runs anything: its ID,
/// the labels its request carried, and the generations it boots. A framed
/// run's `101` answer carries it as JSON in `X-Arsonist-Started`.
// [spec:ars:req:sandbox.run.labels]
// [spec:ars:req:sandbox.daemon.images]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Started {
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: Labels,
    /// The pinned image the run boots, `registry/repository@sha256:…`, or
    /// a local image's generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// The pinned kernel a Linux run boots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub timed_out: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRunInfo {
    pub id: String,
    pub image: String,
    pub slot: String,
    pub started_at_unix: u64,
    /// The daemon peer that started the run, unless a system principal or
    /// trusted peer did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Tenant>,
    // [spec:ars:req:sandbox.run.labels]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: Labels,
    // [spec:ars:req:sandbox.run.detach]
    #[serde(default, skip_serializing_if = "is_false")]
    pub detached: bool,
}

/// A daemon peer that runs and volumes belong to, named by a path-safe key:
/// `uid-<n>` for a Unix peer, its SID for a Windows one.
// [spec:ars:req:sandbox.daemon.trust-domain]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Tenant(String);

impl Tenant {
    pub fn uid(uid: u32) -> Self {
        Self(format!("uid-{uid}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Tenant {
    type Error = anyhow::Error;

    fn try_from(key: String) -> Result<Self> {
        ensure!(
            !key.is_empty()
                && key.len() <= 200
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "{key:?} names no UID or SID"
        );
        Ok(Self(key))
    }
}

impl From<Tenant> for String {
    fn from(tenant: Tenant) -> Self {
        tenant.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:def:sandbox.client/test]
    #[test]
    fn requests_keep_their_wire_form() {
        let request = RunRequest {
            command: Some(vec!["/bin/true".into()]),
            ..RunRequest::new("ghcr.io/example/ci:1")
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "image": "ghcr.io/example/ci:1",
                "command": ["/bin/true"],
                "env": {},
                "files": [],
                "volumes": [],
                "bridges": [],
                "network": {"mode": "egress"},
                "stdio": true,
            })
        );
        let parsed: RunRequest = serde_json::from_str(r#"{"image":"x"}"#).unwrap();
        assert_eq!(parsed, RunRequest::new("x"));
        assert!(serde_json::from_str::<RunRequest>(r#"{"image":"x","nope":1}"#).is_err());
    }

    // [spec:ars:def:sandbox.client/test]
    #[test]
    fn inline_files_hold_one_content() {
        let file = InlineFile::new("/etc/x", b"\x00bytes", 0o600);
        assert_eq!(file.data().unwrap(), b"\x00bytes");
        let text = InlineFile {
            content: Some("hi".into()),
            content_base64: None,
            ..file.clone()
        };
        assert_eq!(text.data().unwrap(), b"hi");
        let both = InlineFile {
            content: Some("hi".into()),
            ..file.clone()
        };
        assert!(both.data().is_err());
        let neither = InlineFile {
            content_base64: None,
            ..file
        };
        assert!(neither.data().is_err());
    }

    // [spec:ars:req:sandbox.run.detach/test]
    #[test]
    fn events_carry_their_numbers_beside_them() {
        let event = NumberedEvent {
            n: Some(3),
            event: RunEvent::Stdout {
                data: "aGk=".into(),
            },
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"n": 3, "type": "stdout", "data": "aGk="})
        );
        let unnumbered: NumberedEvent =
            serde_json::from_str(r#"{"type":"dropped","from":1,"to":4}"#).unwrap();
        assert_eq!(unnumbered.n, None);
        assert_eq!(unnumbered.event, RunEvent::Dropped { from: 1, to: 4 });
        let old: RunEvent = serde_json::from_value(json).unwrap();
        assert_eq!(
            old, event.event,
            "a client that ignores numbers still reads events"
        );
    }

    // [spec:ars:req:sandbox.daemon.trust-domain/test]
    #[test]
    fn tenant_keys_are_path_safe() {
        assert_eq!(Tenant::uid(1000).as_str(), "uid-1000");
        let sid = "S-1-5-21-100-200-300-1001";
        assert_eq!(Tenant::try_from(sid.to_owned()).unwrap().as_str(), sid);
        for bad in ["", "..", "uid-1/..", "S-1-5 21", "a\\b", &"x".repeat(201)] {
            assert!(Tenant::try_from(bad.to_owned()).is_err(), "{bad:?}");
        }
        let json = serde_json::to_string(&Tenant::uid(7)).unwrap();
        assert_eq!(json, "\"uid-7\"");
        assert!(serde_json::from_str::<Tenant>("\"../x\"").is_err());
    }

    // [spec:ars:req:sandbox.volumes+1/test]
    #[test]
    fn volume_names_stay_path_safe() {
        assert!(validate_volume_name("tenant_a-1").is_ok());
        for bad in ["", "A", "a b", "../x", "a\r\nb", &"x".repeat(65)] {
            assert!(validate_volume_name(bad).is_err(), "{bad:?}");
        }
    }

    // [spec:ars:def:sandbox.client/test]
    #[test]
    fn run_ids_cannot_reshape_a_request() {
        assert!(validate_run_id("run-12-sandbox-3").is_ok());
        for bad in [
            "",
            "run 1",
            "run/../x",
            "run-1?force=1",
            "a\r\nHost: x",
            &"r".repeat(129),
        ] {
            assert!(validate_run_id(bad).is_err(), "{bad:?}");
        }
    }
}
