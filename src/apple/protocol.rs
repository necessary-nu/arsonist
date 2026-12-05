//! What a macOS guest and its host say to each other. Both ends are one
//! build.
//!
//! The guest listens on [`CONTROL_PORT`], and the host connects from the
//! gateway and sends one [`ToGuest::Job`] line, then the job's files as a
//! tar of [`Job::files`] bytes. The guest answers [`ToHost::Started`] once
//! the agent runs and [`ToHost::Exited`] when it is done, after which the
//! host powers the VM off. The host may send [`ToGuest::Drain`] at any point
//! after the job. For each client of its ssh agent socket the guest sends
//! [`ToHost::SshAgent`], and the host connects to its [`SSH_AGENT_PORT`] to
//! carry that client to the host's agent.

use std::{fs::File, io::Read};

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::{
    protocol::VmInfo,
    sandbox::{io::GuestEndpoint, volumes::GuestVolume},
};

/// Unprivileged: macOS lets only root bind a lower port to an address.
pub const CONTROL_PORT: u16 = 27222;
pub const SSH_AGENT_PORT: u16 = 27223;
pub const STDIO_PORT: u16 = 27224;
pub const BRIDGE_PORT: u16 = 27225;
/// The cache disk's APFS volume, as the guest finds it mounted.
pub const CACHE_VOLUME: &str = "arsonist-cache";
/// The directory on the cache volume the guest user can write.
pub const CACHE_DATA: &str = "data";
/// Marker file at an APFS volume root that tells Spotlight (`mds`) not to index it.
pub const SPOTLIGHT_OPT_OUT: &str = ".metadata_never_index";
const ENTROPY_SEED_BYTES: usize = 64;

/// Read fresh cryptographic bytes from the host for reseeding a restored guest.
pub fn fresh_entropy_seed() -> Result<String> {
    let mut bytes = [0u8; ENTROPY_SEED_BYTES];
    File::open("/dev/urandom")
        .context("opening /dev/urandom")?
        .read_exact(&mut bytes)
        .context("reading host entropy seed")?;
    Ok(STANDARD.encode(bytes))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToGuest {
    Job(Box<Job>),
    Drain,
    /// Host probe before saving a warm VM snapshot: close the control stream,
    /// sync disk state, and loop back to accept the real job after restore.
    Snapshot,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToHost {
    SshAgent,
    Bridge {
        index: usize,
    },
    Started,
    Exited {
        success: bool,
        #[serde(default)]
        code: Option<i32>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    /// In order; a later entry overrides an earlier one with the same name.
    pub env: Vec<(String, String)>,
    /// The agent's whole argv.
    pub agent: Vec<String>,
    pub cache: Option<Cache>,
    /// Bytes of tar that follow the job's line, entries named by guest path.
    pub files: u64,
    /// The host carries ssh agent clients to its agent.
    pub ssh_agent: bool,
    #[serde(default)]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<GuestEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<GuestVolume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<VmInfo>,
    /// Per-boot host entropy (base64) mixed into `/dev/random` before workload
    /// execution so VMs restored from one snapshot diverge immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_seed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cache {
    /// Guest paths that live on the cache volume.
    pub paths: Vec<String>,
    /// Empty the volume first when it is at least this full.
    pub reset_usage: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_entropy_seeds_are_distinct() {
        let a = fresh_entropy_seed().unwrap();
        let b = fresh_entropy_seed().unwrap();
        assert_ne!(a, b);
        assert_eq!(STANDARD.decode(&a).unwrap().len(), ENTROPY_SEED_BYTES);
        assert_eq!(STANDARD.decode(&b).unwrap().len(), ENTROPY_SEED_BYTES);
    }
}
