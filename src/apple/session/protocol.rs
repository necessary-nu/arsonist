use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;
pub const INPUT_CHUNK: usize = 24 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestMessage {
    pub version: u32,
    pub boot_id: Option<String>,
    pub sequence: u64,
    pub event: GuestEvent,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestEvent {
    Hello {},
    BootstrapReady {},
    CacheStatus {
        volume_uuid: String,
        status: CacheStatus,
    },
    AgentReady {},
    SigningOpen {
        channel: u64,
    },
    SigningRequest {
        channel: u64,
        data: String,
    },
    SigningClose {
        channel: u64,
    },
    Completed {
        success: bool,
    },
    Failed {
        message: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMessage {
    pub version: u32,
    pub boot_id: String,
    pub sequence: u64,
    pub command: HostCommand,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostCommand {
    Challenge {},
    InspectCache { volume_uuid: String },
    Configure { job: Box<Job> },
    InputChunk { offset: u64, data: String },
    InputsDone {},
    Drain {},
    SigningReply { channel: u64, data: String },
    SigningClose { channel: u64 },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub hostname: String,
    pub slot: String,
    pub host: String,
    pub image: String,
    pub arsonist: String,
    pub env: BTreeMap<String, String>,
    pub agent: Vec<String>,
    pub inputs: Option<Inputs>,
    pub cache: Option<Cache>,
    pub signing: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    pub volume_uuid: String,
    pub paths: Vec<String>,
}

impl Cache {
    pub fn validate(&self) -> anyhow::Result<()> {
        Self::validate_uuid(&self.volume_uuid)?;
        anyhow::ensure!(!self.paths.is_empty(), "cache has no configured paths");
        Ok(())
    }

    pub fn validate_uuid(uuid: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            uuid.len() == 36
                && uuid.bytes().enumerate().all(|(i, b)| {
                    if [8, 13, 18, 23].contains(&i) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                }),
            "invalid cache volume identity"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheStatus {
    Ready { used: u64, total: u64 },
    Unusable { message: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    pub paths: Vec<String>,
    pub size: u64,
}
