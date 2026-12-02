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
    AgentReady {},
    Completed { success: bool },
    Failed { message: String },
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
    Configure { job: Job },
    InputChunk { offset: u64, data: String },
    InputsDone {},
    Drain {},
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
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    pub paths: Vec<String>,
    pub size: u64,
}
