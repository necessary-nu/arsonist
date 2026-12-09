//! A macOS image: an OCI image for darwin/arm64 whose layers hold the VM's
//! `/disk.img`, its `/nvram.bin` auxiliary storage, and `/macos.json`, or
//! the same three files imported from a local directory.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

mod bundle;
mod import;
pub mod prepare;
pub(super) use bundle::build;
pub use import::import;

pub const DISK_FILE: &str = "disk.img";
pub const NVRAM_FILE: &str = "nvram.bin";
pub const METADATA_FILE: &str = "macos.json";
const METADATA_LIMIT: usize = 64 * 1024;

// [spec:ars:req:crabapple.images.bundle]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// `VZMacHardwareModel.dataRepresentation`, base64, which Crabapple
    /// checks the host supports before booting.
    pub hardware_model: String,
}

impl Metadata {
    /// Read `macos.json`, refusing a hardware model Crabapple could not
    /// decode.
    // [spec:ars:req:crabapple.images.bundle]
    // [spec:ars:req:images.local.import]
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= METADATA_LIMIT,
            "{METADATA_FILE} exceeds {} KiB",
            METADATA_LIMIT >> 10
        );
        let metadata: Metadata =
            serde_json::from_slice(bytes).with_context(|| format!("invalid {METADATA_FILE}"))?;
        ensure!(
            !metadata.hardware_model.is_empty(),
            "{METADATA_FILE} has no hardware_model"
        );
        STANDARD
            .decode(&metadata.hardware_model)
            .with_context(|| format!("{METADATA_FILE}: hardware_model is not base64"))?;
        Ok(metadata)
    }
}
