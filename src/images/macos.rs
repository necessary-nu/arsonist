//! A macOS image: an OCI image for darwin/arm64 whose layers hold the VM's
//! `/disk.img`, its `/nvram.bin` auxiliary storage, and `/macos.json`.

use serde::{Deserialize, Serialize};

mod bundle;
pub(super) use bundle::build;

// [spec:ars:req:crabapple.images.bundle]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// `VZMacHardwareModel.dataRepresentation`, base64, which Crabapple
    /// checks the host supports before booting.
    pub hardware_model: String,
}
