//! Crabapple boots one macOS VM with Virtualization.framework and exits when
//! it stops, as Firecracker does for a Linux guest. Arsonist writes the VM's
//! [`Config`] into the boot directory and starts `crabapple <vm.json>` as the
//! slot's user, with the guest's Ethernet frames on [`NETWORK_FD`].

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "vm.json";

/// A connected Unix datagram socket, one Ethernet frame per datagram.
pub const NETWORK_FD: i32 = 3;

/// What `crabapple --init` is for: macOS makes an App Sandbox container the
/// first time a user runs the app, and Arsonist puts boots in it.
pub const BUNDLE_ID: &str = "nu.necessary.arsonist.crabapple";

// [spec:ars:req:crabapple.executor.config]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub cpus: usize,
    pub memory_mib: u64,
    /// `VZMacHardwareModel.dataRepresentation`, base64, from the image.
    pub hardware_model: String,
    pub mac_address: String,
    pub disk: PathBuf,
    /// The image's auxiliary storage.
    pub nvram: PathBuf,
    /// A second disk that outlives the boot.
    pub cache: Option<PathBuf>,
}
