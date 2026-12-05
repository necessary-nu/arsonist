//! Crabapple boots one macOS VM with Virtualization.framework and exits when
//! it stops, as Firecracker does for a Linux guest. Arsonist writes the VM's
//! [`Config`] into the boot directory and starts `crabapple <vm.json>` as the
//! slot's user, with the guest's Ethernet frames on [`NETWORK_FD`].

use std::path::{Path, PathBuf};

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
    /// Additional per-tenant persistent volume disks attached as virtio block devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<PathBuf>,
    /// Base64 `VZMacMachineIdentifier.dataRepresentation` for snapshot restore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// On SIGUSR1, pause and save VM state here (plus sibling `.machine-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_state: Option<PathBuf>,
    /// Restore VM state from this file and hot-attach cache/volumes over USB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_state: Option<PathBuf>,
}

pub fn machine_id_path(state_path: &Path) -> PathBuf {
    state_path.with_extension("machine-id")
}

impl Config {
    pub fn validate_snapshot_fields(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !(self.save_state.is_some() && self.restore_state.is_some()),
            "cannot set both save_state and restore_state"
        );
        if self.save_state.is_some() {
            anyhow::ensure!(
                self.cache.is_none() && self.volumes.is_empty(),
                "snapshot save must run with no cache or volume disks attached"
            );
        }
        if self.restore_state.is_some() {
            anyhow::ensure!(
                self.machine_id.is_some(),
                "restore_state requires machine_id"
            );
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.executor.config/test]
    #[test]
    fn config_round_trips_volumes_and_rejects_unknown_fields() {
        let cfg = Config {
            cpus: 4,
            memory_mib: 4096,
            hardware_model: "AQ==".into(),
            mac_address: "06:00:ac:1e:00:02".into(),
            disk: PathBuf::from("/tmp/disk.img"),
            nvram: PathBuf::from("/tmp/nvram.bin"),
            cache: None,
            volumes: vec![PathBuf::from("/tmp/vol.img")],
            machine_id: Some("AQID".into()),
            save_state: None,
            restore_state: Some(PathBuf::from("/tmp/state.vzvmsave")),
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert_eq!(
            machine_id_path(Path::new("/tmp/state.vzvmsave")),
            PathBuf::from("/tmp/state.machine-id")
        );
        assert!(serde_json::from_str::<Config>(r#"{"unknown":1}"#).is_err());
        cfg.validate_snapshot_fields().unwrap();

        let mut both = cfg.clone();
        both.save_state = Some(PathBuf::from("/tmp/save.vzvmsave"));
        assert!(both.validate_snapshot_fields().is_err());

        let mut missing_id = cfg.clone();
        missing_id.machine_id = None;
        assert!(missing_id.validate_snapshot_fields().is_err());

        let mut save_with_vol = cfg.clone();
        save_with_vol.restore_state = None;
        save_with_vol.save_state = Some(PathBuf::from("/tmp/save.vzvmsave"));
        assert!(save_with_vol.validate_snapshot_fields().is_err());

        save_with_vol.volumes.clear();
        save_with_vol.validate_snapshot_fields().unwrap();

        let mut save_with_cache = save_with_vol.clone();
        save_with_cache.cache = Some(PathBuf::from("/tmp/cache.img"));
        assert!(save_with_cache.validate_snapshot_fields().is_err());

        let mut cold = cfg;
        cold.restore_state = None;
        cold.machine_id = None;
        cold.validate_snapshot_fields().unwrap();
    }
}
