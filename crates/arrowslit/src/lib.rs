//! Arrowslit runs one Windows HCS compute system (either a Hyper-V-isolated
//! Windows container or a Generation 2 UEFI Windows VM) from one JSON boot
//! file prepared by Arsonist, and exits when it stops.

pub mod confinement;
#[cfg(windows)]
pub mod hcs;
pub mod hcs_schema;

use std::path::PathBuf;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "vm.json";

/// Execution mode for one Arrowslit compute system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[serde(rename = "windows-container")]
    WindowsContainer,
    #[serde(rename = "windows-hyperv")]
    WindowsHyperv,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeDisk {
    pub path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    /// Virtual SCSI LUN on controller 0 (`0` is reserved for the VM boot disk).
    pub lun: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerStorage {
    /// Immutable OCI image layers ordered from top-most to base layer.
    pub layers: Vec<PathBuf>,
    /// Private per-boot writable sandbox folder containing `sandbox.vhdx`.
    pub sandbox_folder: PathBuf,
    /// Optional path to the Hyper-V Utility VM image folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utility_vm_path: Option<PathBuf>,
    /// Optional host Windows OS build number for compatibility verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os_build: Option<u32>,
    /// Optional container image OS build number for compatibility verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_os_build: Option<u32>,
    /// Optional warm UVM template ID to clone from instead of cold boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_template_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HypervStorage {
    /// Private differencing VHDX for this boot.
    pub boot_vhdx: PathBuf,
    /// Optional UEFI Secure Boot template GUID (e.g. Microsoft Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot_template: Option<String>,
    /// Enable virtual TPM 2.0 (required for Windows 11 guests).
    #[serde(default)]
    pub enable_vtpm: bool,
    /// Deterministic guest MAC address derived from the slot IPv4 address.
    pub mac_address: String,
    /// Expose a synthetic video monitor for interactive UI sessions.
    #[serde(default = "default_true")]
    pub enable_ui: bool,
}

fn default_true() -> bool {
    true
}

// [spec:ars:req:arrowslit.executor.config]
// [spec:ars:req:arrowslit.boundary]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    /// Canonical lowercase UUID identifying this compute system and its
    /// `NT VIRTUAL MACHINE\<vm_id>` virtual account.
    pub vm_id: String,
    pub cpus: u32,
    pub memory_mib: u64,
    /// HNS endpoint GUID; omitted when `--network none` attaches no NIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hns_endpoint_id: Option<String>,
    /// Optional HNS network GUID owning `hns_endpoint_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hns_network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerStorage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hyperv: Option<HypervStorage>,
    /// Optional persistent slot cache VHDX (attached on SCSI LUN 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_vhdx: Option<PathBuf>,
    /// Optional per-tenant persistent volume VHDXs (attached on SCSI LUN 2+).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_vhdxs: Vec<VolumeDisk>,
    /// Save compute system runtime state here on snapshot request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_state: Option<PathBuf>,
    /// Restore compute system runtime state from this saved-state file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_state: Option<PathBuf>,
}

pub fn validate_uuid(raw: &str) -> Result<()> {
    let bytes = raw.as_bytes();
    let ok = bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
    ensure!(
        ok,
        "invalid GUID {raw:?}: expected xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    );
    Ok(())
}

// [spec:ars:req:arrowslit.host.compatibility]
pub fn check_container_os_compatibility(host_build: u32, image_build: u32) -> Result<()> {
    ensure!(
        image_build <= host_build,
        "container image OS build {image_build} is newer than host Windows build {host_build}"
    );
    Ok(())
}

impl Config {
    // [spec:ars:req:arrowslit.executor.config]
    // [spec:ars:req:arrowslit.host.compatibility]
    pub fn validate(&self) -> Result<()> {
        validate_uuid(&self.vm_id)?;
        if let Some(ep) = &self.hns_endpoint_id {
            validate_uuid(ep)?;
        }
        if let Some(net) = &self.hns_network_id {
            validate_uuid(net)?;
        }
        ensure!(
            !(self.save_state.is_some() && self.restore_state.is_some()),
            "cannot set both save_state and restore_state"
        );
        if self.save_state.is_some() {
            ensure!(
                self.cache_vhdx.is_none() && self.volume_vhdxs.is_empty(),
                "snapshot save must run with zero cache or volume disks attached"
            );
        }

        let mut used_luns = std::collections::HashSet::new();
        if self.mode == Mode::WindowsHyperv {
            used_luns.insert(0u8);
        }
        if self.cache_vhdx.is_some() {
            used_luns.insert(1u8);
        }
        for vol in &self.volume_vhdxs {
            ensure!(
                !vol.path.as_os_str().is_empty(),
                "volume VHDX path must be nonempty"
            );
            ensure!(
                used_luns.insert(vol.lun),
                "duplicate or reserved SCSI LUN {}",
                vol.lun
            );
        }

        match self.mode {
            Mode::WindowsContainer => {
                ensure!(
                    (1..=64).contains(&self.cpus),
                    "windows-container cpus must be 1..=64"
                );
                ensure!(
                    self.memory_mib >= 512,
                    "windows-container memory_mib must be at least 512"
                );
                ensure!(
                    self.hyperv.is_none(),
                    "windows-container config must not set hyperv storage"
                );
                let Some(container) = &self.container else {
                    bail!("windows-container config requires container storage");
                };
                ensure!(
                    !container.layers.is_empty(),
                    "windows-container requires at least one OCI layer"
                );
                ensure!(
                    !container.sandbox_folder.as_os_str().is_empty(),
                    "windows-container requires sandbox_folder"
                );
                if let (Some(host), Some(image)) =
                    (container.host_os_build, container.image_os_build)
                {
                    check_container_os_compatibility(host, image)?;
                }
            }
            Mode::WindowsHyperv => {
                ensure!(
                    (2..=64).contains(&self.cpus),
                    "windows-hyperv cpus must be 2..=64"
                );
                ensure!(
                    self.memory_mib >= 2048,
                    "windows-hyperv memory_mib must be at least 2048"
                );
                ensure!(
                    self.container.is_none(),
                    "windows-hyperv config must not set container storage"
                );
                let Some(hyperv) = &self.hyperv else {
                    bail!("windows-hyperv config requires hyperv storage");
                };
                ensure!(
                    !hyperv.boot_vhdx.as_os_str().is_empty(),
                    "windows-hyperv requires boot_vhdx"
                );
                if let Some(template) = &hyperv.secure_boot_template {
                    validate_uuid(template)?;
                }
                ensure!(
                    valid_mac(&hyperv.mac_address),
                    "invalid MAC address {:?}",
                    hyperv.mac_address
                );
            }
        }
        Ok(())
    }
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hyperv() -> Config {
        Config {
            mode: Mode::WindowsHyperv,
            vm_id: "11111111-2222-4333-8444-555555555555".into(),
            cpus: 4,
            memory_mib: 4096,
            hns_endpoint_id: None,
            hns_network_id: None,
            container: None,
            hyperv: Some(HypervStorage {
                boot_vhdx: PathBuf::from(r"C:\ProgramData\arsonist\boot\disk.vhdx"),
                secure_boot_template: Some("1734c6e8-3154-4dda-ba5f-a874cc483422".into()),
                enable_vtpm: true,
                mac_address: "06:00:ac:1e:00:02".into(),
                enable_ui: true,
            }),
            cache_vhdx: Some(PathBuf::from(r"C:\ProgramData\arsonist\cache\win-1.vhdx")),
            volume_vhdxs: vec![VolumeDisk {
                path: PathBuf::from(r"C:\ProgramData\arsonist\volumes\tenant.vhdx"),
                read_only: false,
                lun: 2,
            }],
            save_state: None,
            restore_state: None,
        }
    }

    fn sample_container() -> Config {
        Config {
            mode: Mode::WindowsContainer,
            vm_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            cpus: 2,
            memory_mib: 2048,
            hns_endpoint_id: Some("22222222-3333-4444-8555-666666666666".into()),
            hns_network_id: Some("33333333-4444-4555-8666-777777777777".into()),
            container: Some(ContainerStorage {
                layers: vec![PathBuf::from(r"C:\ProgramData\arsonist\images\base\layer0")],
                sandbox_folder: PathBuf::from(r"C:\ProgramData\arsonist\boot\sandbox"),
                utility_vm_path: None,
                host_os_build: Some(26100),
                image_os_build: Some(20348),
                clone_template_id: None,
            }),
            hyperv: None,
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: None,
        }
    }

    // [spec:ars:req:arrowslit.executor.config/test]
    // [spec:ars:req:arrowslit.host.compatibility/test]
    #[test]
    fn config_validates_modes_and_rejects_malformed() {
        let vm = sample_hyperv();
        let json = serde_json::to_string(&vm).unwrap();
        let roundtrip: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, vm);
        roundtrip.validate().unwrap();

        let ctr = sample_container();
        ctr.validate().unwrap();

        assert!(serde_json::from_str::<Config>(r#"{"unknown":1}"#).is_err());

        let mut bad_guid = vm.clone();
        bad_guid.vm_id = "not-a-guid".into();
        assert!(bad_guid.validate().is_err());

        let mut save_with_cache = vm.clone();
        save_with_cache.save_state = Some(PathBuf::from(r"C:\snap\state.vmrs"));
        assert!(save_with_cache.validate().is_err());

        let mut bad_lun = vm.clone();
        bad_lun.volume_vhdxs[0].lun = 0;
        assert!(bad_lun.validate().is_err());

        let mut newer_img = ctr.clone();
        newer_img.container.as_mut().unwrap().image_os_build = Some(26200);
        assert!(newer_img.validate().is_err());
    }

    // [spec:ars:req:arrowslit.executor.process/test]
    #[test]
    fn compute_system_docs_build_for_both_modes() {
        let vm_doc = hcs_schema::build_compute_system_document(&sample_hyperv()).unwrap();
        assert_eq!(vm_doc["ShouldTerminateOnLastHandleClosed"], true);
        assert!(vm_doc.get("VirtualMachine").is_some());

        let ctr_doc = hcs_schema::build_compute_system_document(&sample_container()).unwrap();
        assert_eq!(ctr_doc["ShouldTerminateOnLastHandleClosed"], true);
        assert!(ctr_doc.get("Container").is_some());
    }
}
