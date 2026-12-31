//! Windows image conversion and per-boot cloning for both
//! `windows-container` (standard `windows/amd64` OCI layers with HCS
//! `layerchain.json`) and `windows-hyperv` (`/disk.vhdx` + `/windows.json`).

use serde::{Deserialize, Serialize};

mod bundle;
#[cfg(any(windows, test))]
mod child;
mod names;
#[cfg(any(windows, test))]
mod uvm;

pub use bundle::{
    BootClone, DISK_FILE, DISK_QCOW2_FILE, KVM_OVERLAY_FILE, LAYERCHAIN_FILE, OVMF_VARS_FILE,
    build_container, build_kvm, build_vm, create_qcow2_overlay, destroy_container_layers,
    kvm_base_disk, kvm_ovmf_vars, prepare_boot_clone, prepare_kvm_boot_overlay,
};
#[cfg(windows)]
pub use bundle::{build_container_layers_in_place, finalize_container_layers};
pub(crate) use names::check_layer_names;
#[cfg(test)]
pub(crate) use names::layer_names;

fn default_true() -> bool {
    true
}

// [spec:ars:req:arrowslit.images.vm]
// [spec:ars:req:arrowslit.images.container]
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// Optional UEFI Secure Boot template GUID for `windows-hyperv`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot_template: Option<String>,
    /// Enable virtual TPM 2.0 (required for Windows 11 guests).
    #[serde(default)]
    pub enable_vtpm: bool,
    /// Expose a synthetic display for interactive UI sessions.
    #[serde(default = "default_true")]
    pub enable_ui: bool,
    /// Optional Windows OS build number for container compatibility checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<u32>,
    /// Relative layer paths (top-most to base) for `windows-container`, or
    /// the staged layer blobs for `windows-kvm`, each named for its layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.images.vm/test]
    #[test]
    fn vm_metadata_defaults_to_display_without_tpm() -> anyhow::Result<()> {
        struct Read {
            bare: serde_json::Result<Metadata>,
            full: serde_json::Result<Metadata>,
            unknown: serde_json::Result<Metadata>,
        }
        fn produce() -> Read {
            Read {
                bare: serde_json::from_str::<Metadata>("{}"),
                full: serde_json::from_str::<Metadata>(
                    r#"{"secure_boot_template":"1734c6e8","enable_vtpm":true,"enable_ui":false,"os_build":26100}"#,
                ),
                unknown: serde_json::from_str::<Metadata>(r#"{"enable_tpm":true}"#),
            }
        }
        fn check(
            Read {
                bare,
                full,
                unknown,
            }: Read,
        ) -> anyhow::Result<()> {
            let (bare, full) = (bare?, full?);
            anyhow::ensure!(bare.enable_ui && !bare.enable_vtpm, "{bare:?}");
            anyhow::ensure!(bare.secure_boot_template.is_none() && bare.os_build.is_none());
            anyhow::ensure!(!full.enable_ui && full.enable_vtpm, "{full:?}");
            anyhow::ensure!(full.secure_boot_template.as_deref() == Some("1734c6e8"));
            anyhow::ensure!(full.os_build == Some(26100));
            anyhow::ensure!(unknown.is_err(), "a misspelt field was taken");
            Ok(())
        }
        check(produce())
    }
}
