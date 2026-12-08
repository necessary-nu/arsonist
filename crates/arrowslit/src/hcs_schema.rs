//! HCS Schema v2 JSON document builders for `windows-container`
//! (`Container` + `HvRuntime`) and `windows-hyperv` (`VirtualMachine`), plus
//! SCSI hot-attach modification requests.

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use crate::{Config, Mode, confinement::vm_sid_string};

/// Microsoft's standard Hyper-V socket template GUID for numeric vsock ports
/// (`{0000XXXX-facb-11e6-bd58-64006a7986d3}`).
pub fn hv_socket_service_id(port: u32) -> String {
    format!("{port:08x}-facb-11e6-bd58-64006a7986d3")
}

/// Build the HCS Schema v2 creation JSON for one validated boot config.
// [spec:ars:req:arrowslit.executor.config]
// [spec:ars:req:arrowslit.boundary]
pub fn build_compute_system_document(cfg: &Config) -> Result<Value> {
    cfg.validate()?;
    match cfg.mode {
        Mode::WindowsContainer => build_container_document(cfg),
        Mode::WindowsHyperv => build_hyperv_document(cfg),
    }
}

fn build_container_document(cfg: &Config) -> Result<Value> {
    let storage = cfg
        .container
        .as_ref()
        .context("missing container storage")?;
    let layers: Vec<Value> = storage
        .layers
        .iter()
        .enumerate()
        .map(|(i, p)| {
            json!({
                "Id": format!("{}-layer-{i}", cfg.vm_id),
                "Path": p.to_string_lossy(),
            })
        })
        .collect();

    let mut hv_runtime = json!({
        "SkipTemplate": storage.clone_template_id.is_none(),
    });
    if let Some(uvm_path) = &storage.utility_vm_path {
        hv_runtime["ImagePath"] = json!(uvm_path.to_string_lossy());
    }
    if let Some(template_id) = &storage.clone_template_id {
        hv_runtime["TemplateId"] = json!(template_id);
    }

    let mut container = json!({
        "GuestOs": {
            "HostName": format!("ars-{}", &cfg.vm_id[..8]),
        },
        "Storage": {
            "Layers": layers,
            "Path": storage.sandbox_folder.to_string_lossy(),
        },
        "Processor": {
            "Count": cfg.cpus,
        },
        "Memory": {
            "SizeInMB": cfg.memory_mib,
        },
        "HvRuntime": hv_runtime,
    });

    if let Some(endpoint_id) = &cfg.hns_endpoint_id {
        container["Networking"] = json!({
            "AllowUnqualifiedDnsQuery": false,
            "NetworkSharedContainerName": cfg.vm_id,
            "EndpointList": [endpoint_id],
        });
    }

    let mut doc = json!({
        "SchemaVersion": { "Major": 2, "Minor": 0 },
        "Owner": "arsonist",
        "ShouldTerminateOnLastHandleClosed": true,
        "Container": container,
    });
    if let Some(restore) = &cfg.restore_state {
        doc["RestoreState"] = json!({
            "SaveStateFilePath": restore.to_string_lossy(),
        });
    }
    Ok(doc)
}

fn build_hyperv_document(cfg: &Config) -> Result<Value> {
    let hyperv = cfg.hyperv.as_ref().context("missing hyperv storage")?;
    let vm_sid = vm_sid_string(&cfg.vm_id)?;

    let mut attachments = Map::new();
    attachments.insert(
        "0".into(),
        json!({
            "Type": "VirtualDisk",
            "Path": hyperv.boot_vhdx.to_string_lossy(),
            "ReadOnly": false,
        }),
    );
    if let Some(cache) = &cfg.cache_vhdx {
        attachments.insert(
            "1".into(),
            json!({
                "Type": "VirtualDisk",
                "Path": cache.to_string_lossy(),
                "ReadOnly": false,
            }),
        );
    }
    for vol in &cfg.volume_vhdxs {
        attachments.insert(
            vol.lun.to_string(),
            json!({
                "Type": "VirtualDisk",
                "Path": vol.path.to_string_lossy(),
                "ReadOnly": vol.read_only,
            }),
        );
    }

    let mut uefi = json!({
        "BootThis": {
            "DeviceType": "ScsiDrive",
            "DiskNumber": 0,
            "OptionalData": "",
        },
        "ApplySecureBootTemplate": if hyperv.secure_boot_template.is_some() {
            "Apply"
        } else {
            "None"
        },
    });
    if let Some(template) = &hyperv.secure_boot_template {
        uefi["SecureBootTemplateId"] = json!(template);
    }

    let mut devices = json!({
        "Scsi": {
            "0": {
                "Attachments": attachments,
            }
        },
        "HvSocket": {
            "HvSocketConfig": {
                "DefaultBindSecurityDescriptor": format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{vm_sid})"),
                "DefaultConnectSecurityDescriptor": format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{vm_sid})"),
            }
        },
        "VirtualSmb": {
            "Shares": []
        },
    });

    if hyperv.enable_ui {
        devices["VideoMonitor"] = json!({
            "HorizontalResolution": 1280,
            "VerticalResolution": 800,
        });
        devices["Keyboard"] = json!({});
        devices["Mouse"] = json!({});
    }

    if let Some(endpoint_id) = &cfg.hns_endpoint_id {
        let mut nic = json!({
            "EndpointId": endpoint_id,
            "MacAddress": hyperv.mac_address.replace(':', "-"),
        });
        if let Some(net_id) = &cfg.hns_network_id {
            nic["NetworkId"] = json!(net_id);
        }
        devices["NetworkAdapters"] = json!({ "0": nic });
    }

    let mut chipset = json!({
        "Uefi": uefi,
    });
    if hyperv.enable_vtpm {
        chipset["SecuritySettings"] = json!({
            "EnableTpm": true,
        });
    }

    let mut vm = json!({
        "StopOnReset": true,
        "Chipset": chipset,
        "ComputeTopology": {
            "Memory": {
                "SizeInMB": cfg.memory_mib,
                "AllowOvercommit": false,
            },
            "Processor": {
                "Count": cfg.cpus,
            }
        },
        "Devices": devices,
    });

    if let Some(restore) = &cfg.restore_state {
        vm["RestoreState"] = json!({
            "SaveStateFilePath": restore.to_string_lossy(),
        });
    }

    Ok(json!({
        "SchemaVersion": { "Major": 2, "Minor": 0 },
        "Owner": "arsonist",
        "ShouldTerminateOnLastHandleClosed": true,
        "VirtualMachine": vm,
    }))
}

/// Build an `HcsModifyComputeSystem` payload to hot-attach a VHDX over virtual
/// SCSI after restoring a warm snapshot.
pub fn build_scsi_hot_attach_document(lun: u8, path: &Path, read_only: bool) -> Value {
    json!({
        "ResourcePath": format!("VirtualMachine/Devices/Scsi/0/Attachments/{lun}"),
        "RequestType": "Add",
        "Settings": {
            "Type": "VirtualDisk",
            "Path": path.to_string_lossy(),
            "ReadOnly": read_only,
        }
    })
}

/// Build an `HcsSaveComputeSystem` options JSON targeting `save_path`.
pub fn build_save_state_document(save_path: &Path) -> Value {
    json!({
        "SaveType": "ToFile",
        "SaveStateFilePath": save_path.to_string_lossy(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{ContainerStorage, HypervStorage, VolumeDisk};

    // [spec:ars:req:arrowslit.executor.config/test]
    // [spec:ars:req:arrowslit.boundary/test]
    #[test]
    fn hyperv_doc_omits_nic_and_sets_uefi_scsi() {
        let cfg = Config {
            mode: Mode::WindowsHyperv,
            vm_id: "11111111-2222-4333-8444-555555555555".into(),
            cpus: 4,
            memory_mib: 4096,
            hns_endpoint_id: None,
            hns_network_id: None,
            container: None,
            hyperv: Some(HypervStorage {
                boot_vhdx: PathBuf::from(r"C:\boot\disk.vhdx"),
                secure_boot_template: Some("1734c6e8-3154-4dda-ba5f-a874cc483422".into()),
                enable_vtpm: true,
                mac_address: "06:00:ac:1e:00:02".into(),
                enable_ui: true,
            }),
            cache_vhdx: Some(PathBuf::from(r"C:\cache\win-1.vhdx")),
            volume_vhdxs: vec![VolumeDisk {
                path: PathBuf::from(r"C:\volumes\a.vhdx"),
                read_only: false,
                lun: 2,
            }],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert_eq!(doc["Owner"], "arsonist");
        assert!(
            doc["VirtualMachine"]["Devices"]
                .get("NetworkAdapters")
                .is_none()
        );
        assert!(
            doc["VirtualMachine"]["Devices"]
                .get("VideoMonitor")
                .is_some()
        );
        assert_eq!(
            doc["VirtualMachine"]["Chipset"]["SecuritySettings"]["EnableTpm"],
            true
        );
        assert_eq!(
            doc["VirtualMachine"]["Devices"]["Scsi"]["0"]["Attachments"]["0"]["Path"],
            r"C:\boot\disk.vhdx"
        );
        assert_eq!(
            doc["VirtualMachine"]["Devices"]["Scsi"]["0"]["Attachments"]["1"]["Path"],
            r"C:\cache\win-1.vhdx"
        );
        assert_eq!(
            doc["VirtualMachine"]["Devices"]["Scsi"]["0"]["Attachments"]["2"]["Path"],
            r"C:\volumes\a.vhdx"
        );
    }

    #[test]
    fn container_doc_sets_hv_runtime_and_hot_attach() {
        let cfg = Config {
            mode: Mode::WindowsContainer,
            vm_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            cpus: 2,
            memory_mib: 2048,
            hns_endpoint_id: Some("22222222-3333-4444-8555-666666666666".into()),
            hns_network_id: None,
            container: Some(ContainerStorage {
                layers: vec![PathBuf::from(r"C:\layers\0")],
                sandbox_folder: PathBuf::from(r"C:\boot\sandbox"),
                utility_vm_path: Some(PathBuf::from(r"C:\uvm")),
                host_os_build: Some(26100),
                image_os_build: Some(20348),
                clone_template_id: None,
            }),
            hyperv: None,
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert_eq!(doc["Container"]["HvRuntime"]["ImagePath"], r"C:\uvm");
        assert_eq!(
            doc["Container"]["Networking"]["EndpointList"][0],
            "22222222-3333-4444-8555-666666666666"
        );
        let attach = build_scsi_hot_attach_document(2, Path::new(r"C:\vol.vhdx"), false);
        assert_eq!(
            attach["ResourcePath"],
            "VirtualMachine/Devices/Scsi/0/Attachments/2"
        );
        assert_eq!(
            hv_socket_service_id(1023),
            "000003ff-facb-11e6-bd58-64006a7986d3"
        );
    }

    #[test]
    fn schema_supports_restore_headless_and_save_state() {
        let cfg = Config {
            mode: Mode::WindowsHyperv,
            vm_id: "11111111-2222-4333-8444-555555555555".into(),
            cpus: 2,
            memory_mib: 2048,
            hns_endpoint_id: Some("22222222-3333-4444-8555-666666666666".into()),
            hns_network_id: Some("33333333-4444-4555-8666-777777777777".into()),
            container: None,
            hyperv: Some(HypervStorage {
                boot_vhdx: PathBuf::from(r"C:\boot\disk.vhdx"),
                secure_boot_template: None,
                enable_vtpm: false,
                mac_address: "06:00:ac:1e:00:02".into(),
                enable_ui: false,
            }),
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: Some(PathBuf::from(r"C:\snap\state.vmrs")),
            hot_attach_vhdxs: vec![VolumeDisk {
                path: PathBuf::from(r"C:\cache\win-1.vhdx"),
                read_only: true,
                lun: 1,
            }],
            container_process: None,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert_eq!(
            doc["VirtualMachine"]["RestoreState"]["SaveStateFilePath"],
            r"C:\snap\state.vmrs"
        );
        assert!(
            doc["VirtualMachine"]["Devices"]
                .get("VideoMonitor")
                .is_none()
        );
        assert_eq!(
            doc["VirtualMachine"]["Devices"]["NetworkAdapters"]["0"]["EndpointId"],
            "22222222-3333-4444-8555-666666666666"
        );

        let save = build_save_state_document(Path::new(r"C:\snap\out.vmrs"));
        assert_eq!(save["SaveType"], "ToFile");
        assert_eq!(save["SaveStateFilePath"], r"C:\snap\out.vmrs");

        let ro = build_scsi_hot_attach_document(1, Path::new(r"C:\cache\win-1.vhdx"), true);
        assert_eq!(ro["Settings"]["ReadOnly"], true);
    }

    #[test]
    fn container_schema_omits_networking_when_none() {
        let cfg = Config {
            mode: Mode::WindowsContainer,
            vm_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            cpus: 2,
            memory_mib: 1024,
            hns_endpoint_id: None,
            hns_network_id: None,
            container: Some(ContainerStorage {
                layers: vec![
                    PathBuf::from(r"C:\layers\top"),
                    PathBuf::from(r"C:\layers\base"),
                ],
                sandbox_folder: PathBuf::from(r"C:\boot\sandbox"),
                utility_vm_path: None,
                host_os_build: None,
                image_os_build: None,
                clone_template_id: Some("tpl-1".into()),
            }),
            hyperv: None,
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert!(doc["Container"].get("Networking").is_none());
        assert_eq!(
            doc["Container"]["Storage"]["Layers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
