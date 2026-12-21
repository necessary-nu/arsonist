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

/// Derive a deterministic RFC 4122 UUID (Windows binary `GUID` layout) from
/// a container layer directory's name, as hcsshim's `LayerID` does, so
/// `vmcompute.dll` (`ImportLayer`, `CreateSandboxLayer`, `PrepareLayer`) and
/// HCS `Layers[].ID` agree on each layer's ID wherever its disk is mounted.
/// An imported child layer records its parents' IDs, and the windows-kvm
/// UVM imports layers through one path and runs them through another.
pub fn layer_guid_bytes(path: &Path) -> [u8; 16] {
    let path = path.to_string_lossy();
    let text = path
        .trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default();
    // Two independent FNV-1a 64-bit hashes give a deterministic 128-bit ID
    // without extra crate dependencies.
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for byte in text.as_bytes() {
        let lower = byte.to_ascii_lowercase();
        h1 ^= u64::from(lower);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= u64::from(lower).wrapping_add(0x9e);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&h1.to_le_bytes());
    b[8..16].copy_from_slice(&h2.to_le_bytes());
    // Set RFC 4122 version 5 (high nibble of Data3 = b[7] in Windows LE GUID)
    // and variant 1 (top bits of b[8]).
    b[7] = (b[7] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

/// Format a Windows binary `GUID` (`layer_guid_bytes`) as a canonical UUID string.
pub fn layer_guid_string(path: &Path) -> String {
    let b = layer_guid_bytes(path);
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Run a process-isolated container on `volume`, the `\\?\Volume{GUID}\`
/// path `GetLayerMountPath` gave for its prepared sandbox layer. HCS v1
/// wants it without the trailing backslash.
pub fn set_volume_path(doc: &mut Value, volume: &str) -> Result<()> {
    let guid = volume
        .strip_prefix(r"\\?\Volume{")
        .and_then(|rest| rest.strip_suffix("}\\").or_else(|| rest.strip_suffix('}')))
        .with_context(|| format!("{volume:?} is not a volume GUID path"))?;
    crate::validate_uuid(guid)?;
    doc["VolumePath"] = json!(volume.strip_suffix('\\').unwrap_or(volume));
    Ok(())
}

fn build_container_document(cfg: &Config) -> Result<Value> {
    let storage = cfg
        .container
        .as_ref()
        .context("missing container storage")?;
    let layers: Vec<Value> = storage
        .layers
        .iter()
        .map(|p| {
            json!({
                "ID": layer_guid_string(p),
                "Path": p.to_string_lossy(),
            })
        })
        .collect();

    let mut doc = json!({
        "SystemType": "Container",
        "Name": cfg.vm_id,
        "Owner": "arsonist",
        "HostName": format!("ars-{}", &cfg.vm_id[..8]),
        "IgnoreFlushesDuringBoot": true,
        "LayerFolderPath": storage.sandbox_folder.to_string_lossy(),
        "Layers": layers,
        "HvPartition": !storage.process_isolated,
        "ProcessorCount": cfg.cpus,
        "MemoryMaximumInMB": cfg.memory_mib,
        "TerminateOnLastHandleClosed": true,
    });

    if !storage.process_isolated {
        // [spec:ars:req:arrowslit.images.child-utility-vm]
        // A layer that changes the utility VM holds a whole one, so the
        // topmost layer that has one is the one to boot, as Docker picks it.
        let uvm_image_path = storage
            .utility_vm_path
            .clone()
            .or_else(|| {
                storage
                    .layers
                    .iter()
                    .map(|layer| layer.join("UtilityVM"))
                    .find(|uvm| uvm.is_dir())
            })
            .or_else(|| storage.layers.last().map(|base| base.join("UtilityVM")))
            .context("cannot determine UtilityVM ImagePath for windows-container")?;

        let mut hv_runtime = json!({
            "ImagePath": uvm_image_path.to_string_lossy(),
        });
        if let Some(template_id) = &storage.clone_template_id {
            hv_runtime["TemplateId"] = json!(template_id);
        }
        doc["HvRuntime"] = hv_runtime;
    }

    if let Some(endpoint_id) = &cfg.hns_endpoint_id {
        doc["EndpointList"] = json!([endpoint_id]);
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
    });
    if let Some(template) = &hyperv.secure_boot_template {
        uefi["ApplySecureBootTemplate"] = json!("Apply");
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

/// Build the `HcsCreateProcess` parameters of the `tar.exe` that unpacks a
/// job's files, fed to its stdin, into a container's `C:\` before the job's
/// process starts. It runs inside the container as the
/// `ContainerAdministrator` every Windows base image has, so the paths in
/// the tar are resolved in the container and never on the host.
// [spec:ars:req:arrowslit.container.files]
pub fn build_files_process_document() -> Value {
    json!({
        // A directory the image has keeps its owner, mode and times; a
        // file gets the time it is written at, as a guest's do.
        "CommandLine": r"C:\Windows\System32\tar.exe --no-same-owner --no-same-permissions -x -m -f - -C C:\",
        "User": "ContainerAdministrator",
        "WorkingDirectory": r"C:\",
        "EmulateConsole": false,
        "CreateStdInPipe": true,
        "CreateStdOutPipe": true,
        "CreateStdErrPipe": true,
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
            files: 0,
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
                process_isolated: false,
                create_sandbox: false,
            }),
            hyperv: None,
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
            files: 0,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert_eq!(doc["SystemType"], "Container");
        assert_eq!(doc["HvPartition"], true);
        assert_eq!(doc["HvRuntime"]["ImagePath"], r"C:\uvm");
        assert_eq!(
            doc["EndpointList"][0],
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
            files: 0,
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
                process_isolated: false,
                create_sandbox: false,
            }),
            hyperv: None,
            cache_vhdx: None,
            volume_vhdxs: vec![],
            save_state: None,
            restore_state: None,
            hot_attach_vhdxs: vec![],
            container_process: None,
            files: 0,
        };
        let doc = build_compute_system_document(&cfg).unwrap();
        assert!(doc.get("EndpointList").is_none());
        assert_eq!(doc["Layers"].as_array().unwrap().len(), 2);
        assert!(
            doc["HvRuntime"]["ImagePath"]
                .as_str()
                .unwrap()
                .ends_with("UtilityVM")
        );

        // Process-isolated container (HvPartition: false) for Server 2025 LTSC KVM UVM.
        let mut proc_cfg = cfg;
        proc_cfg.container.as_mut().unwrap().process_isolated = true;
        let proc_doc = build_compute_system_document(&proc_cfg).unwrap();
        assert_eq!(proc_doc["SystemType"], "Container");
        assert_eq!(proc_doc["HvPartition"], false);
        assert!(proc_doc.get("HvRuntime").is_none());
    }

    /// A container boots the utility VM of its topmost layer that has one,
    /// and its base layer's path when none has.
    // [spec:ars:req:arrowslit.images.child-utility-vm/test]
    #[test]
    fn the_topmost_layers_utility_vm_boots() -> Result<(), String> {
        struct Booted {
            /// What boots over a top layer without one, an update layer
            /// with one and a base with one, and the update's.
            updated: (PathBuf, PathBuf),
            /// What boots over two layers without one, and the base's path.
            missing: (PathBuf, PathBuf),
        }
        fn boot() -> Booted {
            let root = std::env::temp_dir().join(format!("arrowslit-uvm-{}", std::process::id()));
            let layer = |name: &str, uvm: bool| {
                let path = root.join(name);
                let made = if uvm {
                    path.join("UtilityVM")
                } else {
                    path.clone()
                };
                std::fs::create_dir_all(made).unwrap();
                path
            };
            let updated = vec![
                layer("top", false),
                layer("update", true),
                layer("base", true),
            ];
            let missing = vec![root.join("a"), root.join("b")];
            let image_path = |layers: Vec<PathBuf>| {
                let cfg = Config {
                    mode: Mode::WindowsContainer,
                    vm_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
                    cpus: 2,
                    memory_mib: 1024,
                    hns_endpoint_id: None,
                    hns_network_id: None,
                    container: Some(ContainerStorage {
                        layers,
                        sandbox_folder: root.join("sandbox"),
                        utility_vm_path: None,
                        host_os_build: None,
                        image_os_build: None,
                        clone_template_id: None,
                        process_isolated: false,
                        create_sandbox: false,
                    }),
                    hyperv: None,
                    cache_vhdx: None,
                    volume_vhdxs: vec![],
                    save_state: None,
                    restore_state: None,
                    hot_attach_vhdxs: vec![],
                    container_process: None,
                    files: 0,
                };
                let doc = build_compute_system_document(&cfg).unwrap();
                PathBuf::from(doc["HvRuntime"]["ImagePath"].as_str().unwrap())
            };
            let booted = Booted {
                updated: (image_path(updated.clone()), updated[1].join("UtilityVM")),
                missing: (image_path(missing.clone()), missing[1].join("UtilityVM")),
            };
            std::fs::remove_dir_all(&root).unwrap();
            booted
        }
        fn the_topmost_boots(Booted { updated, missing }: Booted) -> Result<(), String> {
            for (what, (booted, expected)) in [("an update", updated), ("none", missing)] {
                if booted != expected {
                    return Err(format!(
                        "with {what}, {} boots, not {}",
                        booted.display(),
                        expected.display()
                    ));
                }
            }
            Ok(())
        }
        the_topmost_boots(boot())
    }

    #[test]
    fn volume_path_must_name_a_volume_guid() {
        let volume = r"\\?\Volume{0f3c1a2b-4d5e-4f60-8a7b-9c0d1e2f3a4b}";
        for given in [format!("{volume}\\"), volume.to_owned()] {
            let mut doc = json!({});
            set_volume_path(&mut doc, &given).unwrap();
            assert_eq!(doc["VolumePath"], volume);
        }
        for bad in [
            r"C:\ProgramData\arsonist\uvm-sandbox\sandbox",
            r"\\?\Volume{not-a-guid}\",
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\",
            "",
        ] {
            assert!(set_volume_path(&mut json!({}), bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn layer_guid_is_deterministic_case_insensitive_uuid() {
        let p1 = Path::new(r"C:\ProgramData\arsonist\layers\layer-000");
        let p2 = Path::new(r"c:\programdata\arsonist\layers\LAYER-000");
        let p3 = Path::new(r"C:\ProgramData\arsonist\layers\layer-001");
        let g1 = layer_guid_string(p1);
        let g2 = layer_guid_string(p2);
        let g3 = layer_guid_string(p3);
        assert_eq!(g1, g2);
        assert_ne!(g1, g3);
        // The UVM prep boot imports at a drive root, the run boot through a mount path.
        assert_eq!(
            layer_guid_string(Path::new(r"E:\layers\layer-000")),
            layer_guid_string(Path::new(
                r"C:\ProgramData\arsonist\uvm-layers\layers\layer-000"
            ))
        );
        crate::validate_uuid(&g1).unwrap();
        assert_eq!(crate::parse_guid_bytes(&g1).unwrap(), layer_guid_bytes(p1));
        assert_eq!(&g1[14..15], "5");
        assert!(matches!(&g1[19..20], "8" | "9" | "a" | "b"));
    }

    // [spec:ars:req:arrowslit.container.files/test]
    #[test]
    fn files_process_unpacks_stdin_inside_the_container() {
        let doc = build_files_process_document();
        assert_eq!(doc["User"], "ContainerAdministrator");
        assert_eq!(doc["CreateStdInPipe"], true);
        let command = doc["CommandLine"].as_str().unwrap();
        assert!(command.starts_with(r"C:\Windows\System32\tar.exe "));
        assert!(
            command.contains(" --no-same-permissions -x -m "),
            "{command}"
        );
        assert!(command.contains(" -f - "), "{command}");
        assert!(command.ends_with(r" -C C:\"), "{command}");
    }
}
