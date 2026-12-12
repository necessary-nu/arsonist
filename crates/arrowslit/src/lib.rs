//! Arrowslit runs one Windows HCS compute system (either a Hyper-V-isolated
//! Windows container or a Generation 2 UEFI Windows VM) from one JSON boot
//! file prepared by Arsonist, and exits when it stops.

pub mod confinement;
#[cfg(windows)]
pub mod event_log;
#[cfg(windows)]
pub mod hcn;
#[cfg(windows)]
pub mod hcs;
pub mod hcs_schema;
pub mod host_dir;
pub mod hv_socket;
#[cfg(windows)]
pub mod job;
pub mod layer;
pub mod staging;
pub mod viosock;

use std::io::{BufRead, Read};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "vm.json";

/// The argument that has `arrowslit` read its configuration as the first
/// line of its stdin, which keeps the configuration off the disk: a
/// `windows-container` one carries the workload's environment, which may
/// hold secrets.
pub const CONFIG_FROM_STDIN: &str = "-";

/// `cfg` as the line `arrowslit -` reads before relaying the rest of its
/// stdin to the container's process.
pub fn config_line(cfg: &Config) -> Result<Vec<u8>> {
    // Compact JSON escapes every newline inside a string, so the only one
    // is the terminator.
    let mut line = serde_json::to_vec(cfg)?;
    line.push(b'\n');
    Ok(line)
}

/// Read the configuration line [`config_line`] wrote, leaving the bytes
/// after it unread in `reader`.
pub fn read_config_line(reader: &mut impl BufRead) -> Result<Config> {
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .context("reading arrowslit config from stdin")?;
    ensure!(
        line.ends_with(b"\n"),
        "stdin ended before a whole arrowslit config line"
    );
    serde_json::from_slice(&line).context("parsing arrowslit config")
}

/// What `arrowslit -` reads from its stdin before what it relays to the
/// container's process: `cfg`'s line, then `files`, the tar of the job's
/// files, whose length `cfg.files` gives.
pub fn config_stdin(cfg: &Config, files: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        cfg.files == files.len() as u64,
        "the config announces {} bytes of files, but {} were given",
        cfg.files,
        files.len()
    );
    let mut head = config_line(cfg)?;
    head.extend_from_slice(files);
    Ok(head)
}

/// Read the `len` bytes of files tar that follow the configuration on
/// stdin, leaving the bytes after them unread in `reader`.
// [spec:ars:req:arrowslit.container.files]
pub fn read_files(reader: impl Read, len: u64) -> Result<Vec<u8>> {
    let mut files = Vec::new();
    reader
        .take(len)
        .read_to_end(&mut files)
        .context("reading the job's files from stdin")?;
    ensure!(
        files.len() as u64 == len,
        "stdin ended {} bytes into the job's {len} bytes of files",
        files.len()
    );
    Ok(files)
}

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
    /// Run as a process-isolated Windows Server Silo (`HvPartition: false`,
    /// omitting `HvRuntime`), used inside a KVM-isolated Windows Server 2025
    /// LTSC Utility VM without nested Hyper-V.
    #[serde(default)]
    pub process_isolated: bool,
    /// Make `sandbox_folder` with `CreateSandboxLayer` before the boot: the
    /// windows-kvm UVM's sandbox disk arrives empty.
    #[serde(default)]
    pub create_sandbox: bool,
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
    /// VHDXs hot-attached over virtual SCSI immediately after snapshot restore.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_attach_vhdxs: Vec<VolumeDisk>,
    /// Optional HCS `ProcessParameters` JSON executed inside a `windows-container`
    /// compute system with stdio relayed to this process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_process: Option<serde_json::Value>,
    /// Length of the tar of the job's files that follows the configuration
    /// on Arrowslit's stdin, to be unpacked into the container before
    /// `container_process` starts.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub files: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Convert a canonical UUID string into Windows binary `GUID` layout
/// (little-endian `Data1`, `Data2`, `Data3`; big-endian `Data4`).
pub fn parse_guid_bytes(uuid: &str) -> Result<[u8; 16]> {
    validate_uuid(uuid)?;
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    let d1 = u32::from_str_radix(&hex[0..8], 16)?;
    let d2 = u16::from_str_radix(&hex[8..12], 16)?;
    let d3 = u16::from_str_radix(&hex[12..16], 16)?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16)?;
    }
    Ok(out)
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

        if !self.hot_attach_vhdxs.is_empty() {
            ensure!(
                self.restore_state.is_some(),
                "hot_attach_vhdxs requires restore_state"
            );
        }
        if self.container_process.is_some() {
            ensure!(
                self.mode == Mode::WindowsContainer,
                "container_process is only valid for windows-container"
            );
            ensure!(
                self.save_state.is_none(),
                "container_process cannot be combined with save_state"
            );
        }
        ensure!(
            self.files == 0 || self.container_process.is_some(),
            "files are unpacked before container_process starts, so they need one"
        );

        let mut used_luns = std::collections::HashSet::new();
        if self.mode == Mode::WindowsHyperv {
            used_luns.insert(0u8);
        }
        if self.cache_vhdx.is_some() {
            used_luns.insert(1u8);
        }
        for vol in self.volume_vhdxs.iter().chain(&self.hot_attach_vhdxs) {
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
            hot_attach_vhdxs: vec![],
            container_process: None,
            files: 0,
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

        let mut hot_without_restore = vm.clone();
        hot_without_restore.hot_attach_vhdxs.push(VolumeDisk {
            path: PathBuf::from(r"C:\vol.vhdx"),
            read_only: false,
            lun: 3,
        });
        assert!(hot_without_restore.validate().is_err());

        hot_without_restore.restore_state = Some(PathBuf::from(r"C:\snap\state.vmrs"));
        hot_without_restore.validate().unwrap();

        let mut proc_on_vm = vm.clone();
        proc_on_vm.container_process = Some(serde_json::json!({"CommandLine": "cmd.exe"}));
        assert!(proc_on_vm.validate().is_err());

        let mut proc_on_ctr = ctr.clone();
        proc_on_ctr.container_process = Some(serde_json::json!({"CommandLine": "cmd.exe"}));
        proc_on_ctr.validate().unwrap();
    }

    // [spec:ars:req:arrowslit.executor.process/test]
    #[test]
    fn compute_system_docs_build_for_both_modes() {
        let vm_doc = hcs_schema::build_compute_system_document(&sample_hyperv()).unwrap();
        assert_eq!(vm_doc["ShouldTerminateOnLastHandleClosed"], true);
        assert!(vm_doc.get("VirtualMachine").is_some());

        let ctr_doc = hcs_schema::build_compute_system_document(&sample_container()).unwrap();
        assert_eq!(ctr_doc["TerminateOnLastHandleClosed"], true);
        assert_eq!(ctr_doc["SystemType"], "Container");
        assert_eq!(ctr_doc["HvPartition"], true);
    }

    #[test]
    fn config_line_leaves_the_rest_of_stdin() {
        let mut ctr = sample_container();
        ctr.container_process = Some(serde_json::json!({
            "CommandLine": "cmd.exe",
            "Environment": {"TOKEN": "line one\nline two"},
        }));
        let mut stdin = config_line(&ctr).unwrap();
        assert_eq!(stdin.iter().filter(|b| **b == b'\n').count(), 1);
        stdin.extend_from_slice(b"for the process\n");

        let mut reader = std::io::BufReader::with_capacity(4, &stdin[..]);
        assert_eq!(read_config_line(&mut reader).unwrap(), ctr);
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut reader, &mut rest).unwrap();
        assert_eq!(rest, "for the process\n");

        let cut = config_line(&ctr).unwrap();
        let err = read_config_line(&mut &cut[..cut.len() - 1]).unwrap_err();
        assert!(format!("{err:#}").contains("stdin ended"), "{err:#}");
        assert!(read_config_line(&mut &b"{}\n"[..]).is_err());
    }

    // [spec:ars:req:arrowslit.container.files/test]
    #[test]
    fn files_follow_the_config_line_on_stdin() {
        let mut ctr = sample_container();
        ctr.container_process = Some(serde_json::json!({"CommandLine": "cmd.exe"}));
        let tar = b"tar bytes\nacross lines".to_vec();
        assert!(config_stdin(&ctr, &tar).is_err());
        ctr.files = tar.len() as u64;
        ctr.validate().unwrap();
        let mut stdin = config_stdin(&ctr, &tar).unwrap();
        stdin.extend_from_slice(b"for the process\n");

        let mut reader = std::io::BufReader::with_capacity(4, &stdin[..]);
        let cfg = read_config_line(&mut reader).unwrap();
        assert_eq!(cfg, ctr);
        assert_eq!(read_files(&mut reader, cfg.files).unwrap(), tar);
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "for the process\n");

        let err = read_files(&b"short"[..], 6).unwrap_err();
        assert!(format!("{err:#}").contains("ended 5 bytes into"), "{err:#}");
        assert!(read_files(&b"unread"[..], 0).unwrap().is_empty());

        let mut no_process = ctr.clone();
        no_process.container_process = None;
        assert!(no_process.validate().is_err());
        let without = config_line(&sample_container()).unwrap();
        assert!(!String::from_utf8(without).unwrap().contains("\"files\""));
    }

    #[test]
    fn guid_parser_handles_mixed_endian_and_rejects_bad() {
        let zero = parse_guid_bytes("00000000-0000-0000-0000-000000000000").unwrap();
        assert_eq!(zero, [0u8; 16]);
        let upper = parse_guid_bytes("A42E7CDA-D03F-480C-9CC2-A4DE20ABB878").unwrap();
        let lower = parse_guid_bytes("a42e7cda-d03f-480c-9cc2-a4de20abb878").unwrap();
        assert_eq!(upper, lower);
        assert_eq!(&upper[0..4], &[0xda, 0x7c, 0x2e, 0xa4]);
        assert_eq!(&upper[4..6], &[0x3f, 0xd0]);
        assert_eq!(&upper[6..8], &[0x0c, 0x48]);
        assert_eq!(
            &upper[8..16],
            &[0x9c, 0xc2, 0xa4, 0xde, 0x20, 0xab, 0xb8, 0x78]
        );
        for bad in [
            "",
            "11111111-2222-4333-8444-55555555555",
            "11111111_2222-4333-8444-555555555555",
            "zzzzzzzz-2222-4333-8444-555555555555",
        ] {
            assert!(parse_guid_bytes(bad).is_err());
        }
    }

    #[test]
    fn config_rejects_bounds_and_lun_collisions() {
        let vm = sample_hyperv();
        let ctr = sample_container();

        let mut both_states = vm.clone();
        both_states.save_state = Some(PathBuf::from(r"C:\s1.vmrs"));
        both_states.restore_state = Some(PathBuf::from(r"C:\s2.vmrs"));
        assert!(both_states.validate().is_err());

        let mut bad_ep = ctr.clone();
        bad_ep.hns_endpoint_id = Some("not-a-guid".into());
        assert!(bad_ep.validate().is_err());

        let mut bad_net = ctr.clone();
        bad_net.hns_network_id = Some("not-a-guid".into());
        assert!(bad_net.validate().is_err());

        let mut lun_dup = vm.clone();
        lun_dup.restore_state = Some(PathBuf::from(r"C:\s.vmrs"));
        lun_dup.hot_attach_vhdxs.push(VolumeDisk {
            path: PathBuf::from(r"C:\dup.vhdx"),
            read_only: false,
            lun: 2,
        });
        assert!(lun_dup.validate().is_err());

        let mut empty_vol = vm.clone();
        empty_vol.volume_vhdxs[0].path = PathBuf::new();
        assert!(empty_vol.validate().is_err());

        let mut ctr_low_mem = ctr.clone();
        ctr_low_mem.memory_mib = 256;
        assert!(ctr_low_mem.validate().is_err());

        let mut ctr_no_layers = ctr.clone();
        ctr_no_layers.container.as_mut().unwrap().layers.clear();
        assert!(ctr_no_layers.validate().is_err());

        let mut ctr_empty_sandbox = ctr.clone();
        ctr_empty_sandbox.container.as_mut().unwrap().sandbox_folder = PathBuf::new();
        assert!(ctr_empty_sandbox.validate().is_err());

        let mut ctr_with_hv = ctr.clone();
        ctr_with_hv.hyperv = vm.hyperv.clone();
        assert!(ctr_with_hv.validate().is_err());

        let mut ctr_proc_save = ctr.clone();
        ctr_proc_save.save_state = Some(PathBuf::from(r"C:\save.vmrs"));
        ctr_proc_save.container_process = Some(serde_json::json!({"CommandLine": "cmd.exe"}));
        assert!(ctr_proc_save.validate().is_err());

        let mut vm_low_cpu = vm.clone();
        vm_low_cpu.cpus = 1;
        assert!(vm_low_cpu.validate().is_err());

        let mut vm_low_mem = vm.clone();
        vm_low_mem.memory_mib = 1024;
        assert!(vm_low_mem.validate().is_err());

        let mut vm_bad_mac = vm.clone();
        vm_bad_mac.hyperv.as_mut().unwrap().mac_address = "not-a-mac".into();
        assert!(vm_bad_mac.validate().is_err());

        let mut vm_bad_sb = vm.clone();
        vm_bad_sb.hyperv.as_mut().unwrap().secure_boot_template = Some("bad".into());
        assert!(vm_bad_sb.validate().is_err());

        let mut vm_with_ctr = vm.clone();
        vm_with_ctr.container = ctr.container.clone();
        assert!(vm_with_ctr.validate().is_err());
    }
}
