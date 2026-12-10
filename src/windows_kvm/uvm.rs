//! Windows Server 2025 LTSC KVM Utility VM (UVM) container execution:
//! runs stock `windows/amd64` OCI container images (`nanoserver:ltsc2025`,
//! `servercore:ltsc2025`, `windows:ltsc2025`) inside a warm-restored KVM VM
//! using process-isolated HCS (`HvPartition: false`) via `crates/arrowslit`.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use arrowslit::{Config as ArrowslitConfig, ContainerStorage, Mode};

use crate::config::Config;
use crate::host::resolve_ovmf_pair;
use crate::images::{self, Version, windows as win_images};
use crate::sandbox::volumes::GuestVolume;
use crate::windows::protocol::{Job, build_hcs_process_params, fresh_entropy_seed};
use crate::windows::runtime::fresh_vm_uuid;
use crate::windows_kvm::{
    cache,
    runtime::{copy_ovmf_vars, now_utc_unix_secs},
    vm::{QemuConfig, ScsiDisk},
    vsock,
};
#[cfg(target_os = "linux")]
use crate::windows_kvm::{qmp::QmpClient, vm::QemuInstance};

pub const LAYERS_DISK_FILE: &str = "layers.ntfs.img";
pub const SANDBOX_DISK_FILE: &str = "sandbox.ntfs.img";
pub const LAYERS_DISK_LABEL: &str = "arsonist-layers";
pub const SANDBOX_DISK_LABEL: &str = "arsonist-sbox";
pub const LAYERS_MOUNT_PATH: &str = r"C:\ProgramData\arsonist\uvm-layers";
pub const SANDBOX_MOUNT_PATH: &str = r"C:\ProgramData\arsonist\uvm-sandbox";
pub const ARROWSLIT_GUEST_EXE: &str = r"C:\Program Files\Arsonist\arrowslit.exe";
pub const ARSONIST_GUEST_EXE: &str = r"C:\Program Files\Arsonist\arsonist.exe";
pub const UVM_VM_JSON_PATH: &str = r"C:\ProgramData\arsonist\uvm-sandbox\vm.json";
const MIN_LAYERS_DISK_BYTES: u64 = 2 << 30;
const DEFAULT_SANDBOX_DISK_BYTES: u64 = 4 << 30;
const PREP_BLOBS_DIR: &str = "blobs";

fn prep_blob_name(idx: usize) -> String {
    format!("layer-{idx:03}.blob")
}

/// True when `image` is a standard `windows/amd64` OCI container image
/// (staged OCI layers without `/disk.vhdx` or `/disk.qcow2`).
// [spec:ars:req:windows-kvm.uvm.container]
pub fn is_container_image(image: &Version) -> bool {
    win_images::kvm_base_disk(&image.dir).is_none()
        && image
            .meta
            .windows
            .as_ref()
            .is_some_and(|w| !w.layers.is_empty())
}

/// Resolved execution plan for running one Windows OCI container image inside
/// the configured Server 2025 LTSC KVM Utility VM.
// [spec:ars:req:windows-kvm.uvm.container]
#[derive(Debug, Clone)]
pub struct UvmContainerPlan {
    pub uvm_image: Version,
    pub layer_disk: PathBuf,
    pub sandbox_disk: PathBuf,
    pub prep_needed: bool,
    pub staged_blobs: Vec<PathBuf>,
    pub layer_count: usize,
    pub layer_disk_bytes: u64,
    pub sandbox_disk_bytes: u64,
}

/// Resolve the KVM UVM image, finalized layer disk, and per-boot sandbox disk
/// for a standard `windows/amd64` OCI container image.
// [spec:ars:req:windows-kvm.uvm.container]
pub fn plan_uvm_container(
    config: &Config,
    target_image: &Version,
    boot_dir: &Path,
) -> Result<UvmContainerPlan> {
    ensure!(
        is_container_image(target_image),
        "image {} is not a Windows OCI container image",
        target_image.meta.image
    );
    let uvm_ref = config.windows_kvm.uvm_image.as_deref().context(
        "windows_kvm.uvm_image must be configured to run Windows OCI container images on windows-kvm",
    )?;
    let uvm_image = images::current_image(config, uvm_ref)?.with_context(|| {
        format!(
            "windows_kvm.uvm_image {uvm_ref} is not installed; run `arsonist images pull {uvm_ref}`"
        )
    })?;
    ensure!(
        win_images::kvm_base_disk(&uvm_image.dir).is_some(),
        "windows_kvm.uvm_image {uvm_ref} must contain /disk.qcow2 or /disk.vhdx"
    );

    let win_meta = target_image
        .meta
        .windows
        .as_ref()
        .context("missing windows metadata on container image")?;
    let mut staged_blobs = Vec::with_capacity(win_meta.layers.len());
    let mut blob_bytes = 0u64;
    for rel in win_meta.layers.iter().rev() {
        let p = target_image.dir.join(rel);
        ensure!(
            p.is_file(),
            "staged container layer blob missing at {}",
            p.display()
        );
        blob_bytes = blob_bytes.saturating_add(fs::metadata(&p)?.len());
        staged_blobs.push(p);
    }

    let layer_disk = target_image.dir.join(LAYERS_DISK_FILE);
    let prep_needed = !layer_disk.is_file();
    let layer_disk_bytes = blob_bytes.saturating_mul(4).max(MIN_LAYERS_DISK_BYTES);

    Ok(UvmContainerPlan {
        uvm_image,
        layer_disk,
        sandbox_disk: boot_dir.join(SANDBOX_DISK_FILE),
        prep_needed,
        layer_count: staged_blobs.len(),
        staged_blobs,
        layer_disk_bytes,
        sandbox_disk_bytes: DEFAULT_SANDBOX_DISK_BYTES,
    })
}

/// Build the `arrowslit::Config` (`HvPartition: false`) and outer `windows-guest`
/// `Job` that runs `inner_job` inside a process-isolated Windows Server Silo
/// within the KVM UVM.
// [spec:ars:req:windows-kvm.uvm.container]
pub fn build_uvm_container_job(
    inner_job: &Job,
    layer_count: usize,
    cpus: u32,
    memory_mib: u64,
) -> Result<(Job, ArrowslitConfig)> {
    ensure!(
        layer_count > 0,
        "container image must have at least one layer"
    );
    let mut layers = Vec::with_capacity(layer_count);
    for idx in (0..layer_count).rev() {
        layers.push(PathBuf::from(format!(
            r"{LAYERS_MOUNT_PATH}\layers\layer-{idx:03}"
        )));
    }
    let vm_id = fresh_vm_uuid()?;
    let container_process = build_hcs_process_params(inner_job)?;
    let arrowslit_cfg = ArrowslitConfig {
        mode: Mode::WindowsContainer,
        vm_id,
        cpus,
        memory_mib,
        hns_endpoint_id: None,
        hns_network_id: None,
        container: Some(ContainerStorage {
            layers,
            sandbox_folder: PathBuf::from(format!(r"{SANDBOX_MOUNT_PATH}\sandbox")),
            utility_vm_path: None,
            host_os_build: None,
            image_os_build: None,
            clone_template_id: None,
            process_isolated: true,
            create_sandbox: true,
        }),
        hyperv: None,
        cache_vhdx: None,
        volume_vhdxs: Vec::new(),
        save_state: None,
        restore_state: None,
        hot_attach_vhdxs: Vec::new(),
        container_process: Some(container_process),
    };
    arrowslit_cfg.validate()?;

    let mut volumes = vec![
        GuestVolume {
            label: LAYERS_DISK_LABEL.into(),
            guest_path: LAYERS_MOUNT_PATH.into(),
            root: None,
        },
        GuestVolume {
            label: SANDBOX_DISK_LABEL.into(),
            guest_path: SANDBOX_MOUNT_PATH.into(),
            root: None,
        },
    ];
    volumes.extend(inner_job.volumes.iter().cloned());

    let outer_job = Job {
        env: inner_job.env.clone(),
        command: vec![ARROWSLIT_GUEST_EXE.into(), UVM_VM_JSON_PATH.into()],
        working_dir: Some(SANDBOX_MOUNT_PATH.into()),
        cache: inner_job.cache.clone(),
        files: 0,
        ssh_agent: inner_job.ssh_agent,
        stdio: inner_job.stdio,
        bridges: inner_job.bridges.clone(),
        volumes,
        info: inner_job.info.clone(),
        entropy_seed: Some(fresh_entropy_seed()?),
        utc_unix_secs: Some(now_utc_unix_secs()),
    };
    Ok((outer_job, arrowslit_cfg))
}

/// Build the prep-boot `Job` sent to a short-lived Server 2025 LTSC KVM UVM to
/// unpack staged OCI blobs and finalize them with `vmcompute.dll` onto the
/// cached NTFS layer disk (`layers.ntfs.img`), by running [`FinalizeLayers`]
/// as `arsonist.exe images finalize-layers`.
// [spec:ars:req:windows-kvm.uvm.container]
pub fn build_uvm_prep_job(layer_count: usize, tar_bytes: u64) -> Result<Job> {
    ensure!(layer_count > 0, "prep job requires at least one layer blob");
    Ok(Job {
        env: Vec::new(),
        command: vec![
            ARSONIST_GUEST_EXE.into(),
            "images".into(),
            "finalize-layers".into(),
            LAYERS_MOUNT_PATH.into(),
            layer_count.to_string(),
        ],
        working_dir: Some(LAYERS_MOUNT_PATH.into()),
        cache: None,
        files: tar_bytes,
        ssh_agent: false,
        stdio: false,
        bridges: Vec::new(),
        volumes: vec![GuestVolume {
            label: LAYERS_DISK_LABEL.into(),
            guest_path: LAYERS_MOUNT_PATH.into(),
            root: None,
        }],
        info: None,
        entropy_seed: Some(fresh_entropy_seed()?),
        utc_unix_secs: Some(now_utc_unix_secs()),
    })
}

/// `arsonist images finalize-layers DIR COUNT`, which the prep boot runs inside
/// the UVM: unpack the `COUNT` layer blobs the host staged at
/// `DIR\blobs\layer-NNN.blob` (base first) into `DIR\layers\layer-NNN`, the
/// paths [`build_uvm_container_job`] hands HCS, and finalize them there with
/// `vmcompute.dll`, which records those paths.
// [spec:ars:req:windows-kvm.uvm.container]
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct FinalizeLayers {
    /// The mounted layer disk, which must hold blobs\ and no layers\ yet.
    pub dir: PathBuf,
    /// How many layer blobs the host staged.
    #[arg(value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
    pub count: usize,
}

impl FinalizeLayers {
    // [spec:ars:req:windows-kvm.uvm.container]
    pub fn run(&self) -> Result<()> {
        let blobs = self.staged_blobs()?;
        #[cfg(windows)]
        {
            win_images::build_container_layers_in_place(&blobs, &self.dir)?;
            fs::remove_dir_all(self.dir.join(PREP_BLOBS_DIR))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = blobs;
            anyhow::bail!("finalize-layers needs vmcompute.dll: it runs inside the Windows UVM")
        }
    }

    /// The staged blobs, base first, refusing a layout the host did not stage:
    /// a count other than the blobs present, or layers already finalized.
    fn staged_blobs(&self) -> Result<Vec<PathBuf>> {
        let dir = &self.dir;
        ensure!(dir.is_absolute(), "{} is not absolute", dir.display());
        let layers = dir.join("layers");
        ensure!(
            !layers.exists(),
            "{} already exists; finalize-layers wants a fresh layer disk",
            layers.display()
        );
        let blob_dir = dir.join(PREP_BLOBS_DIR);
        let staged = fs::read_dir(&blob_dir)
            .with_context(|| format!("reading {}", blob_dir.display()))?
            .count();
        ensure!(
            staged == self.count,
            "{} holds {staged} entries, but {} layer blobs were given",
            blob_dir.display(),
            self.count
        );
        (0..self.count)
            .map(|idx| {
                let blob = blob_dir.join(prep_blob_name(idx));
                ensure!(
                    blob.is_file(),
                    "staged layer blob missing at {}",
                    blob.display()
                );
                Ok(blob)
            })
            .collect()
    }
}

/// Ensure the finalized NTFS container layer disk (`<version_dir>/layers.ntfs.img`)
/// exists, running a one-time short-lived UVM prep boot when missing.
// [spec:ars:req:windows-kvm.uvm.container]
pub fn ensure_uvm_layer_disk(
    config: &Config,
    plan: &UvmContainerPlan,
    slot_index: u32,
) -> Result<()> {
    if !plan.prep_needed && plan.layer_disk.is_file() {
        return Ok(());
    }
    let partial = plan.layer_disk.with_extension("ntfs.partial");
    let _ = fs::remove_file(&partial);
    cache::create_ntfs_image(
        &config.windows_kvm.mkfs_ntfs,
        &partial,
        plan.layer_disk_bytes,
        LAYERS_DISK_LABEL,
    )?;

    let prep_dir = plan
        .layer_disk
        .parent()
        .context("layer disk parent")?
        .join(".uvm-prep");
    let _ = fs::remove_dir_all(&prep_dir);
    fs::create_dir_all(&prep_dir)?;

    let overlay = win_images::prepare_kvm_boot_overlay(
        &config.windows_kvm.qemu_img,
        &plan.uvm_image.dir,
        &prep_dir,
    )?;
    let (ovmf_code, default_vars) = resolve_ovmf_pair(
        config.windows_kvm.ovmf_code.as_deref(),
        config.windows_kvm.ovmf_vars.as_deref(),
    )?;
    let vars_template = win_images::kvm_ovmf_vars(&plan.uvm_image.dir).unwrap_or(default_vars);
    let ovmf_vars = copy_ovmf_vars(&vars_template, &prep_dir)?;

    let win_meta = plan.uvm_image.meta.windows.clone().unwrap_or_default();
    let uid = config.uid_base + slot_index;
    let vsock_cid = vsock::slot_vsock_cid(slot_index)?;
    let qemu_cfg = QemuConfig {
        qemu_bin: config.windows_kvm.qemu.clone(),
        swtpm_bin: config.windows_kvm.swtpm.clone(),
        boot_dir: prep_dir.clone(),
        qmp_socket: prep_dir.join("qmp.sock"),
        vcpus: 2,
        memory_mib: 2048,
        uid,
        gid: uid,
        boot_disk: overlay,
        ovmf_code,
        ovmf_vars,
        secure_boot: win_meta.secure_boot_template.is_some(),
        enable_vtpm: win_meta.enable_vtpm,
        swtpm_state_dir: None,
        enable_ui: false,
        vsock_cid,
        tap: None,
        extra_disks: vec![ScsiDisk {
            node_name: "layersdisk".into(),
            dev_id: "layers0".into(),
            path: partial.clone(),
            format: "raw".into(),
            read_only: false,
            lun: 1,
        }],
        memory_backing: None,
        incoming_defer: false,
        serial_log: Some(prep_dir.join("serial.log")),
    };

    let prep_res = run_uvm_prep_boot(&qemu_cfg, &plan.staged_blobs);
    let _ = fs::remove_dir_all(&prep_dir);
    if let Err(err) = prep_res {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }
    fs::rename(&partial, &plan.layer_disk)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_uvm_prep_boot(qemu_cfg: &QemuConfig, staged_blobs: &[PathBuf]) -> Result<()> {
    use std::sync::mpsc;

    use crate::windows::runtime::{HostEvent, pack_files_tar, start_host_control_session};

    let mut entries = Vec::with_capacity(staged_blobs.len());
    for (idx, blob) in staged_blobs.iter().enumerate() {
        let bytes = fs::read(blob).with_context(|| format!("reading {}", blob.display()))?;
        entries.push((
            format!(
                r"{LAYERS_MOUNT_PATH}\{PREP_BLOBS_DIR}\{}",
                prep_blob_name(idx)
            ),
            bytes,
        ));
    }
    let tar_bytes = pack_files_tar(&entries)?;
    let job = build_uvm_prep_job(staged_blobs.len(), tar_bytes.len() as u64)?;

    let mut inst = QemuInstance::spawn(qemu_cfg)?;
    let mut qmp = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(10))?;
    let stream = vsock::VsockStream::connect_retry(
        qemu_cfg.vsock_cid,
        vsock::CONTROL_PORT,
        Duration::from_secs(180),
    )?;
    let (tx, rx) = mpsc::channel();
    let (_handle, reader) =
        start_host_control_session(stream.clone(), stream, &job, &tar_bytes, tx)?;

    let mut ok = false;
    while let Ok(ev) = rx.recv_timeout(Duration::from_secs(300)) {
        match ev {
            HostEvent::Started => {}
            HostEvent::Exited { success, .. } => {
                ok = success;
                break;
            }
            HostEvent::Disconnected(_) => break,
        }
    }
    let _ = qmp.quit();
    inst.kill();
    let _ = reader.join();
    ensure!(ok, "UVM container layer prep boot failed");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run_uvm_prep_boot(_qemu_cfg: &QemuConfig, _staged_blobs: &[PathBuf]) -> Result<()> {
    anyhow::bail!("UVM container layer prep boot requires Linux x86_64")
}

/// Prepare the per-boot writable NTFS sandbox disk (`<boot_dir>/sandbox.ntfs.img`).
pub fn prepare_sandbox_disk(config: &Config, plan: &UvmContainerPlan) -> Result<PathBuf> {
    cache::create_ntfs_image(
        &config.windows_kvm.mkfs_ntfs,
        &plan.sandbox_disk,
        plan.sandbox_disk_bytes,
        SANDBOX_DISK_LABEL,
    )?;
    Ok(plan.sandbox_disk.clone())
}

/// Return the SCSI disk specs to hot-attach for a KVM UVM container run:
/// read-only finalized layer disk (LUN 10) + writable per-boot sandbox disk (LUN 11).
pub fn uvm_container_scsi_disks(plan: &UvmContainerPlan) -> Vec<ScsiDisk> {
    vec![
        ScsiDisk {
            node_name: "uvmlayers".into(),
            dev_id: "scsi-uvmlayers".into(),
            path: plan.layer_disk.clone(),
            format: "raw".into(),
            read_only: true,
            lun: 10,
        },
        ScsiDisk {
            node_name: "uvmsandbox".into(),
            dev_id: "scsi-uvmsandbox".into(),
            path: plan.sandbox_disk.clone(),
            format: "raw".into(),
            read_only: false,
            lun: 11,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::{Meta, windows::Metadata as WinMeta};

    // [spec:ars:req:windows-kvm.uvm.container/test]
    #[test]
    fn uvm_container_plan_builds_process_isolated_hcs_job() {
        let root = std::env::temp_dir().join(format!("arsonist-kvm-uvm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state = root.join("state");
        let cfg = Config::parse(
            &format!(
                r#"
backend = "windows-kvm"
state_dir = '{}'

[windows_kvm]
uvm_image = "ghcr.io/example/win2025-uvm:latest"

[pools.win]
image = "mcr.microsoft.com/windows/nanoserver:ltsc2025"
count = 1
memory = "2G"
"#,
                state.display()
            ),
            Path::new("/etc/arsonist/config.toml"),
            8,
        )
        .unwrap();

        // Install a mock UVM image generation with disk.qcow2.
        let uvm_dir = images::image_dir(&cfg, "ghcr.io/example/win2025-uvm:latest").join("aaa");
        fs::create_dir_all(&uvm_dir).unwrap();
        fs::write(uvm_dir.join(win_images::DISK_QCOW2_FILE), b"qcow2").unwrap();
        fs::write(
            uvm_dir.join("image.json"),
            serde_json::to_vec(&Meta {
                image: "ghcr.io/example/win2025-uvm@sha256:aaa".into(),
                reference: Some("ghcr.io/example/win2025-uvm:latest".into()),
                windows: Some(WinMeta {
                    os_build: Some(26100),
                    enable_ui: false,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        images::set_current(
            &images::image_dir(&cfg, "ghcr.io/example/win2025-uvm:latest"),
            "aaa",
        )
        .unwrap();

        // Create a staged container image version with 2 OCI blobs.
        let ctr_dir = root.join("ctr-version");
        fs::create_dir_all(ctr_dir.join("oci-layers")).unwrap();
        fs::write(ctr_dir.join("oci-layers/layer-000.blob"), b"base").unwrap();
        fs::write(ctr_dir.join("oci-layers/layer-001.blob"), b"app").unwrap();
        let ctr_image = Version {
            dir: ctr_dir.clone(),
            meta: Meta {
                image: "mcr.microsoft.com/windows/nanoserver@sha256:bbb".into(),
                windows: Some(WinMeta {
                    layers: vec![
                        "oci-layers/layer-001.blob".into(),
                        "oci-layers/layer-000.blob".into(),
                    ],
                    enable_ui: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
        };

        assert!(is_container_image(&ctr_image));
        let boot_dir = root.join("boot");
        let plan = plan_uvm_container(&cfg, &ctr_image, &boot_dir).unwrap();
        assert!(plan.prep_needed);
        assert_eq!(plan.layer_count, 2);

        let disks = uvm_container_scsi_disks(&plan);
        assert_eq!(disks.len(), 2);
        assert!(disks[0].read_only);
        assert!(!disks[1].read_only);

        let inner = Job {
            env: vec![("HELLO".into(), "world".into())],
            command: vec!["cmd.exe".into(), "/C".into(), "echo ok".into()],
            working_dir: Some(r"C:\".into()),
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: true,
            bridges: vec![],
            volumes: vec![],
            info: None,
            entropy_seed: None,
            utc_unix_secs: None,
        };
        let (outer, arrowslit_cfg) = build_uvm_container_job(&inner, 2, 2, 2048).unwrap();
        assert_eq!(outer.command[0], ARROWSLIT_GUEST_EXE);
        assert!(outer.stdio);
        assert_eq!(outer.volumes.len(), 2);
        let storage = arrowslit_cfg.container.as_ref().unwrap();
        assert!(storage.process_isolated && storage.create_sandbox);

        let hcs_doc = arrowslit::hcs_schema::build_compute_system_document(&arrowslit_cfg).unwrap();
        assert_eq!(hcs_doc["SystemType"], "Container");
        assert_eq!(hcs_doc["HvPartition"], false);
        assert!(hcs_doc.get("HvRuntime").is_none());

        let prep = build_uvm_prep_job(2, 1024).unwrap();
        assert_eq!(prep.files, 1024);
        assert_eq!(prep.volumes.len(), 1);

        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:windows-kvm.uvm.container/test]
    #[test]
    fn finalize_layers_takes_exactly_the_staged_blobs() {
        let dir =
            std::env::temp_dir().join(format!("arsonist-kvm-finalize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let blob_dir = dir.join(PREP_BLOBS_DIR);
        fs::create_dir_all(&blob_dir).unwrap();
        for idx in 0..2 {
            fs::write(blob_dir.join(prep_blob_name(idx)), b"blob").unwrap();
        }
        let finalize = |dir: &Path, count| FinalizeLayers {
            dir: dir.to_path_buf(),
            count,
        };

        assert_eq!(
            finalize(&dir, 2).staged_blobs().unwrap(),
            [
                blob_dir.join("layer-000.blob"),
                blob_dir.join("layer-001.blob")
            ]
        );
        for count in [1, 3] {
            let err = finalize(&dir, count).staged_blobs().unwrap_err();
            assert!(err.to_string().contains("holds 2 entries"), "{err}");
        }
        assert!(finalize(Path::new("uvm-layers"), 2).staged_blobs().is_err());

        fs::rename(
            blob_dir.join("layer-001.blob"),
            blob_dir.join("layer-002.blob"),
        )
        .unwrap();
        let err = finalize(&dir, 2).staged_blobs().unwrap_err();
        assert!(err.to_string().contains("layer-001.blob"), "{err}");

        fs::create_dir(dir.join("layers")).unwrap();
        let err = finalize(&dir, 2).staged_blobs().unwrap_err();
        assert!(err.to_string().contains("fresh layer disk"), "{err}");

        fs::remove_dir_all(dir).unwrap();
    }
}
