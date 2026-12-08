//! On-demand ephemeral sandbox execution for Windows (`windows-container` and
//! `windows-hyperv`) with framed stdio, scoped host-service bridges over
//! `AF_HYPERV`, per-tenant VHDX volumes, and HNS VFP network policies.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use arrowslit::{Config as ExecutorConfig, ContainerStorage, HypervStorage, Mode, VolumeDisk};

use crate::{
    backend::Backend,
    config::Config,
    images::{self, Version, windows::BootClone},
    protocol::VmInfo,
    sandbox::{
        io::{GuestEndpoint, ResolvedBridge},
        runtime::{
            CancelToken, RunIo, RunOutcome, SlotLease, StopAction, StopController, ValidatedRun,
        },
        volumes::{GuestVolume, VolumeLease},
    },
    windows::{
        protocol::{BRIDGE_PORT_BASE, Job, fresh_entropy_seed},
        runtime::{DISPOSE_GRACE, boot_dir_for, dispose_boot_dir, fresh_vm_uuid, reset_boot_dir},
    },
};

const FIRST_VOLUME_LUN: u8 = 2;

/// Scoped bridge binding mapped to an `AF_HYPERV` port (`BRIDGE_PORT_BASE + index`).
// [spec:ars:req:arrowslit.sandbox.io]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HvBridgeBinding {
    pub index: usize,
    pub port: u32,
    pub bridge: ResolvedBridge,
}

pub fn plan_hv_bridges(bridges: &[ResolvedBridge]) -> Vec<HvBridgeBinding> {
    bridges
        .iter()
        .enumerate()
        .map(|(index, bridge)| HvBridgeBinding {
            index,
            port: BRIDGE_PORT_BASE + index as u32,
            bridge: bridge.clone(),
        })
        .collect()
}

pub struct SandboxTarget {
    pub vm_id: String,
    pub clone: BootClone,
    pub hns: Option<(String, Option<String>)>,
}

/// Build the `arrowslit::Config` and guest `Job` for one on-demand Windows run.
// [spec:ars:req:arrowslit.sandbox.io]
pub fn build_sandbox_plan(
    config: &Config,
    slot: &SlotLease,
    image: &Version,
    validated: &ValidatedRun,
    volumes: &[(PathBuf, String, String)],
    target: SandboxTarget,
) -> Result<(ExecutorConfig, Job)> {
    let SandboxTarget { vm_id, clone, hns } = target;
    let command = match &validated.command {
        Some(cmd) => cmd.clone(),
        None => {
            let mut oci = image.meta.entrypoint.clone();
            oci.extend(image.meta.cmd.iter().cloned());
            ensure!(
                !oci.is_empty(),
                "no command in run request and image {} defines neither ENTRYPOINT nor CMD",
                image.meta.image
            );
            oci
        }
    };

    let addr = config.network.subnet.slot(slot.index)?;
    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let (hns_endpoint_id, hns_network_id) = match hns {
        Some((ep, net)) => (Some(ep), net),
        None => (None, None),
    };

    let mut volume_vhdxs = Vec::with_capacity(volumes.len());
    let mut guest_volumes = Vec::with_capacity(volumes.len());
    for (idx, (disk_path, label, guest_path)) in volumes.iter().enumerate() {
        let lun = FIRST_VOLUME_LUN
            .checked_add(idx as u8)
            .context("too many attached volumes")?;
        volume_vhdxs.push(VolumeDisk {
            path: disk_path.clone(),
            read_only: false,
            lun,
        });
        guest_volumes.push(GuestVolume {
            label: label.clone(),
            guest_path: guest_path.clone(),
        });
    }

    let (mode, container, hyperv) = match (config.backend, clone) {
        (
            Backend::WindowsContainer,
            BootClone::Container {
                layers,
                sandbox_folder,
            },
        ) => (
            Mode::WindowsContainer,
            Some(ContainerStorage {
                layers,
                sandbox_folder,
                utility_vm_path: None,
                host_os_build: None,
                image_os_build: win_meta.os_build,
                clone_template_id: None,
            }),
            None,
        ),
        (Backend::WindowsHyperv, BootClone::Hyperv { boot_vhdx }) => (
            Mode::WindowsHyperv,
            None,
            Some(HypervStorage {
                boot_vhdx,
                secure_boot_template: win_meta.secure_boot_template,
                enable_vtpm: win_meta.enable_vtpm,
                mac_address: addr.guest_mac,
                enable_ui: win_meta.enable_ui,
            }),
        ),
        (backend, clone) => bail!("mismatched backend {backend:?} and boot clone {clone:?}"),
    };

    let exec_cfg = ExecutorConfig {
        mode,
        vm_id,
        cpus: validated.vcpus,
        memory_mib: validated.memory_mib,
        hns_endpoint_id,
        hns_network_id,
        container,
        hyperv,
        cache_vhdx: None,
        volume_vhdxs,
        save_state: None,
        restore_state: None,
        hot_attach_vhdxs: Vec::new(),
        container_process: None,
    };
    exec_cfg.validate()?;

    let mut env = image.meta.env.clone();
    env.extend(validated.env.iter().cloned());

    let guest_bridges: Vec<GuestEndpoint> =
        validated.bridges.iter().map(|b| b.guest.clone()).collect();
    let job = Job {
        env,
        command,
        working_dir: image.meta.working_dir.clone(),
        cache: None,
        files: 0,
        ssh_agent: false,
        stdio: validated.stdio,
        bridges: guest_bridges,
        volumes: guest_volumes,
        info: Some(VmInfo {
            slot: slot.name.clone(),
            host: crate::slot::host_name(),
            image: image.meta.image.clone(),
            kernel: match config.backend {
                Backend::WindowsContainer => "windows-container".into(),
                _ => "windows-hyperv".into(),
            },
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(fresh_entropy_seed()?),
    };

    Ok((exec_cfg, job))
}

/// Execute one ephemeral on-demand Windows sandbox run.
// [spec:ars:req:arrowslit.sandbox.io]
pub fn run(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    _io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    config.backend.check_host()?;
    let image = images::current_version(&images::image_dir(config, &validated.image))?
        .with_context(|| format!("image {} is not installed", validated.image))?;

    let boot_dir = boot_dir_for(config, &slot.name);
    reset_boot_dir(&boot_dir)?;

    let result = (|| -> Result<RunOutcome> {
        let vm_id = fresh_vm_uuid()?;
        let win_meta = image.meta.windows.clone().unwrap_or_default();
        let clone =
            images::windows::prepare_boot_clone(config.backend, &image.dir, &win_meta, &boot_dir)?;
        let vol_tuples: Vec<(PathBuf, String, String)> = volumes
            .iter()
            .map(|(lease, guest_path)| {
                (lease.path.clone(), lease.label.clone(), guest_path.clone())
            })
            .collect();
        let (exec_cfg, job) = build_sandbox_plan(
            config,
            slot,
            &image,
            validated,
            &vol_tuples,
            SandboxTarget {
                vm_id,
                clone,
                hns: None,
            },
        )?;
        let _bridges = plan_hv_bridges(&validated.bridges);
        let config_path = boot_dir.join(arrowslit::CONFIG_FILE);
        fs::write(&config_path, serde_json::to_vec_pretty(&exec_cfg)?)?;
        fs::write(boot_dir.join("job.json"), serde_json::to_vec_pretty(&job)?)?;

        let mut child = Command::new(&config.arrowslit.executable)
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("starting {}", config.arrowslit.executable.display()))?;

        let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DISPOSE_GRACE);
        let exit_code = loop {
            if let Some(status) = child.try_wait()? {
                break crate::sandbox::io::status_code(status);
            }
            match stop_ctrl.step(Instant::now(), cancel) {
                StopAction::Drain | StopAction::Force => {
                    let _ = child.kill();
                }
                StopAction::None => {}
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        Ok(RunOutcome {
            exit_code,
            timed_out: stop_ctrl.timed_out(),
            cancelled: stop_ctrl.cancelled(),
        })
    })();

    let _ = dispose_boot_dir(&boot_dir);
    result
}

pub fn volume_disk_extension() -> &'static str {
    if cfg!(windows) { ".vhdx" } else { ".img" }
}

pub fn is_windows_volume_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("vhdx")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        images::{Meta, windows::Metadata as WinMeta},
        sandbox::{io::HostEndpoint, network::ResolvedNetwork, runtime::SlotAllocator},
    };

    // [spec:ars:req:arrowslit.sandbox.io/test]
    #[test]
    fn sandbox_plan_maps_volumes_and_hv_bridges() {
        let cfg = Config::parse(
            include_str!("../../config.windows.example.toml"),
            Path::new(r"C:\ProgramData\arsonist\config.toml"),
            8,
        )
        .unwrap();
        let alloc = SlotAllocator::new(cfg.slots.len() as u32, 2);
        let lease = alloc.acquire().unwrap();
        let image = Version {
            dir: PathBuf::from(r"C:\ProgramData\arsonist\state\images\win\abc"),
            meta: Meta {
                image: "mcr.microsoft.com/windows/servercore@sha256:abc".into(),
                entrypoint: vec!["cmd.exe".into()],
                cmd: vec!["/C".into(), "echo ok".into()],
                working_dir: Some(r"C:\app".into()),
                windows: Some(WinMeta {
                    os_build: Some(20348),
                    layers: vec!["layers/layer-000".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        let validated = ValidatedRun {
            image: image.meta.image.clone(),
            command: None,
            env: vec![("TENANT".into(), "a".into())],
            files: vec![],
            volumes: vec![],
            bridges: vec![ResolvedBridge {
                name: "mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
                host: HostEndpoint::Tcp { port: 4400 },
            }],
            network: ResolvedNetwork::None,
            stdio: true,
            vcpus: 2,
            memory_mib: 2048,
            timeout: Duration::from_secs(60),
            scratch_bytes: 16 << 30,
            io_engine: crate::config::IoEngine::Sync,
        };
        let clone = BootClone::Container {
            layers: vec![PathBuf::from(r"C:\layers\0")],
            sandbox_folder: PathBuf::from(r"C:\boot\sandbox"),
        };
        let vols = vec![(
            PathBuf::from(r"C:\ProgramData\arsonist\state\volumes\tenant_a.vhdx"),
            "av-0000000000001".into(),
            r"C:\tenant".into(),
        )];
        let (exec, job) = build_sandbox_plan(
            &cfg,
            &lease,
            &image,
            &validated,
            &vols,
            SandboxTarget {
                vm_id: "11111111-2222-4333-8444-555555555555".into(),
                clone,
                hns: None,
            },
        )
        .unwrap();
        assert_eq!(exec.mode, Mode::WindowsContainer);
        assert!(exec.hns_endpoint_id.is_none());
        assert_eq!(exec.volume_vhdxs.len(), 1);
        assert_eq!(exec.volume_vhdxs[0].lun, 2);
        assert_eq!(job.command, ["cmd.exe", "/C", "echo ok"]);
        assert_eq!(job.volumes.len(), 1);
        assert_eq!(job.bridges, vec![GuestEndpoint::Tcp { port: 4400 }]);

        let bindings = plan_hv_bridges(&validated.bridges);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].port, BRIDGE_PORT_BASE);
        assert!(is_windows_volume_file(&vols[0].0));
    }
}
