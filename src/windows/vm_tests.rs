//! Real-host Windows Hyper-V HCS end-to-end tests (`--features windows-vm-tests`).
//!
//! Run on Windows Server 2022/2025 or Windows 11 x86_64 with Hyper-V and
//! Containers features enabled:
//! `cargo test --features windows-vm-tests windows::vm_tests -- --test-threads 1 --nocapture`

use std::{
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use crate::{
    net::Subnet,
    sandbox::{
        daemon::{Client, Limits, SandboxBackend, serve_until},
        network::{NetworkMode, ResolvedNetwork},
        runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest, StdinInput},
        trust::{Access, Scope},
        volumes::VolumeInfo,
    },
    windows::{cache, network, runtime, service, snapshot},
};

#[test]
fn hcs_host_is_ready() {
    arrowslit::hcs::verify_host_ready().expect("Hyper-V HCS must be available on Windows host");
}

#[test]
fn differencing_vhdx_and_dacl_round_trip() {
    let dir = std::env::temp_dir().join(format!("arsonist-win-e2e-{}", std::process::id()));
    let vm_id = runtime::fresh_vm_uuid().unwrap();
    runtime::reset_boot_dir(&dir, &vm_id).unwrap();
    let base = dir.join("base.vhdx");
    let diff = dir.join("diff.vhdx");

    arrowslit::hcs::create_dynamic_vhdx(&base, 64 << 20).unwrap();
    arrowslit::hcs::create_differencing_vhdx(&diff, &base).unwrap();
    arrowslit::confinement::apply_boot_dacl(&diff, &vm_id).unwrap();

    assert!(base.is_file());
    assert!(diff.is_file());
    runtime::dispose_boot_dir(&dir).unwrap();
}

// [spec:ars:req:arrowslit.lifecycle.recovery/test]
#[test]
fn hns_nat_and_vfp_endpoint_round_trip() {
    let subnet: Subnet = "172.30.0.0/16".parse().unwrap();
    let addr = subnet.slot(0).unwrap();
    let net_name = network::HNS_NETWORK_NAME;
    let net_id = network::hns_network_id(net_name);
    let ep_id = runtime::fresh_vm_uuid().unwrap();
    let host_ips = network::host_ipv4_addresses();

    let none_lease = network::allocate_hns_endpoint(
        &net_id,
        net_name,
        &ep_id,
        "arsonist-e2e-none",
        &addr,
        subnet,
        &host_ips,
        &[],
        &ResolvedNetwork::None,
    )
    .unwrap();
    assert!(none_lease.is_none());

    let name = format!("arsonist-e2e-ep-{}", std::process::id());
    let lease = network::allocate_hns_endpoint(
        &net_id,
        net_name,
        &ep_id,
        &name,
        &addr,
        subnet,
        &host_ips,
        &[std::net::Ipv4Addr::new(1, 1, 1, 1)],
        &ResolvedNetwork::Allowlist(vec!["203.0.113.0/24".parse().unwrap()]),
    )
    .expect("HNS endpoint creation with VFP ACLs must succeed")
    .expect("Allowlist policy must allocate an endpoint lease");
    assert_eq!(lease.endpoint_id, ep_id);
    // A boot whose process died never deletes its endpoint, which keeps the
    // address; the next boot of the same name takes it back.
    std::mem::forget(lease);
    let next_id = runtime::fresh_vm_uuid().unwrap();
    let next = network::allocate_hns_endpoint(
        &net_id,
        net_name,
        &next_id,
        &name,
        &addr,
        subnet,
        &host_ips,
        &[],
        &ResolvedNetwork::Egress,
    )
    .expect("a dead boot's endpoint must not hold its address")
    .unwrap();
    assert_eq!(next.endpoint_id, next_id);
    drop(next);
}

#[test]
fn sddl_named_pipe_daemon_round_trip() {
    struct EchoBackend;
    impl SandboxBackend for EchoBackend {
        fn run(
            &self,
            _peer: &crate::sandbox::trust::Peer,
            _request: &RunRequest,
            mut io: RunIo,
            on_started: Box<dyn FnOnce(&arsonist_client::Started) + Send>,
        ) -> anyhow::Result<RunOutcome> {
            on_started(&arsonist_client::Started {
                id: "e2e-win-run".into(),
                ..Default::default()
            });
            if let Some(rx) = io.stdin.take()
                && let Ok(StdinInput::Data(b)) = rx.recv()
            {
                (io.on_stdout)(&b);
            }
            Ok(RunOutcome {
                exit_code: 0,
                timed_out: false,
                cancelled: false,
            })
        }
        fn cancel(&self, _scope: &Scope, _id: &str, _force: bool) -> bool {
            false
        }
        fn cancel_all(&self, _force: bool) {}
        fn list_runs(&self, _scope: &Scope) -> Vec<ActiveRunInfo> {
            vec![]
        }
        fn list_volumes(&self, _scope: &Scope) -> anyhow::Result<Vec<VolumeInfo>> {
            Ok(vec![])
        }
        fn delete_volume(&self, _scope: &Scope, _name: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
    }

    let pipe = PathBuf::from(format!(r"\\.\pipe\arsonist-e2e-{}", std::process::id()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_c = shutdown.clone();
    let pipe_c = pipe.clone();
    let server = thread::spawn(move || {
        let limits = Limits {
            requests: 8,
            streams: 8,
            request_timeout: Duration::from_secs(10),
        };
        let access = Access {
            allowed_sids: vec![],
            trust: crate::config::DaemonTrust::PerPeer,
        };
        if let Err(err) = serve_until(&pipe_c, Arc::new(EchoBackend), access, limits, shutdown_c) {
            eprintln!("serve_until error: {err:#}");
        }
    });

    let client = Client::new(pipe.clone());
    let mut last_err = String::new();
    let mut healthy = false;
    for _ in 0..40 {
        match client.health() {
            Ok(h) if h.ok => {
                healthy = true;
                break;
            }
            Ok(h) => last_err = format!("unhealthy: {h:?}"),
            Err(err) => last_err = format!("{err:#}"),
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        healthy,
        "named pipe daemon did not become healthy: {last_err}"
    );

    let (tx, rx) = mpsc::channel();
    tx.send(StdinInput::Data(b"win-pipe-ok".to_vec())).unwrap();
    tx.send(StdinInput::Eof).unwrap();
    let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let cap_c = captured.clone();
    let req = RunRequest {
        command: Some(vec!["cmd.exe".into()]),
        network: NetworkMode::None,
        ..RunRequest::new("img")
    };
    let (run_id, exit_code) = client
        .run_framed_with_id(
            &req,
            RunIo {
                stdin: Some(rx),
                on_stdout: Box::new(move |b| cap_c.lock().unwrap().extend_from_slice(b)),
                on_stderr: Box::new(|_| {}),
            },
            |_| {},
        )
        .unwrap();
    assert_eq!(run_id, "e2e-win-run");
    assert_eq!(exit_code, 0);
    assert_eq!(*captured.lock().unwrap(), b"win-pipe-ok");

    shutdown.store(true, Ordering::Release);
    let _ = client.health();
    let _ = server.join();
}

#[test]
fn job_object_terminates_child_process_tree() {
    let job = arrowslit::job::JobObject::create_kill_on_close().unwrap();
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep 60",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    job.assign(&child).unwrap();
    job.terminate(137).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(137));
}

#[test]
fn hyperv_vm_boot_save_restore_hot_attach() {
    let dir = PathBuf::from(format!(
        r"C:\ProgramData\arsonist-win-vm-e2e-{}",
        std::process::id()
    ));
    let vm_id = runtime::fresh_vm_uuid().unwrap();
    runtime::reset_boot_dir(&dir, &vm_id).unwrap();
    let base = dir.join("base.vhdx");
    let boot = dir.join("disk.vhdx");
    let extra = dir.join("cache.vhdx");
    let save = dir.join("state.vmrs");

    arrowslit::hcs::create_dynamic_vhdx(&base, 64 << 20).unwrap();
    arrowslit::confinement::apply_readonly_base_dacl(&base).unwrap();
    arrowslit::hcs::create_differencing_vhdx(&boot, &base).unwrap();
    arrowslit::hcs::create_dynamic_vhdx(&extra, 32 << 20).unwrap();

    let cfg = arrowslit::Config {
        mode: arrowslit::Mode::WindowsHyperv,
        vm_id: vm_id.clone(),
        cpus: 2,
        memory_mib: 2048,
        hns_endpoint_id: None,
        hns_network_id: None,
        container: None,
        hyperv: Some(arrowslit::HypervStorage {
            boot_vhdx: boot,
            secure_boot_template: None,
            enable_vtpm: false,
            mac_address: "06:00:ac:1e:00:02".into(),
            enable_ui: true,
        }),
        cache_vhdx: None,
        volume_vhdxs: vec![],
        save_state: Some(save.clone()),
        restore_state: None,
        hot_attach_vhdxs: vec![],
        container_process: None,
        files: 0,
    };
    cfg.validate().unwrap();

    let api = arrowslit::hcs::HcsApi::load().unwrap();
    let system = api.create(&cfg).expect("HcsCreateComputeSystem Gen2 VM");
    system.start().expect("HcsStartComputeSystem Gen2 VM");
    assert!(
        !system.wait_exit(0).unwrap(),
        "Gen 2 VM should still be running before pause/save"
    );
    arrowslit::confinement::apply_boot_dacl(&dir, &vm_id).unwrap();
    system.pause().expect("HcsPauseComputeSystem");
    system
        .save(&save)
        .expect("HcsSaveComputeSystem to state.vmrs");
    assert!(
        save.is_file(),
        "saved state file must exist after HcsSaveComputeSystem"
    );
    let _ = system.terminate();
    let _ = system.wait_exit(15_000);
    drop(system);

    // Copy state.vmrs into a per-boot path with per-VM read/write DACL, then restore.
    let restored_id = runtime::fresh_vm_uuid().unwrap();
    let restored_disk = dir.join("restored.vhdx");
    let restored_save = dir.join("restored.vmrs");
    std::fs::copy(&save, &restored_save).unwrap();
    arrowslit::confinement::apply_readonly_base_dacl(&dir).unwrap();
    arrowslit::confinement::apply_readonly_base_dacl(&dir.join("disk.vhdx")).unwrap();
    arrowslit::hcs::create_differencing_vhdx(&restored_disk, &dir.join("disk.vhdx")).unwrap();
    arrowslit::confinement::apply_boot_dacl(&restored_save, &restored_id).unwrap();
    let restored_cfg = arrowslit::Config {
        mode: arrowslit::Mode::WindowsHyperv,
        vm_id: restored_id.clone(),
        cpus: 2,
        memory_mib: 2048,
        hns_endpoint_id: None,
        hns_network_id: None,
        container: None,
        hyperv: Some(arrowslit::HypervStorage {
            boot_vhdx: restored_disk,
            secure_boot_template: None,
            enable_vtpm: false,
            mac_address: "06:00:ac:1e:00:02".into(),
            enable_ui: true,
        }),
        cache_vhdx: None,
        volume_vhdxs: vec![],
        save_state: None,
        restore_state: Some(restored_save),
        hot_attach_vhdxs: vec![arrowslit::VolumeDisk {
            path: extra.clone(),
            read_only: false,
            lun: 1,
        }],
        container_process: None,
        files: 0,
    };
    restored_cfg.validate().unwrap();
    let restored = api
        .create(&restored_cfg)
        .expect("HcsCreateComputeSystem RestoreState VM");
    restored
        .start()
        .expect("HcsStartComputeSystem RestoreState VM");
    arrowslit::confinement::apply_boot_dacl(&extra, &restored_id).unwrap();
    restored
        .hot_attach_vhdx(1, &extra, false)
        .expect("HcsModifyComputeSystem post-restore SCSI LUN 1 hot-attach");
    let _ = restored.terminate();
    let _ = restored.wait_exit(15_000);
    drop(restored);
    runtime::dispose_boot_dir(&dir).unwrap();
}

#[test]
fn windows_fixture_snapshot_and_cache_paths_validate() {
    let dir = std::env::temp_dir().join(format!("arsonist-win-snap-e2e-{}", std::process::id()));
    runtime::reset_boot_dir(&dir, &runtime::fresh_vm_uuid().unwrap()).unwrap();
    let cfg = crate::config::Config::parse(
        &format!(
            "backend = 'windows-hyperv'\nstate_dir = '{}'\n[runner]\ncommand = ['cmd.exe', '/C', 'echo ok']\n[pools.win]\nimage = 'ghcr.io/example/win:latest'\ncount = 1\nmemory = '4G'\n",
            dir.display()
        ),
        &PathBuf::from("config.toml"),
        4,
    )
    .unwrap();
    let cache_path =
        cache::ensure_cache(&cfg, &cfg.slots[0], "ghcr.io/example/win@sha256:0").unwrap();
    assert!(cache_path.is_file());
    cache::reset_cache(&cfg, &cfg.slots[0]).unwrap();
    assert!(snapshot::list_all(&cfg).unwrap().is_empty());
    runtime::dispose_boot_dir(&dir).unwrap();
}

/// A state directory made under `C:\ProgramData`'s inherited ACL is
/// refused at start, refused at install while it holds a link, and once
/// clean is secured down to what it holds; securing never follows a link.
// [spec:ars:req:arrowslit.confinement.identity+1/test]
#[test]
fn host_dirs_are_secured_only_once_audited() {
    use arrowslit::host_dir::{ADMINISTRATORS_SID, Ace, SYSTEM_SID, inspect, protect};

    let top = PathBuf::from(format!(
        r"C:\ProgramData\arsonist-win-dirs-e2e-{}",
        std::process::id()
    ));
    let (state, outside) = (top.join("state"), top.join("outside"));
    std::fs::create_dir_all(state.join("images")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(state.join("images.lock"), b"").unwrap();
    let config = top.join("config.toml");
    assert!(inspect(&state).unwrap().host_dir_exposure().is_some());
    assert!(crate::config::ensure_host_dir(&state).is_err());

    let junction = |link: &std::path::Path| {
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(&outside)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
    };
    let link = state.join("boots");
    junction(&link);
    let refused = service::secure_host_dirs(&config, Some(&state))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("boots: a link"), "{refused}");
    assert!(inspect(&state).unwrap().host_dir_exposure().is_some());
    std::fs::remove_dir(&link).unwrap();

    service::secure_host_dirs(&config, Some(&state)).unwrap();
    assert_eq!(inspect(&state).unwrap().host_dir_exposure(), None);
    let ours = Some(vec![
        Ace::Allow(SYSTEM_SID.into()),
        Ace::Allow(ADMINISTRATORS_SID.into()),
    ]);
    assert_eq!(inspect(&state.join("images.lock")).unwrap().dacl, ours);
    crate::config::ensure_host_dir(&state).unwrap();

    let linked = top.join("linked");
    std::fs::create_dir(&linked).unwrap();
    junction(&linked.join("j"));
    let outside_before = inspect(&outside).unwrap();
    protect(&linked).unwrap();
    assert_eq!(inspect(&outside).unwrap(), outside_before);
    std::fs::remove_dir(linked.join("j")).unwrap();

    let fresh = top.join("fresh");
    crate::config::ensure_host_dir(&fresh).unwrap();
    assert_eq!(inspect(&fresh).unwrap().host_dir_exposure(), None);
    std::fs::remove_dir_all(&top).unwrap();
}
