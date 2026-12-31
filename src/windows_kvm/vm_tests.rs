//! Live `/dev/kvm` integration tests for `backend = "windows-kvm"`, gated
//! behind `--features windows-kvm-tests`.
//!
//! Run as root (or a user in the `kvm` group):
//!   sudo -E cargo test --features windows-kvm-tests windows_kvm::vm_tests -- --test-threads 1 --nocapture

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::config::Config;
use crate::host::{check_windows_kvm_prerequisites, resolve_ovmf_pair};
use crate::images::windows as win_images;
use crate::windows_kvm::{
    cache,
    qmp::QmpClient,
    runtime::copy_ovmf_vars,
    snapshot::{
        DEVICE_STATE_FILE, DISK_FILE, MEM_FILE, META_FILE, OVMF_VARS_FILE, SWTPM_DIR, SnapshotMeta,
        launch_with_warm_fallback, prepare_restore,
    },
    vm::{MemoryBacking, QemuConfig, QemuInstance, ScsiDisk, qemu_version},
};

fn make_base_qcow2(qemu_img: &Path, path: &Path) {
    let st = Command::new(qemu_img)
        .args(["create", "-f", "qcow2"])
        .arg(path)
        .arg("16M")
        .status()
        .unwrap();
    assert!(st.success(), "qemu-img create failed");
}

#[test]
fn live_kvm_prereqs_and_uvm_builder_dry_run() {
    let cfg = Config::parse(
        include_str!("../../config.windows-kvm.example.toml"),
        Path::new("/etc/arsonist/config.toml"),
        4,
    )
    .unwrap();
    check_windows_kvm_prerequisites(&cfg).unwrap();

    let dir = std::env::temp_dir().join(format!("arsonist-kvm-dry-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let win_iso = dir.join("win2025.iso");
    let vio_iso = dir.join("virtio-win.iso");
    let out_dir = dir.join("out");
    fs::write(&win_iso, b"dummy-win-iso").unwrap();
    fs::write(&vio_iso, b"dummy-virtio-iso").unwrap();

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/build-windows-kvm-uvm.sh");
    let out = Command::new("bash")
        .arg(&script)
        .args(["--windows-iso"])
        .arg(&win_iso)
        .args(["--virtio-iso"])
        .arg(&vio_iso)
        .args(["--output-dir"])
        .arg(&out_dir)
        .args(["--allow-missing-arsonist", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let win_json = fs::read_to_string(out_dir.join("windows.json")).unwrap();
    let parsed: win_images::Metadata = serde_json::from_str(&win_json).unwrap();
    assert_eq!(parsed.os_build, Some(26100));
    assert!(!parsed.enable_ui);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_kvm_ovmf_swtpm_and_scsi_hot_attach() {
    let root = std::env::temp_dir().join(format!("arsonist-kvm-live1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let boot_dir = root.join("boot");
    fs::create_dir_all(&boot_dir).unwrap();

    let qemu_bin = PathBuf::from("/usr/bin/qemu-system-x86_64");
    let qemu_img = PathBuf::from("/usr/bin/qemu-img");
    let swtpm_bin = PathBuf::from("/usr/bin/swtpm");
    let mkfs_ntfs = PathBuf::from("/usr/sbin/mkfs.ntfs");
    let (ovmf_code, ovmf_vars_tpl) = resolve_ovmf_pair(None, None).unwrap();

    let base_disk = root.join("base.qcow2");
    make_base_qcow2(&qemu_img, &base_disk);
    let overlay = boot_dir.join("boot.qcow2");
    win_images::create_qcow2_overlay(&qemu_img, &base_disk, "qcow2", &overlay).unwrap();
    let ovmf_vars = copy_ovmf_vars(&ovmf_vars_tpl, &boot_dir).unwrap();

    let vol_path = boot_dir.join("vol0.ntfs.img");
    crate::disks::create_ntfs_image(&mkfs_ntfs, &vol_path, 16 << 20, "av-testvol0").unwrap();

    let qcfg = QemuConfig {
        qemu_bin,
        swtpm_bin,
        boot_dir: boot_dir.clone(),
        qmp_socket: boot_dir.join("qmp.sock"),
        vcpus: 2,
        memory_mib: 256,
        uid: 900_000,
        gid: 900_000,
        boot_disk: overlay,
        ovmf_code,
        ovmf_vars,
        secure_boot: true,
        enable_vtpm: true,
        swtpm_state_dir: None,
        enable_ui: false,
        vsock_cid: 42,
        tap: None,
        extra_disks: vec![],
        memory_backing: None,
        incoming_defer: false,
        serial_log: Some(boot_dir.join("serial.log")),
    };

    let mut inst = QemuInstance::spawn(&qcfg).unwrap();
    let mut qmp = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(10)).unwrap();
    assert_eq!(qmp.query_status().unwrap(), "running");

    // Hot-attach the NTFS volume via QMP and verify QEMU exposes it in query-block.
    qmp.hot_attach_scsi_disk("vol0", "scsi-vol0", &vol_path, "raw", false, 2)
        .unwrap();
    let blocks = qmp.execute("query-block", None).unwrap();
    let block_text = blocks.to_string();
    assert!(
        block_text.contains("vol0.ntfs.img"),
        "hot-attached NTFS disk missing from query-block: {block_text}"
    );

    qmp.system_powerdown().unwrap();
    qmp.quit().unwrap();
    let _ = inst.wait();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn live_kvm_map_private_snapshot_and_fallback() {
    let root = std::env::temp_dir().join(format!("arsonist-kvm-live2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let snap_dir = root.join("snap");
    fs::create_dir_all(&snap_dir).unwrap();

    let qemu_bin = PathBuf::from("/usr/bin/qemu-system-x86_64");
    let qemu_img = PathBuf::from("/usr/bin/qemu-img");
    let swtpm_bin = PathBuf::from("/usr/bin/swtpm");
    let mkfs_ntfs = PathBuf::from("/usr/sbin/mkfs.ntfs");
    let (ovmf_code, ovmf_vars_tpl) = resolve_ovmf_pair(None, None).unwrap();

    let base_disk = root.join("base.qcow2");
    make_base_qcow2(&qemu_img, &base_disk);
    let snap_disk = snap_dir.join(DISK_FILE);
    win_images::create_qcow2_overlay(&qemu_img, &base_disk, "qcow2", &snap_disk).unwrap();
    let snap_vars = copy_ovmf_vars(&ovmf_vars_tpl, &snap_dir).unwrap();
    let mem_path = snap_dir.join(MEM_FILE);
    let mem_bytes: u64 = 256 << 20;
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&mem_path)
        .unwrap();
    f.set_len(mem_bytes).unwrap();
    drop(f);

    let swtpm_dir = snap_dir.join(SWTPM_DIR);
    let capture_cfg = QemuConfig {
        qemu_bin: qemu_bin.clone(),
        swtpm_bin: swtpm_bin.clone(),
        boot_dir: snap_dir.clone(),
        qmp_socket: snap_dir.join("qmp.sock"),
        vcpus: 2,
        memory_mib: 256,
        uid: 900_001,
        gid: 900_001,
        boot_disk: snap_disk,
        ovmf_code: ovmf_code.clone(),
        ovmf_vars: snap_vars,
        secure_boot: true,
        enable_vtpm: true,
        swtpm_state_dir: Some(swtpm_dir),
        enable_ui: false,
        vsock_cid: 43,
        tap: None,
        extra_disks: vec![],
        memory_backing: Some(MemoryBacking {
            path: mem_path.clone(),
            share: true,
        }),
        incoming_defer: false,
        serial_log: None,
    };

    // 1. Capture warm snapshot with share=on + x-ignore-shared.
    let mut cap_inst = QemuInstance::spawn(&capture_cfg).unwrap();
    let mut cap_qmp =
        QmpClient::connect_unix(cap_inst.qmp_socket(), Duration::from_secs(10)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    cap_qmp.stop().unwrap();
    cap_qmp.set_ignore_shared().unwrap();
    cap_qmp
        .migrate_to_file(&snap_dir.join(DEVICE_STATE_FILE), Duration::from_secs(30))
        .unwrap();
    cap_qmp.quit().unwrap();
    let _ = cap_inst.wait();

    // Ensure device.state is tiny (RAM remained in snapshot.mem via x-ignore-shared).
    let dev_state_bytes = fs::metadata(snap_dir.join(DEVICE_STATE_FILE))
        .unwrap()
        .len();
    assert!(
        dev_state_bytes < 16 << 20,
        "expected compact device.state with x-ignore-shared, got {dev_state_bytes} bytes"
    );

    let meta = SnapshotMeta {
        key: "livekey".into(),
        slot: "win-1".into(),
        image: "img@sha256:live".into(),
        cpus: 2,
        memory_mib: 256,
        mac: "02:61:72:00:00:01".into(),
        arsonist_version: env!("CARGO_PKG_VERSION").into(),
        qemu_version: qemu_version(&qemu_bin).unwrap(),
        enable_vtpm: true,
        secure_boot: true,
        ready: true,
    };
    fs::write(snap_dir.join(META_FILE), serde_json::to_vec(&meta).unwrap()).unwrap();
    crate::windows_kvm::snapshot::make_snapshot_world_readable(&snap_dir).unwrap();

    // 2. Restore TWO concurrent VMs sharing snapshot.mem via MAP_PRIVATE (share=off),
    //    each hot-attaching its own NTFS volume via QMP after migrate-incoming.
    let mut active = Vec::new();
    for idx in 0..2u32 {
        let bdir = root.join(format!("restore-{idx}"));
        fs::create_dir_all(&bdir).unwrap();
        let restore = prepare_restore(&snap_dir, "livekey", &bdir, &qemu_img)
            .unwrap()
            .expect("valid snapshot restores");
        let vol = bdir.join(format!("vol-{idx}.ntfs.img"));
        crate::disks::create_ntfs_image(&mkfs_ntfs, &vol, 16 << 20, &format!("av-r{idx}")).unwrap();

        let cold_cfg = QemuConfig {
            qemu_bin: qemu_bin.clone(),
            swtpm_bin: swtpm_bin.clone(),
            boot_dir: bdir.clone(),
            qmp_socket: bdir.join("qmp.sock"),
            vcpus: 2,
            memory_mib: 256,
            uid: 900_010 + idx,
            gid: 900_010 + idx,
            boot_disk: bdir.join("unused.qcow2"),
            ovmf_code: ovmf_code.clone(),
            ovmf_vars: bdir.join(OVMF_VARS_FILE),
            secure_boot: true,
            enable_vtpm: true,
            swtpm_state_dir: None,
            enable_ui: false,
            vsock_cid: 50 + idx,
            tap: None,
            extra_disks: vec![],
            memory_backing: None,
            incoming_defer: false,
            serial_log: None,
        };
        let hot = vec![ScsiDisk {
            node_name: format!("vol{idx}"),
            dev_id: format!("scsi-vol{idx}"),
            path: vol,
            format: "raw".into(),
            read_only: false,
            lun: 2,
        }];
        let (inst, mut qmp) = launch_with_warm_fallback(&cold_cfg, Some(&restore), &hot).unwrap();
        assert_eq!(qmp.query_status().unwrap(), "running");
        active.push((inst, qmp));
    }

    for (mut inst, mut qmp) in active {
        qmp.quit().unwrap();
        let _ = inst.wait();
    }

    // 3. Corrupt device.state and verify launch_with_warm_fallback discards it and cold-boots.
    fs::write(snap_dir.join(DEVICE_STATE_FILE), b"corrupt-state").unwrap();
    let bdir3 = root.join("fallback");
    fs::create_dir_all(&bdir3).unwrap();
    let corrupt_restore = prepare_restore(&snap_dir, "livekey", &bdir3, &qemu_img)
        .unwrap()
        .expect("corrupt file passes existence check before QEMU rejects it");
    let cold_overlay = bdir3.join("cold.qcow2");
    win_images::create_qcow2_overlay(&qemu_img, &base_disk, "qcow2", &cold_overlay).unwrap();
    let cold_vars = copy_ovmf_vars(&ovmf_vars_tpl, &bdir3).unwrap();
    let cold_cfg = QemuConfig {
        qemu_bin,
        swtpm_bin,
        boot_dir: bdir3.clone(),
        qmp_socket: bdir3.join("qmp.sock"),
        vcpus: 2,
        memory_mib: 256,
        uid: 900_012,
        gid: 900_012,
        boot_disk: cold_overlay,
        ovmf_code,
        ovmf_vars: cold_vars,
        secure_boot: true,
        enable_vtpm: true,
        swtpm_state_dir: None,
        enable_ui: false,
        vsock_cid: 52,
        tap: None,
        extra_disks: vec![],
        memory_backing: None,
        incoming_defer: false,
        serial_log: None,
    };
    let (mut inst3, mut qmp3) =
        launch_with_warm_fallback(&cold_cfg, Some(&corrupt_restore), &[]).unwrap();
    assert_eq!(qmp3.query_status().unwrap(), "running");
    assert!(
        !snap_dir.exists(),
        "corrupt snapshot should be discarded on fallback"
    );
    qmp3.quit().unwrap();
    let _ = inst3.wait();

    let _ = fs::remove_dir_all(&root);
}
