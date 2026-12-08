//! Real-host Windows Hyper-V HCS end-to-end tests (`--features windows-vm-tests`).
//!
//! Run on Windows Server 2022/2025 or Windows 11 x86_64 with Hyper-V and
//! Containers features enabled:
//! `cargo test --features windows-vm-tests windows::vm_tests -- --test-threads 1 --nocapture`

use std::path::PathBuf;

use crate::windows::{cache, runtime, snapshot};

#[test]
fn hcs_host_is_ready() {
    arrowslit::hcs::verify_host_ready().expect("Hyper-V HCS must be available on Windows host");
}

#[test]
fn differencing_vhdx_and_dacl_round_trip() {
    let dir = std::env::temp_dir().join(format!("arsonist-win-e2e-{}", std::process::id()));
    runtime::reset_boot_dir(&dir).unwrap();
    let base = dir.join("base.vhdx");
    let diff = dir.join("diff.vhdx");
    let vm_id = runtime::fresh_vm_uuid().unwrap();

    arrowslit::hcs::create_dynamic_vhdx(&base, 64 << 20).unwrap();
    arrowslit::hcs::create_differencing_vhdx(&diff, &base).unwrap();
    arrowslit::confinement::apply_boot_dacl(&diff, &vm_id).unwrap();

    assert!(base.is_file());
    assert!(diff.is_file());
    runtime::dispose_boot_dir(&dir).unwrap();
}

#[test]
fn windows_fixture_snapshot_and_cache_paths_validate() {
    let dir = std::env::temp_dir().join(format!("arsonist-win-snap-e2e-{}", std::process::id()));
    runtime::reset_boot_dir(&dir).unwrap();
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
