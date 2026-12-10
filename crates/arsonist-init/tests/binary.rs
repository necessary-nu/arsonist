//! The built arsonist-init, as the host finds it.

use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_arsonist-init");

// [spec:ars:req:runtime.boot.static-init+1/test]
#[cfg(target_os = "linux")]
#[test]
fn the_built_init_names_its_boot_protocol() {
    let init = std::fs::read(INIT).unwrap();
    assert_eq!(
        arsonist_boot::boot_protocol_of(&init),
        Some(arsonist_boot::BOOT_PROTOCOL_VERSION)
    );
}

#[test]
fn outside_a_guest_it_only_reports_its_version() {
    let version = Command::new(INIT).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        format!(
            "arsonist-init {} (boot protocol {})\n",
            env!("CARGO_PKG_VERSION"),
            arsonist_boot::BOOT_PROTOCOL_VERSION
        )
    );
    let refused = Command::new(INIT).output().unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("runs only as their PID 1"));
}
