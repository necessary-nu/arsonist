#![cfg(all(
    target_os = "macos",
    target_arch = "aarch64",
    not(feature = "macos-vm-tests")
))]

use std::{fs, os::unix::net::UnixDatagram, process::Command, time::Duration};

use arsonist::{
    apple::{executor::Executor, runtime::AppleRuntime},
    config::Config,
    slot::supervisor::Runtime,
};
use crabapple::protocol::{Launch, VERSION};

#[test]
fn ordinary_builds_refuse_unverified_confinement() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let root = nix::unistd::mkdtemp("/tmp/arsonist-admission-XXXXXX").unwrap();
    let path = root.join("config.toml");
    fs::write(
        &path,
        format!(
            r#"
backend = "crabapple"
state_dir = "{}/state"
[crabapple]
executable = "/nonexistent/Crabapple.app/Contents/MacOS/crabapple"
[pools.mac]
image = "test"
count = 1
memory = "8G"
tags = ["queue=test"]
"#,
            root.display()
        ),
    )
    .unwrap();
    let config = Config::load(&path).unwrap();
    let error = AppleRuntime
        .prepare(&config, &config.slots[0])
        .err()
        .expect("an unverified backend must refuse even before waiting for images");
    assert!(error.to_string().contains("confinement is unverified"));

    let launch = Launch {
        version: VERSION,
        boot_id: "not-started".into(),
        directory: root.join("boot"),
        cpu_count: 4,
        memory_mib: 8192,
        hardware_model: "AQ==".into(),
        machine_identifier: "AQ==".into(),
        mac_address: "02:43:52:41:42:01".into(),
        cache: false,
    };
    launch.validate().unwrap();
    let (_peer, endpoint) = UnixDatagram::pair().unwrap();
    let error = Executor::spawn(
        &config.crabapple.as_ref().unwrap().executable,
        &launch,
        endpoint,
        uid.as_raw(),
    )
    .err()
    .expect("direct executor admission must refuse before inspecting the executable");
    assert!(error.to_string().contains("confinement is unverified"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_arsonist"))
        .arg("--config")
        .arg(&path)
        .args(["slot", "run", "mac-1"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the slot command retried an unsupported launch instead of exiting");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("confinement is unverified"));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    fs::remove_dir_all(root).unwrap();
}
