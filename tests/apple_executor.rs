#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixDatagram,
    },
    path::PathBuf,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arsonist::apple::executor::Executor;
use base64::{Engine, engine::general_purpose::STANDARD};
use crabapple::protocol::{Action, Launch, State, VERSION};
use objc2_virtualization::VZMacMachineIdentifier;

#[test]
fn host_controls_a_real_signed_executor() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let executable = PathBuf::from(
        std::env::var_os("CRABAPPLE_EXECUTABLE").expect("signed executor path required"),
    );
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_IMAGE").expect("idle prepared macOS image required"),
    );
    assert!(
        Command::new(&executable)
            .arg("--help")
            .status()
            .unwrap()
            .success()
    );
    let user = nix::unistd::User::from_uid(uid).unwrap().unwrap();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = user.dir.join(format!(
        "Library/Containers/nu.necessary.arsonist.crabapple/Data/host-test-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let fingerprint = |name| {
        let metadata = fs::metadata(source.join(name)).unwrap();
        (
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    };
    let originals: Vec<_> = ["disk.img", "nvram.bin"]
        .map(|name| (name, fingerprint(name)))
        .into();
    for (name, _) in &originals {
        assert!(
            Command::new("/bin/cp")
                .arg("-c")
                .arg(source.join(name))
                .arg(directory.join(name))
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(directory.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let metadata: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json")).unwrap()).unwrap();
    // SAFETY: The immutable identity is created and serialized entirely on this thread.
    let identity = unsafe { VZMacMachineIdentifier::new().dataRepresentation().to_vec() };
    let launch = Launch {
        version: VERSION,
        boot_id: format!("host-{nonce}"),
        directory: directory.clone(),
        cpu_count: 4,
        memory_mib: 8192,
        hardware_model: metadata["hardwareModel"].as_str().unwrap().into(),
        machine_identifier: STANDARD.encode(identity),
        mac_address: "02:43:52:41:42:02".into(),
    };
    let (network, worker) = UnixDatagram::pair().unwrap();
    network
        .set_read_timeout(Some(Duration::from_secs(90)))
        .unwrap();
    let mut executor = Executor::spawn(&executable, &launch, worker, uid.as_raw()).unwrap();
    executor.command(Action::Start).unwrap();
    executor
        .wait_for(State::Running, Duration::from_secs(40))
        .unwrap();
    let mut frame = [0; 65536];
    let count = network
        .recv(&mut frame)
        .expect("macOS guest must send an Ethernet frame");
    assert!(count >= 14);
    assert_eq!(&frame[6..12], &[2, 0x43, 0x52, 0x41, 0x42, 2]);
    executor.command(Action::Stop).unwrap();
    executor
        .wait_for(State::Stopped, Duration::from_secs(40))
        .unwrap();
    assert!(executor.finish(Duration::from_secs(40)).unwrap().success());
    for (name, original) in originals {
        assert_eq!(fingerprint(name), original);
    }
    fs::remove_dir_all(directory).unwrap();
}
