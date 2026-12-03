#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use arsonist::{
    apple::{executor::Executor, image, link::Link, runtime::AppleRuntime},
    config::Config,
    images::{self, Meta},
    slot::supervisor::{Boot, Runtime},
};
use crabapple::protocol::{Action, State};
use objc2_foundation::NSProcessInfo;

mod apple_confinement;
mod apple_service;
mod executor_admission;
mod sandbox_state;

fn fingerprint(path: &Path) -> (u64, u64, i64, i64, i64, i64) {
    let metadata = fs::metadata(path).unwrap();
    (
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn fixture(source: &Path, executable: &Path, uid: u32) -> (Config, PathBuf) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let state = std::env::temp_dir().join(format!(
        "arsonist-apple-images-{}-{nonce}",
        std::process::id()
    ));
    let mut config = Config::parse(
        r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
service_domain = "user"
[pools.macos]
image = "macos-test"
count = 1
vcpus = 4
memory = "8G"
tags = ["queue=macos"]
"#,
        &state.join("config.toml"),
        4,
    )
    .unwrap();
    config.state_dir = state;
    config.uid_base = uid;
    config.crabapple.as_mut().unwrap().executable = executable.into();
    let image_dir = images::image_dir(&config, "macos-test");
    let generation = image_dir.join("a".repeat(64));
    fs::create_dir_all(&generation).unwrap();
    for name in ["disk.img", "nvram.bin"] {
        assert!(
            Command::new("/bin/cp")
                .arg("-c")
                .arg(source.join(name))
                .arg(generation.join(name))
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(generation.join(name), fs::Permissions::from_mode(0o444)).unwrap();
    }
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json")).unwrap()).unwrap();
    let host = NSProcessInfo::processInfo().operatingSystemVersion();
    let metadata = Meta {
        image: format!("macos-test@sha256:{}", "a".repeat(64)),
        env: vec![],
        macos: Some(images::macos::Metadata {
            format_version: 1,
            hardware_model: original["hardwareModel"].as_str().unwrap().into(),
            minimum_host_version: format!(
                "{}.{}.{}",
                host.majorVersion, host.minorVersion, host.patchVersion
            ),
        }),
    };
    fs::write(
        generation.join("image.json"),
        serde_json::to_vec(&metadata).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        generation.join("image.json"),
        fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    symlink(generation.file_name().unwrap(), image_dir.join("current")).unwrap();
    (config, generation)
}

// [spec:ars:req:crabapple.boundary/test/integration]
// [spec:ars:req:crabapple.host.service/test/integration]
// [spec:ars:req:crabapple.images.clone/test/integration]
#[test]
fn host_prepares_and_controls_a_real_signed_executor() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    if let Some(status) = apple_confinement::seed_environment() {
        assert!(status.success());
        return;
    }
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
    let originals: Vec<_> = ["disk.img", "nvram.bin"]
        .map(|name| (name, fingerprint(&source.join(name))))
        .into();
    let (mut config, generation) = fixture(&source, &executable, uid.as_raw());
    let boot = image::prepare(&config, &config.slots[0]).unwrap().unwrap();
    let next = image::prepare(&config, &config.slots[0]).unwrap().unwrap();
    assert_ne!(boot.launch.directory, next.launch.directory);
    assert_ne!(
        boot.launch.machine_identifier,
        next.launch.machine_identifier
    );
    assert_ne!(boot.launch.boot_id, next.launch.boot_id);
    assert_eq!(boot.launch.cpu_count, 4);
    assert_eq!(boot.launch.memory_mib, 8192);
    assert_eq!(
        boot.launch.mac_address,
        config.network.subnet.slot(0).unwrap().guest_mac
    );
    let preserved: Vec<_> = [&generation, &next.launch.directory]
        .into_iter()
        .flat_map(|directory| {
            ["disk.img", "nvram.bin"].map(|name| {
                let path = directory.join(name);
                let stamp = fingerprint(&path);
                (path, stamp)
            })
        })
        .collect();
    let (mut link, worker) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
    let canary = apple_confinement::canary(&config.state_dir);
    let mut executor = Executor::spawn(&boot.executable, &boot.launch, worker, boot.uid).unwrap();
    executor.command(Action::Start).unwrap();
    executor
        .wait_for(State::Running, Duration::from_secs(40))
        .unwrap();
    let confinement = apple_confinement::inspect(&boot.executable, std::process::id() as i32);
    let access = apple_confinement::verify(&boot.launch.directory);
    let deadline = Instant::now() + Duration::from_secs(90);
    while link.statistics.dhcp_acks == 0 {
        assert!(
            Instant::now() < deadline,
            "macOS guest must negotiate its assigned DHCP lease"
        );
        link.poll().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    executor.command(Action::Stop).unwrap();
    executor
        .wait_for(State::Stopped, Duration::from_secs(40))
        .unwrap();
    assert!(executor.finish(Duration::from_secs(40)).unwrap().success());
    for (path, original) in preserved {
        assert_eq!(fingerprint(&path), original, "{}", path.display());
    }
    for (name, original) in &originals {
        assert_eq!(fingerprint(&source.join(name)), *original);
    }
    boot.discard().unwrap();
    next.discard().unwrap();
    drop(canary);
    confinement.unwrap();
    if let Err(error) = &access {
        eprintln!("direct executor confinement failure: {error:#}");
    }
    exercise_slot_runtime(&mut config);
    exercise_slot_cli(&config);
    let service = apple_service::exercise(&config.state_dir.join("config.toml"));
    if let Err(error) = &service {
        eprintln!("launchd executor confinement failure: {error:#}");
    }
    for name in ["disk.img", "nvram.bin"] {
        assert_eq!(
            fingerprint(&source.join(name)),
            originals.iter().find(|(file, _)| *file == name).unwrap().1
        );
    }
    fs::remove_dir_all(config.state_dir).unwrap();
    access.and(service).unwrap();
}

fn exercise_slot_runtime(config: &mut Config) {
    let mut runtime = AppleRuntime;
    let record = config.state_dir.join("slots/macos-1/active.json");
    let mut boot = runtime.prepare(config, &config.slots[0]).unwrap().unwrap();
    assert!(record.exists());
    assert!(runtime.prepare(config, &config.slots[0]).is_err());
    boot.drain().unwrap();
    assert!(
        boot.start().is_err(),
        "pre-launch drain must suppress launch"
    );
    boot.dispose().unwrap();
    boot.dispose().unwrap();
    assert!(!record.exists());

    let mut boot = runtime.prepare(config, &config.slots[0]).unwrap().unwrap();
    let owned: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let directory = PathBuf::from(owned["directory"].as_str().unwrap());
    boot.start().unwrap();
    assert!(boot.start().is_err());
    boot.force().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(success) = boot.poll().unwrap() {
            assert!(!success, "VM termination is not successful job completion");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "slot runtime failed to terminate its VM"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    boot.dispose().unwrap();
    assert!(!record.exists());
    assert!(!directory.exists());

    config.crabapple.as_mut().unwrap().startup_timeout_secs = 1;
    let mut boot = runtime.prepare(config, &config.slots[0]).unwrap().unwrap();
    boot.start().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match boot.poll() {
            Err(error) => {
                assert!(error.to_string().contains("startup timeout"), "{error:#}");
                break;
            }
            Ok(None) => {}
            Ok(Some(_)) => panic!("a VM without managed bootstrap must not finish a job"),
        }
        assert!(
            Instant::now() < deadline,
            "slot startup timeout was not enforced"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    boot.dispose().unwrap();
    assert!(!record.exists());
}

struct RunningSupervisor(Child);

impl Drop for RunningSupervisor {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn exercise_slot_cli(config: &Config) {
    let path = config.state_dir.join("config.toml");
    let log_path = config.state_dir.join("supervisor.log");
    let executable = &config.crabapple.as_ref().unwrap().executable;
    fs::write(
        &path,
        format!(
            r#"
backend = "crabapple"
state_dir = {}
uid_base = {}
[crabapple]
executable = {}
service_domain = "user"
[buildkite]
token_file = "/nonexistent/arsonist-test-token"
[pools.macos]
image = "macos-test"
count = 1
vcpus = 4
memory = "8G"
tags = ["queue=macos"]
"#,
            serde_json::to_string(&config.state_dir).unwrap(),
            config.uid_base,
            serde_json::to_string(executable).unwrap()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_arsonist"))
        .arg("--config")
        .arg(&path)
        .args(["slot", "run", "macos-1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log_path).unwrap())
        .spawn()
        .unwrap();
    let mut child = RunningSupervisor(child);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = fs::read_to_string(&log_path).unwrap();
        if log.contains("starting macOS guest") {
            break;
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "supervisor exited: {log}"
        );
        assert!(
            Instant::now() < deadline,
            "CLI did not launch the Apple runtime: {log}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let record = config.state_dir.join("slots/macos-1/active.json");
    let owned: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let directory = PathBuf::from(owned["directory"].as_str().unwrap());
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.0.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "supervisor failed: {}",
                fs::read_to_string(&log_path).unwrap()
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "CLI failed to stop and dispose its boot"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!record.exists());
    assert!(!directory.exists());
}
