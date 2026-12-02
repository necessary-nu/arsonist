use std::{
    process::Command,
    time::{Duration, Instant},
};

use crate::{
    apple::{
        executor::Executor,
        image::{Generation, Prepared},
        link::Link,
    },
    config::Config,
};
use crabapple::protocol::{Action, State};
use objc2_foundation::NSProcessInfo;

use super::*;

#[test]
fn published_macos_generation_boots_without_mutating_sources() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let source =
        PathBuf::from(std::env::var_os("CRABAPPLE_TEST_IMAGE").expect("prepared image required"));
    let executable =
        PathBuf::from(std::env::var_os("CRABAPPLE_EXECUTABLE").expect("signed executor required"));
    let fixture = Fixture::new();
    let image_dir = fixture.0.join("generation");
    let input: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json")).unwrap()).unwrap();
    let host = NSProcessInfo::processInfo().operatingSystemVersion();
    let mut meta = metadata(1);
    meta.macos = Some(crate::images::macos::Metadata {
        format_version: 1,
        hardware_model: input["hardwareModel"].as_str().unwrap().into(),
        minimum_host_version: format!(
            "{}.{}.{}",
            host.majorVersion, host.minorVersion, host.patchVersion
        ),
    });
    let originals: Vec<_> = ["disk.img", "nvram.bin"]
        .map(|name| (name, fingerprint(&source.join(name))))
        .into();
    publish(
        &image_dir,
        &pinned(1),
        &digest(1),
        Platform::MacosArm64,
        |dir| {
            for name in ["disk.img", "nvram.bin"] {
                assert!(
                    Command::new("/bin/cp")
                        .arg("-c")
                        .arg(source.join(name))
                        .arg(dir.join(name))
                        .status()?
                        .success()
                );
                fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o444))?;
            }
            Ok(meta)
        },
    )
    .unwrap();
    let version = current_version(&image_dir).unwrap().unwrap();
    assert_eq!(
        fs::metadata(version.dir.join(META))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    let mut config = Config::parse(
        r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
[pools.macos]
image = "test"
count = 1
vcpus = 4
memory = "8G"
tags = ["queue=macos"]
"#,
        &fixture.0.join("config.toml"),
        4,
    )
    .unwrap();
    config.uid_base = uid.as_raw();
    let prepared = Prepared::for_slot(
        &config,
        &config.slots[0],
        &Generation::open(&version).unwrap(),
    )
    .unwrap();
    let preserved: Vec<_> = ["disk.img", "nvram.bin"]
        .map(|name| (name, fingerprint(&version.dir.join(name))))
        .into();
    let (mut link, worker) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
    let mut executor =
        Executor::spawn(&executable, &prepared.launch, worker, prepared.uid).unwrap();
    executor.command(Action::Start).unwrap();
    executor
        .wait_for(State::Running, Duration::from_secs(40))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    while link.statistics.dhcp_acks == 0 {
        assert!(
            Instant::now() < deadline,
            "published macOS guest did not negotiate DHCP"
        );
        link.poll().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    executor.command(Action::Stop).unwrap();
    executor
        .wait_for(State::Stopped, Duration::from_secs(40))
        .unwrap();
    assert!(executor.finish(Duration::from_secs(40)).unwrap().success());
    prepared.discard().unwrap();
    for (name, stamp) in originals {
        assert_eq!(fingerprint(&source.join(name)), stamp);
    }
    for (name, stamp) in preserved {
        assert_eq!(fingerprint(&version.dir.join(name)), stamp);
    }
}

fn fingerprint(path: &Path) -> (u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).unwrap();
    (
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}
