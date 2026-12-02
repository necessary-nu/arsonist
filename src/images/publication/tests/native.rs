use std::{
    process::{Command, Stdio},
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

// [spec:ars:req:crabapple.images.bundle/test/integration]
// [spec:ars:req:crabapple.host.compatibility/test/integration]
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
    let metadata = crate::images::macos::Metadata {
        format_version: 1,
        hardware_model: input["hardwareModel"].as_str().unwrap().into(),
        minimum_host_version: format!(
            "{}.{}.{}",
            host.majorVersion, host.minorVersion, host.patchVersion
        ),
    };
    let originals: Vec<_> = ["disk.img", "nvram.bin"]
        .map(|name| (name, fingerprint(&source.join(name))))
        .into();
    let archive = if let Some(path) = std::env::var_os("CRABAPPLE_TEST_BUNDLE") {
        PathBuf::from(path)
    } else {
        let archive = fixture.0.join("macos.tar.gz");
        eprintln!("packing disposable OCI layer from the read-only source");
        pack(&source, &metadata, &archive);
        archive
    };
    eprintln!("serving and downloading the OCI bundle over loopback TLS");
    let mut registry = crate::registry::fixture::Registry::new(&archive);
    let error = update(
        &mut registry.client,
        &image_dir,
        &registry.image,
        &mut crate::images::macos::build,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("bytes"), "{error:#}");
    assert!(current_version(&image_dir).unwrap().is_none());
    registry.corrupt_layer.store(false, Ordering::Release);
    assert!(
        update(
            &mut registry.client,
            &image_dir,
            &registry.image,
            &mut crate::images::macos::build
        )
        .unwrap()
    );
    assert_eq!(registry.downloads.load(Ordering::Acquire), 2);
    assert!(
        !update(
            &mut registry.client,
            &image_dir,
            &registry.image,
            &mut crate::images::macos::build
        )
        .unwrap()
    );
    assert_eq!(registry.downloads.load(Ordering::Acquire), 2);
    let version = current_version(&image_dir).unwrap().unwrap();
    assert_eq!(version.meta.image, registry.pinned);
    assert_eq!(
        version.meta.env,
        [("IMAGE_SOURCE".into(), "registry-fixture".into())]
    );
    assert_eq!(version.meta.macos.as_ref(), Some(&metadata));
    drop(registry);
    eprintln!("booting the downloaded, published macOS generation");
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

fn pack(source: &Path, metadata: &crate::images::macos::Metadata, output: &Path) {
    let mut compressor = Command::new("/usr/bin/gzip")
        .args(["-1", "-c"])
        .stdin(Stdio::piped())
        .stdout(File::create(output).unwrap())
        .spawn()
        .unwrap();
    let mut archive = tar::Builder::new(compressor.stdin.take().unwrap());
    archive.sparse(false);
    let bytes = serde_json::to_vec(metadata).unwrap();
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o444);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    archive
        .append_data(&mut header, "macos.json", bytes.as_slice())
        .unwrap();
    for name in ["disk.img", "nvram.bin"] {
        archive
            .append_path_with_name(source.join(name), name)
            .unwrap();
    }
    archive.finish().unwrap();
    drop(archive);
    assert!(compressor.wait().unwrap().success());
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
