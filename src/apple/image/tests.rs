use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn version() -> Version {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "arsonist-generation-{}-{nonce}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let meta = Meta {
        image: "test-image@sha256:abc".into(),
        env: vec![],
        macos: Some(images::macos::Metadata {
            format_version: 1,
            hardware_model: "AQ==".into(),
            minimum_host_version: "26.0".into(),
        }),
    };
    fs::write(dir.join("image.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
    fs::write(dir.join("disk.img"), b"boot disk").unwrap();
    fs::write(dir.join("nvram.bin"), b"auxiliary storage").unwrap();
    for name in ["image.json", "disk.img", "nvram.bin"] {
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o444)).unwrap();
    }
    Version { dir, meta }
}

// [spec:ars:req:crabapple.images.bundle/test]
// [spec:ars:req:crabapple.host.compatibility/test]
#[test]
fn pinned_generation_survives_publication_cleanup() {
    let version = version();
    let generation = Generation::open(&version).unwrap();
    fs::remove_dir_all(&version.dir).unwrap();
    let mut disk = String::new();
    (&generation.disk).read_to_string(&mut disk).unwrap();
    assert_eq!(disk, "boot disk");
    let mut nvram = String::new();
    (&generation.nvram).read_to_string(&mut nvram).unwrap();
    assert_eq!(nvram, "auxiliary storage");
    assert!(
        generation.check_host().is_err(),
        "synthetic hardware model must be rejected"
    );
}

// [spec:ars:req:crabapple.images.bundle/test]
#[test]
fn generation_requires_complete_immutable_files() {
    let version = version();
    fs::set_permissions(
        version.dir.join("disk.img"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(Generation::open(&version).is_err());
    fs::set_permissions(
        version.dir.join("disk.img"),
        fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    fs::remove_file(version.dir.join("nvram.bin")).unwrap();
    assert!(Generation::open(&version).is_err());
    symlink("disk.img", version.dir.join("nvram.bin")).unwrap();
    assert!(Generation::open(&version).is_err());
    fs::remove_dir_all(version.dir).unwrap();
}

#[test]
fn generation_manifest_cannot_change_after_selection() {
    let mut version = version();
    version.meta.image = "another-image".into();
    assert!(Generation::open(&version).is_err());
    let other = version.dir.with_extension("linked");
    symlink(&version.dir, &other).unwrap();
    let linked = Version {
        dir: other.clone(),
        meta: version.meta,
    };
    assert!(Generation::open(&linked).is_err());
    fs::remove_file(other).unwrap();
    fs::remove_dir_all(version.dir).unwrap();
}

#[test]
fn missing_generation_does_not_prepare_a_boot() {
    let mut config = Config::parse(
        r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
[pools.test]
image = "test-image"
memory = "8G"
count = 1
tags = ["queue=test"]
"#,
        &PathBuf::from("/test/config.toml"),
        4,
    )
    .unwrap();
    let version = version();
    config.state_dir = version.dir.clone();
    assert!(prepare(&config, &config.slots[0]).unwrap().is_none());
    fs::remove_dir_all(version.dir).unwrap();
}
