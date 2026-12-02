use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    sync::atomic::{AtomicU64, Ordering},
};

use super::*;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let uid = nix::unistd::getuid();
        assert!(!uid.is_root() && uid == nix::unistd::geteuid());
        Self(nix::unistd::mkdtemp("/tmp/arsonist-cache-store-XXXXXX").unwrap())
    }
    fn store(&self) -> Store {
        Store::open(&self.0, "mac-1").unwrap()
    }
    fn policy(&self, image: &str, bytes: u64, reset_image: bool) -> Policy {
        let mut config = crate::config::Config::parse(
            r#"
[pools.mac]
image = "test"
count = 1
memory = "1G"
tags = ["queue=test"]
"#,
            &self.0.join("config.toml"),
            4,
        )
        .unwrap();
        config.pools[0].cache.0 = bytes;
        config.cache.reset_on_image_change = reset_image;
        Policy::new(&config, &config.slots[0], image)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn synthetic_image(path: &Path, bytes: u64, _: &str) -> Result<String> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(bytes)?;
    Ok(format!(
        "00000000-0000-0000-0000-{:012x}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[test]
fn policy_reuses_matching_cache_and_replaces_changed_inputs() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let policy = fixture.policy("first", 100, true);
    let first = store.prepare_with(&policy, synthetic_image).unwrap();
    let same = store
        .prepare_with(&policy, |_, _, _| panic!("recreated matching cache"))
        .unwrap();
    assert_eq!(first.volume_uuid, same.volume_uuid);
    let keep = fixture.policy("second", 100, false);
    let same = store
        .prepare_with(&keep, |_, _, _| panic!("ignored disabled image reset"))
        .unwrap();
    assert_eq!(first.volume_uuid, same.volume_uuid);
    let changed = store
        .prepare_with(&fixture.policy("second", 100, true), synthetic_image)
        .unwrap();
    assert_ne!(first.volume_uuid, changed.volume_uuid);
    let resized = store
        .prepare_with(&fixture.policy("second", 200, false), synthetic_image)
        .unwrap();
    assert_ne!(changed.volume_uuid, resized.volume_uuid);
    assert_eq!(
        fs::metadata(resized.directory.join("cache.img"))
            .unwrap()
            .len(),
        200
    );
    assert!(store.directory.identity("next").unwrap().is_none());
    assert!(store.directory.identity("publish.json").unwrap().is_none());
}

#[test]
fn reset_preserves_active_disk_until_reclaim() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let policy = fixture.policy("image", 100, true);
    let first = store.prepare_with(&policy, synthetic_image).unwrap();
    assert!(Store::open(&fixture.0, "mac-1").is_err());
    let boot = fixture.0.join("boot");
    fs::DirBuilder::new().mode(0o700).create(&boot).unwrap();
    let mut lease = crate::apple::cache::lease::Lease::acquire(
        &first.directory,
        "boot",
        &boot,
        nix::unistd::getuid().as_raw(),
    )
    .unwrap();
    let before = fs::read(boot.join("cache.img")).unwrap();
    request_reset(&fixture.0, "mac-1").unwrap();
    assert!(store.prepare_with(&policy, synthetic_image).is_err());
    assert_eq!(fs::read(boot.join("cache.img")).unwrap(), before);
    drop(store);
    let mut store = fixture.store();
    assert!(store.prepare_with(&policy, synthetic_image).is_err());
    lease.reclaim().unwrap();
    let next = store.prepare_with(&policy, synthetic_image).unwrap();
    assert_ne!(first.volume_uuid, next.volume_uuid);
    assert!(requests::snapshot(&store.requests).unwrap().is_empty());
}

#[test]
fn requests_arriving_during_preparation_are_not_lost() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let policy = fixture.policy("image", 100, true);
    store.request_reset().unwrap();
    let first = store
        .prepare_with(&policy, |path, bytes, name| {
            request_reset(&fixture.0, "mac-1")?;
            synthetic_image(path, bytes, name)
        })
        .unwrap();
    assert_eq!(requests::snapshot(&store.requests).unwrap().len(), 1);
    let second = store.prepare_with(&policy, synthetic_image).unwrap();
    assert_ne!(first.volume_uuid, second.volume_uuid);
    assert!(requests::snapshot(&store.requests).unwrap().is_empty());
}

#[test]
fn failed_preparation_preserves_the_published_cache() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let policy = fixture.policy("image", 100, true);
    let first = store.prepare_with(&policy, synthetic_image).unwrap();
    store.request_reset().unwrap();
    assert!(
        store
            .prepare_with(&policy, |path, _, _| {
                fs::write(path, b"unfinished")?;
                anyhow::bail!("creator failed")
            })
            .is_err()
    );
    assert_eq!(
        read_generation(&store.directory.child("current", false).unwrap())
            .unwrap()
            .volume_uuid,
        first.volume_uuid
    );
    drop(store);
    let mut store = fixture.store();
    assert!(
        store
            .prepare_with(&policy, synthetic_image)
            .err()
            .unwrap()
            .to_string()
            .contains("reconciliation")
    );
    assert_eq!(
        fs::read(store.directory.path.join("next/cache.img")).unwrap(),
        b"unfinished"
    );
    assert_eq!(requests::snapshot(&store.requests).unwrap().len(), 1);
}

#[test]
fn publication_recovers_each_persisted_phase() {
    for phase in [
        "journal",
        "swapped",
        "disk-removed",
        "retired-removed",
        "requests-consumed",
    ] {
        let fixture = Fixture::new();
        let mut store = fixture.store();
        let policy = fixture.policy("old", 100, true);
        store.prepare_with(&policy, synthetic_image).unwrap();
        store.request_reset().unwrap();
        let current = store.directory.child("current", false).unwrap();
        let next = store.directory.child("next", true).unwrap();
        let uuid = synthetic_image(&next.path.join("cache.img"), 100, "test").unwrap();
        next.write(
            "manifest.json",
            &Manifest {
                version: 1,
                image: "new".into(),
                bytes: 100,
                volume_uuid: uuid.clone(),
            },
        )
        .unwrap();
        let pending = requests::snapshot(&store.requests).unwrap();
        publish::begin(&store.directory, Some(&current), &next, pending).unwrap();
        if phase != "journal" {
            store
                .directory
                .rename("next", "current", libc::RENAME_SWAP)
                .unwrap();
        }
        if matches!(
            phase,
            "disk-removed" | "retired-removed" | "requests-consumed"
        ) {
            let retired = store.directory.child("next", false).unwrap();
            retired.unlink("cache.img").unwrap();
            if phase != "disk-removed" {
                retired.unlink("manifest.json").unwrap();
                fs::remove_dir(retired.path).unwrap();
            }
        }
        if phase == "requests-consumed" {
            requests::consume(
                &store.requests,
                &requests::snapshot(&store.requests).unwrap(),
            )
            .unwrap();
        }
        drop(store);
        let mut recovered = fixture.store();
        let generation = recovered
            .prepare_with(&fixture.policy("new", 100, true), |_, _, _| {
                panic!("lost completed preparation")
            })
            .unwrap();
        assert_eq!(generation.volume_uuid, uuid, "{phase}");
        assert!(recovered.directory.identity("next").unwrap().is_none());
        assert!(
            recovered
                .directory
                .identity("publish.json")
                .unwrap()
                .is_none()
        );
        assert!(requests::snapshot(&recovered.requests).unwrap().is_empty());
    }
}

#[test]
fn ownership_or_resource_changes_refuse_cache_replacement() {
    for mode in [
        "lease",
        "symlink",
        "hardlink",
        "size",
        "manifest",
        "unknown-retired",
    ] {
        let fixture = Fixture::new();
        let mut store = fixture.store();
        let policy = fixture.policy("image", 100, true);
        let generation = store.prepare_with(&policy, synthetic_image).unwrap();
        let disk = generation.directory.join("cache.img");
        store.request_reset().unwrap();
        match mode {
            "lease" => fs::write(generation.directory.join("lease.json"), b"unresolved").unwrap(),
            "symlink" => {
                fs::rename(&disk, fixture.0.join("protected")).unwrap();
                symlink(fixture.0.join("protected"), &disk).unwrap();
            }
            "hardlink" => fs::hard_link(&disk, fixture.0.join("protected")).unwrap(),
            "size" => File::options()
                .write(true)
                .open(&disk)
                .unwrap()
                .set_len(99)
                .unwrap(),
            "manifest" => {
                fs::write(generation.directory.join("manifest.json"), b"invalid").unwrap()
            }
            "unknown-retired" => {
                fs::write(generation.directory.join("unknown"), b"preserve").unwrap()
            }
            _ => unreachable!(),
        }
        assert!(
            store.prepare_with(&policy, synthetic_image).is_err(),
            "{mode}"
        );
        if mode == "unknown-retired" {
            assert_eq!(
                fs::read(store.directory.path.join("next/unknown")).unwrap(),
                b"preserve"
            );
            assert!(store.directory.identity("publish.json").unwrap().is_some());
        } else {
            assert!(disk.exists(), "{mode}");
        }
        assert!(
            !requests::snapshot(&store.requests).unwrap().is_empty(),
            "{mode}"
        );
    }
}

#[test]
fn shared_or_redirected_store_paths_are_rejected() {
    let fixture = Fixture::new();
    assert!(Store::open(&fixture.0, "../escape").is_err());
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Store::open(&fixture.0, "mac-1").is_err());
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = fixture.0.join("alias");
    symlink(&fixture.0, &alias).unwrap();
    assert!(Store::open(&alias, "mac-1").is_err());
    let store = fixture.store();
    let lock = store.directory.path.join("lock");
    drop(store);
    fs::set_permissions(lock, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Store::open(&fixture.0, "mac-1").is_err());
}
