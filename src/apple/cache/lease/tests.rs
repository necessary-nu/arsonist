use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    sync::{Arc, Barrier},
};

use super::*;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let uid = nix::unistd::getuid();
        assert!(!uid.is_root() && uid == nix::unistd::geteuid());
        let root = nix::unistd::mkdtemp("/tmp/arsonist-cache-lease-XXXXXX").unwrap();
        for name in ["store", "boot", "sibling"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(name))
                .unwrap();
        }
        fs::write(root.join("store/cache.img"), b"cache data").unwrap();
        fs::set_permissions(
            root.join("store/cache.img"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        Self(root)
    }
    fn acquire(&self, boot: &str) -> Result<Lease> {
        Lease::acquire(
            &self.0.join("store"),
            boot,
            &self.0.join(boot),
            nix::unistd::geteuid().as_raw(),
        )
    }
    fn record(&self) -> PathBuf {
        self.0.join("store/lease.json")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn one_boot_owns_the_disk_until_explicit_reclaim() {
    let fixture = Fixture::new();
    let before = fs::metadata(fixture.0.join("store/cache.img")).unwrap();
    let mut lease = fixture.acquire("boot").unwrap();
    assert!(!fixture.0.join("store/cache.img").exists());
    assert!(fixture.acquire("sibling").is_err());
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.record()).unwrap()).unwrap();
    assert_eq!(record["boot_id"], "boot");
    assert_eq!(record["inode"], before.ino());
    assert_eq!(record["bytes"], before.len());
    assert_eq!(
        fs::metadata(fixture.record()).unwrap().mode() & 0o777,
        0o600
    );
    fs::write(fixture.0.join("boot/cache.img"), b"next value").unwrap();
    lease.reclaim().unwrap();
    assert_eq!(
        fs::read(fixture.0.join("store/cache.img")).unwrap(),
        b"next value"
    );
    assert!(!fixture.0.join("boot/cache.img").exists());
    assert!(!fixture.record().exists());
    let mut next = fixture.acquire("sibling").unwrap();
    lease.reclaim().unwrap();
    assert!(fixture.record().exists());
    next.reclaim().unwrap();
    next.reclaim().unwrap();
}

#[test]
fn same_owner_keeps_the_inherited_file_group() {
    let fixture = Fixture::new();
    let boot = File::open(fixture.0.join("boot")).unwrap();
    fchown(&boot, None, Some(nix::unistd::getegid())).unwrap();
    let gid = fs::metadata(fixture.0.join("store/cache.img"))
        .unwrap()
        .gid();
    let mut lease = fixture.acquire("boot").unwrap();
    assert_eq!(
        fs::metadata(fixture.0.join("boot/cache.img"))
            .unwrap()
            .gid(),
        gid
    );
    lease.reclaim().unwrap();
    assert_eq!(
        fs::metadata(fixture.0.join("store/cache.img"))
            .unwrap()
            .gid(),
        gid
    );
}

#[test]
fn dropping_the_owner_retains_quarantine() {
    let fixture = Fixture::new();
    drop(fixture.acquire("boot").unwrap());
    assert!(fixture.record().exists());
    assert!(fixture.0.join("boot/cache.img").exists());
    assert!(fixture.acquire("sibling").is_err());
    fs::write(fixture.0.join("store/cache.img"), b"replacement").unwrap();
    fs::set_permissions(
        fixture.0.join("store/cache.img"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(fixture.acquire("sibling").is_err());
    assert_eq!(
        fs::read(fixture.0.join("boot/cache.img")).unwrap(),
        b"cache data"
    );
}

#[test]
fn concurrent_handoffs_have_only_one_owner() {
    let fixture = Fixture::new();
    let barrier = Arc::new(Barrier::new(2));
    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = ["boot", "sibling"]
            .into_iter()
            .map(|name| {
                let barrier = barrier.clone();
                let fixture = &fixture;
                scope.spawn(move || {
                    barrier.wait();
                    fixture.acquire(name)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for mut lease in results.into_iter().flatten() {
        lease.reclaim().unwrap();
    }
    assert!(!fixture.record().exists());
}

#[test]
fn invalid_sources_and_occupied_destinations_are_preserved() {
    for mode in [
        "shared",
        "empty",
        "symlink",
        "hardlink",
        "destination",
        "store",
        "boot",
    ] {
        let fixture = Fixture::new();
        let disk = fixture.0.join("store/cache.img");
        match mode {
            "shared" => fs::set_permissions(&disk, fs::Permissions::from_mode(0o644)).unwrap(),
            "empty" => fs::write(&disk, b"").unwrap(),
            "symlink" => {
                fs::rename(&disk, fixture.0.join("target")).unwrap();
                symlink(fixture.0.join("target"), &disk).unwrap();
            }
            "hardlink" => fs::hard_link(&disk, fixture.0.join("target")).unwrap(),
            "destination" => fs::write(fixture.0.join("boot/cache.img"), b"untouched").unwrap(),
            name => fs::set_permissions(fixture.0.join(name), fs::Permissions::from_mode(0o755))
                .unwrap(),
        }
        assert!(fixture.acquire("boot").is_err(), "{mode}");
        assert!(disk.exists(), "{mode}");
        assert!(!fixture.record().exists(), "{mode}");
        if mode == "destination" {
            assert_eq!(
                fs::read(fixture.0.join("boot/cache.img")).unwrap(),
                b"untouched"
            );
        }
    }
}

#[test]
fn changed_resources_cannot_release_the_lease() {
    for mode in [
        "image", "size", "mode", "hardlink", "record", "boot", "store",
    ] {
        let fixture = Fixture::new();
        let mut lease = fixture.acquire("boot").unwrap();
        let disk = fixture.0.join("boot/cache.img");
        match mode {
            "image" => {
                fs::rename(&disk, fixture.0.join("original")).unwrap();
                fs::write(&disk, b"alien disk").unwrap();
            }
            "size" => fs::write(&disk, b"truncated").unwrap(),
            "mode" => fs::set_permissions(&disk, fs::Permissions::from_mode(0o644)).unwrap(),
            "hardlink" => fs::hard_link(&disk, fixture.0.join("alias")).unwrap(),
            "record" => {
                fs::rename(fixture.record(), fixture.0.join("original-record")).unwrap();
                fs::write(fixture.record(), b"alien record").unwrap();
            }
            name => {
                fs::rename(fixture.0.join(name), fixture.0.join("original-directory")).unwrap();
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(fixture.0.join(name))
                    .unwrap();
            }
        }
        assert!(lease.reclaim().is_err(), "{mode}");
        assert!(
            fixture.record().exists() || fixture.0.join("original-directory/lease.json").exists(),
            "{mode}"
        );
        if mode == "image" {
            assert_eq!(fs::read(disk).unwrap(), b"alien disk");
        }
        if mode == "record" {
            assert_eq!(fs::read(fixture.record()).unwrap(), b"alien record");
        }
    }
}

#[test]
fn reclaim_can_retry_without_overwriting_a_conflict() {
    let fixture = Fixture::new();
    let mut lease = fixture.acquire("boot").unwrap();
    let disk = fixture.0.join("store/cache.img");
    fs::write(&disk, b"conflicting disk").unwrap();
    assert!(lease.reclaim().is_err());
    assert_eq!(fs::read(&disk).unwrap(), b"conflicting disk");
    assert!(fixture.record().exists());
    fs::remove_file(&disk).unwrap();
    lease.reclaim().unwrap();
    assert_eq!(fs::read(disk).unwrap(), b"cache data");
    assert!(!fixture.record().exists());
}

#[test]
fn acl_grants_cannot_expand_cache_authority() {
    for path in ["store", "boot", "store/cache.img"] {
        let fixture = Fixture::new();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow read,write"])
                .arg(fixture.0.join(path))
                .status()
                .unwrap()
                .success()
        );
        assert!(fixture.acquire("boot").is_err(), "{path}");
        assert!(!fixture.record().exists());
    }
}
