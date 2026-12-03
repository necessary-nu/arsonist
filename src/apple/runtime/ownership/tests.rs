use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

use super::*;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path =
            nix::unistd::mkdtemp(&std::env::temp_dir().join("arsonist-ownership-XXXXXX")).unwrap();
        Self(path)
    }
    fn record(&self) -> PathBuf {
        self.0.join("slots/mac-1/active.json")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn lost_owner_keeps_the_slot_quarantined() {
    let fixture = Fixture::new();
    let mut first = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    first
        .bind("mac-1-boot", Path::new("/private/boot"))
        .unwrap();
    first.verify().unwrap();
    assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.record()).unwrap()).unwrap();
    assert_eq!(record["boot_id"], "mac-1-boot");
    assert_eq!(record["directory"], "/private/boot");
    assert_eq!(
        fs::metadata(fixture.record()).unwrap().mode() & 0o777,
        0o600
    );
    drop(first);
    assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
    assert!(fixture.record().exists());
}

#[test]
fn disposal_releases_only_the_record_it_owns() {
    let fixture = Fixture::new();
    let mut first = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    first.release().unwrap();
    assert!(first.verify().is_err());
    first.release().unwrap();
    let mut second = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    first.release().unwrap();
    assert!(fixture.record().exists());
    fs::rename(fixture.record(), fixture.record().with_extension("old")).unwrap();
    let mut replacement = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    assert!(second.verify().is_err());
    replacement.verify().unwrap();
    assert!(second.release().is_err());
    assert!(fixture.record().exists());
    replacement.release().unwrap();
}

#[test]
fn release_retry_never_unlinks_a_replacement_owner() {
    let fixture = Fixture::new();
    let mut first = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    unlinkat(&first.directory, "active.json", UnlinkatFlags::NoRemoveDir).unwrap();
    first.phase = Phase::Unlinked;
    let mut replacement = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    replacement.bind("new", Path::new("/private/new")).unwrap();
    assert!(first.verify().is_err());
    assert!(first.bind("old", Path::new("/private/old")).is_err());
    first.release().unwrap();
    first.release().unwrap();
    replacement.verify().unwrap();
    replacement.release().unwrap();
}

#[test]
fn altered_or_unlinked_bindings_lose_ownership() {
    for mode in ["contents", "removed", "mode", "link", "parent"] {
        let fixture = Fixture::new();
        let mut owner = Ownership::reserve(&fixture.0, "mac-1").unwrap();
        owner.bind("one", Path::new("/private/one")).unwrap();
        owner.verify().unwrap();
        match mode {
            "contents" => fs::write(fixture.record(), b"replacement").unwrap(),
            "removed" => fs::remove_file(fixture.record()).unwrap(),
            "mode" => {
                fs::set_permissions(fixture.record(), fs::Permissions::from_mode(0o644)).unwrap()
            }
            "link" => fs::hard_link(fixture.record(), fixture.0.join("alias")).unwrap(),
            "parent" => {
                fs::rename(fixture.0.join("slots/mac-1"), fixture.0.join("slots/old")).unwrap()
            }
            _ => unreachable!(),
        }
        assert!(owner.verify().is_err(), "{mode}");
        assert!(owner.release().is_err(), "{mode}");
    }
}

#[test]
fn ownership_refuses_shared_or_redirected_paths() {
    let fixture = Fixture::new();
    for slot in ["../escape", ".", "", "mac/1"] {
        assert!(Ownership::reserve(&fixture.0, slot).is_err());
    }
    let slots = fixture.0.join("slots");
    fs::create_dir(&slots).unwrap();
    fs::set_permissions(&slots, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
    fs::set_permissions(&slots, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&fixture.0, slots.join("mac-1")).unwrap();
    assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
    fs::remove_file(slots.join("mac-1")).unwrap();
    let mut owner = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    owner.release().unwrap();
    symlink(fixture.0.join("untouched"), fixture.record()).unwrap();
    assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
    assert!(!fixture.0.join("untouched").exists());
}

#[test]
fn ownership_rejects_acl_write_grants() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let fixture = Fixture::new();
    let mut initial = Ownership::reserve(&fixture.0, "mac-1").unwrap();
    initial.release().unwrap();
    for path in [
        &fixture.0,
        &fixture.0.join("slots"),
        &fixture.0.join("slots/mac-1"),
    ] {
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow list,search,add_file,delete_child"])
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
        assert!(Ownership::reserve(&fixture.0, "mac-1").is_err());
        assert!(!fixture.record().exists());
        assert!(
            std::process::Command::new("/bin/chmod")
                .arg("-N")
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
        let mut owner = Ownership::reserve(&fixture.0, "mac-1").unwrap();
        owner.release().unwrap();
    }
}
