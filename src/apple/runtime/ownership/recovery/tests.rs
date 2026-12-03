use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use super::*;
use crate::apple::permissions::Identity;

struct Fixture {
    root: PathBuf,
    boot: PathBuf,
    cache: PathBuf,
    owner: Option<Ownership>,
    lease: Option<Lease>,
    sandbox: Option<crate::apple::sandbox::cleanup::Cleanup>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_sandbox(false)
    }

    fn with_sandbox(enabled: bool) -> Self {
        let root = nix::unistd::mkdtemp("/private/tmp/arsonist-reconcile-XXXXXX").unwrap();
        let boot_id = format!("mac-1-{}", root.file_name().unwrap().to_str().unwrap());
        let identifier = crate::apple::sandbox::identifier(&boot_id).unwrap();
        let container = root.join("Library/Containers").join(&identifier);
        let boot = if enabled {
            container.join("Data/boots").join(&boot_id)
        } else {
            root.join("boots").join(&boot_id)
        };
        let cache = root.join("macos-cache/mac-1/current");
        for path in [&boot, &cache] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .unwrap();
        }
        fs::write(boot.join("private"), b"old job").unwrap();
        fs::write(cache.join("cache.img"), b"retained cache").unwrap();
        fs::set_permissions(cache.join("cache.img"), fs::Permissions::from_mode(0o600)).unwrap();
        let mut owner = Ownership::reserve(&root, "mac-1").unwrap();
        owner.bind(&boot_id, &boot).unwrap();
        let lease =
            Lease::acquire(&cache, &boot_id, &boot, nix::unistd::geteuid().as_raw()).unwrap();
        let sandbox = if enabled {
            use crate::apple::sandbox::cleanup::{Cleanup, Resource};
            let bundle = crate::apple::sandbox::executable(&boot_id)
                .unwrap()
                .ancestors()
                .nth(4)
                .unwrap()
                .to_owned();
            let scripts = root.join("Library/Application Scripts").join(identifier);
            for path in [&bundle, &scripts] {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)
                    .unwrap();
                fs::write(path.join("residue"), b"private state").unwrap();
            }
            let uid = nix::unistd::geteuid().as_raw();
            Some(Cleanup {
                bundle: Resource::capture(&bundle, uid).unwrap(),
                container: Resource::capture(&container, uid).unwrap(),
                scripts: Some(Resource::capture(&scripts, uid).unwrap()),
            })
        } else {
            None
        };
        Self {
            root,
            boot,
            cache,
            owner: Some(owner),
            lease: Some(lease),
            sandbox,
        }
    }

    fn checkpoint(&mut self, phase: CleanupPhase) {
        let boot: Disposal = serde_json::from_value(serde_json::json!({
            "path": self.boot, "uid": nix::unistd::geteuid().as_raw(),
            "identity": Identity::of(&fs::metadata(&self.boot).unwrap()),
            "parent": Identity::of(&fs::metadata(self.boot.parent().unwrap()).unwrap()),
        }))
        .unwrap();
        let cleanup = Cleanup {
            phase,
            boot,
            cache: Some(Recovery::capture(self.lease.as_ref().unwrap()).unwrap()),
            sandbox: self.sandbox.clone(),
        };
        let owner = self.owner.as_mut().unwrap();
        owner.save_cleanup(&cleanup).unwrap();
        owner.cleanup = Some(cleanup);
    }

    fn abandon(&mut self) {
        self.owner.take();
        self.lease.take();
    }

    fn reconcile(&self) -> Result<()> {
        Ownership::reconcile(&self.root, "mac-1", nix::unistd::geteuid().as_raw())
    }

    fn record(&self) -> PathBuf {
        self.root.join("slots/mac-1/active.json")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.boot.exists() {
            fs::set_permissions(&self.boot, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::remove_dir_all(&self.root).unwrap();
        if let Some(sandbox) = &self.sandbox {
            let _ = fs::remove_dir_all(&sandbox.bundle.path);
        }
    }
}

#[test]
fn live_and_unproven_owners_remain_quarantined() {
    let mut fixture = Fixture::new();
    assert!(
        fixture
            .reconcile()
            .unwrap_err()
            .to_string()
            .contains("live supervisor")
    );
    fixture.abandon();
    assert!(
        fixture
            .reconcile()
            .unwrap_err()
            .to_string()
            .contains("termination is unproven")
    );
    assert!(fixture.record().exists());
    assert_eq!(fs::read(fixture.boot.join("private")).unwrap(), b"old job");
}

#[test]
fn restart_resumes_each_cleanup_phase() {
    for phase in ["stopped", "returned", "unlinked", "removing", "removed"] {
        let mut fixture = Fixture::new();
        fixture.checkpoint(if matches!(phase, "removing" | "removed") {
            CleanupPhase::Removing
        } else {
            CleanupPhase::Stopped
        });
        if phase != "stopped" {
            fs::rename(
                fixture.boot.join("cache.img"),
                fixture.cache.join("cache.img"),
            )
            .unwrap();
        }
        if matches!(phase, "unlinked" | "removing" | "removed") {
            fs::remove_file(fixture.cache.join("lease.json")).unwrap();
        }
        if phase == "removed" {
            fs::remove_dir_all(&fixture.boot).unwrap();
        }
        assert!(
            fixture.reconcile().is_err(),
            "{phase} admitted a live owner"
        );
        fixture.abandon();
        fixture.reconcile().unwrap();
        fixture.reconcile().unwrap();
        assert!(!fixture.record().exists());
        assert!(!fixture.boot.exists());
        assert!(!fixture.cache.join("lease.json").exists());
        assert_eq!(
            fs::read(fixture.cache.join("cache.img")).unwrap(),
            b"retained cache"
        );
        let mut next = Ownership::reserve(&fixture.root, "mac-1").unwrap();
        next.release().unwrap();
    }
}

#[test]
fn restart_resumes_removal_of_the_entire_sandbox() {
    for removed in 0..=3 {
        let mut fixture = Fixture::with_sandbox(true);
        fixture.checkpoint(CleanupPhase::Removing);
        fixture.lease.as_mut().unwrap().reclaim().unwrap();
        let sandbox = fixture.sandbox.clone().unwrap();
        let resources = [
            &sandbox.container,
            sandbox.scripts.as_ref().unwrap(),
            &sandbox.bundle,
        ];
        for resource in &resources[..removed] {
            fs::remove_dir_all(&resource.path).unwrap();
        }
        fixture.abandon();
        fixture.reconcile().unwrap();
        fixture.reconcile().unwrap();
        assert!(!fixture.record().exists());
        for resource in resources {
            assert!(!resource.path.exists());
        }
        assert_eq!(
            fs::read(fixture.cache.join("cache.img")).unwrap(),
            b"retained cache"
        );
    }
}

#[test]
fn missing_sandbox_before_removal_intent_keeps_quarantine() {
    for index in 0..3 {
        let mut fixture = Fixture::with_sandbox(true);
        fixture.checkpoint(CleanupPhase::Stopped);
        let sandbox = fixture.sandbox.clone().unwrap();
        let resources = [
            &sandbox.container,
            sandbox.scripts.as_ref().unwrap(),
            &sandbox.bundle,
        ];
        fs::remove_dir_all(&resources[index].path).unwrap();
        fixture.abandon();
        assert!(fixture.reconcile().is_err());
        assert!(fixture.record().exists());
        for (other, resource) in resources.iter().enumerate() {
            if other != index {
                assert!(resource.path.exists());
            }
        }
    }
}

#[test]
fn replaced_resources_are_never_reclaimed_or_deleted() {
    for resource in [
        "boot", "parent", "cache", "disk", "record", "missing", "contents", "uid",
    ] {
        let mut fixture = Fixture::new();
        fixture.checkpoint(CleanupPhase::Stopped);
        fixture.abandon();
        let path = match resource {
            "boot" | "missing" => fixture.boot.clone(),
            "parent" => fixture.boot.parent().unwrap().into(),
            "cache" => fixture.cache.clone(),
            "disk" => fixture.boot.join("cache.img"),
            "record" | "contents" => fixture.cache.join("lease.json"),
            "uid" => fixture.record(),
            _ => unreachable!(),
        };
        if resource == "uid" {
            let mut record: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            record["cleanup"]["boot"]["uid"] = 0.into();
            fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        } else if resource == "contents" {
            fs::write(&path, b"other owner").unwrap();
        } else {
            let saved = fixture.root.join("original");
            fs::rename(&path, &saved).unwrap();
            if resource != "missing" {
                if saved.is_dir() {
                    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
                    fs::write(path.join("replacement"), b"preserve").unwrap();
                } else {
                    fs::write(&path, b"preserve").unwrap();
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
        }
        assert!(fixture.reconcile().is_err(), "{resource}");
        assert!(fixture.record().exists(), "{resource}");
        if path.is_dir() && resource != "uid" {
            assert_eq!(fs::read(path.join("replacement")).unwrap(), b"preserve");
        }
    }
}

#[test]
fn failed_removal_survives_another_restart() {
    for returned in [false, true] {
        let mut fixture = Fixture::new();
        fixture.checkpoint(CleanupPhase::Stopped);
        if returned {
            fixture.lease.as_mut().unwrap().reclaim().unwrap();
        }
        fs::set_permissions(&fixture.boot, fs::Permissions::from_mode(0o500)).unwrap();
        fixture.abandon();
        assert!(fixture.reconcile().is_err());
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.record()).unwrap()).unwrap();
        assert_eq!(
            record["cleanup"]["phase"],
            if returned { "removing" } else { "stopped" }
        );
        fs::set_permissions(&fixture.boot, fs::Permissions::from_mode(0o700)).unwrap();
        fixture.reconcile().unwrap();
        assert!(!fixture.boot.exists() && !fixture.record().exists());
    }
}
