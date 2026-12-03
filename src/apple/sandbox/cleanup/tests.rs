use super::*;

struct Fixture {
    root: PathBuf,
    boot: String,
    path: PathBuf,
    cleanup: Cleanup,
}

impl Fixture {
    fn new() -> Self {
        let uid = nix::unistd::geteuid().as_raw();
        assert!(uid > 0 && uid == nix::unistd::getuid().as_raw());
        let root = nix::unistd::mkdtemp("/private/tmp/arsonist-sandbox-XXXXXX").unwrap();
        let boot = root.file_name().unwrap().to_str().unwrap().to_owned();
        let id = identifier(&boot).unwrap();
        let container = root.join("Library/Containers").join(&id);
        let scripts = root.join("Library/Application Scripts").join(id);
        let bundle = bundle_directory(&boot);
        let path = container.join("Data/boots").join(&boot);
        for directory in [&path, &scripts, &bundle] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)
                .unwrap();
            fs::write(directory.join("private-state"), b"old job").unwrap();
        }
        fs::create_dir(container.join("Data/tmp")).unwrap();
        fs::write(container.join("Data/tmp/residue"), b"old temporary state").unwrap();
        let cleanup = Cleanup {
            bundle: Resource::capture(&bundle, uid).unwrap(),
            container: Resource::capture(&container, uid).unwrap(),
            scripts: Some(Resource::capture(&scripts, uid).unwrap()),
        };
        cleanup.verify_boot(&boot, &path, uid).unwrap();
        Self {
            root,
            boot,
            path,
            cleanup,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        let _ = fs::remove_dir_all(&self.cleanup.bundle.path);
    }
}

#[test]
fn cleanup_resumes_after_each_resource_removal() {
    for removed in 0..=3 {
        let fixture = Fixture::new();
        let resources = [
            &fixture.cleanup.container,
            fixture.cleanup.scripts.as_ref().unwrap(),
            &fixture.cleanup.bundle,
        ];
        for resource in &resources[..removed] {
            fs::remove_dir_all(&resource.path).unwrap();
        }
        fixture.cleanup.remove().unwrap();
        fixture.cleanup.remove().unwrap();
        for resource in resources {
            assert!(!resource.path.exists());
        }
    }
}

#[test]
fn cleanup_preserves_replacements_and_rejects_another_boot() {
    for index in 0..3 {
        let fixture = Fixture::new();
        let resources = [
            &fixture.cleanup.container,
            fixture.cleanup.scripts.as_ref().unwrap(),
            &fixture.cleanup.bundle,
        ];
        let resource = resources[index];
        fs::rename(&resource.path, fixture.root.join("original")).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&resource.path)
            .unwrap();
        fs::write(resource.path.join("replacement"), b"preserve").unwrap();
        assert!(fixture.cleanup.remove().is_err());
        assert_eq!(
            fs::read(resource.path.join("replacement")).unwrap(),
            b"preserve"
        );
        for resource in resources {
            assert!(resource.path.exists());
        }
        let uid = nix::unistd::geteuid().as_raw();
        assert!(
            fixture
                .cleanup
                .verify_boot("other-boot", &fixture.path, uid)
                .is_err()
        );
        assert!(
            fixture
                .cleanup
                .verify_boot(&fixture.boot, &fixture.path, uid + 1)
                .is_err()
        );
        assert!(
            fixture
                .cleanup
                .verify_boot(&fixture.boot, &fixture.root, uid)
                .is_err()
        );
    }
}

#[test]
fn cleanup_failure_keeps_remaining_resources_for_retry() {
    let fixture = Fixture::new();
    let locked = fixture.cleanup.container.path.join("Data/tmp");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(fixture.cleanup.remove().is_err());
    assert!(fixture.cleanup.bundle.path.exists());
    assert!(fixture.cleanup.scripts.as_ref().unwrap().path.exists());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    fixture.cleanup.remove().unwrap();
    assert!(!fixture.cleanup.container.path.exists());
}
