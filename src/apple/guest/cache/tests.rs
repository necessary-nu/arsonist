use super::*;
use std::{os::unix::fs::symlink, path::PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = nix::unistd::mkdtemp("/tmp/arsonist-cache-paths-XXXXXX")
            .unwrap()
            .canonicalize()
            .unwrap();
        fs::create_dir_all(root.join("volume/data")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        fs::write(root.join("bootstrap"), b"bootstrap").unwrap();
        Self(root)
    }
    fn bind(&self, paths: &[PathBuf], state: &str) -> Result<()> {
        let state = self.0.join(state);
        super::super::state::consume(&state, "boot")?;
        let data = self.0.join("volume/data");
        bind_paths(
            &paths
                .iter()
                .map(|p| p.to_str().unwrap().into())
                .collect::<Vec<_>>(),
            &File::open(&data)?,
            &data,
            &state,
            &self.0.join("bootstrap"),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn configured_paths_reuse_only_the_assigned_cache_tree() {
    let fixture = Fixture::new();
    let target = fixture.0.join("home/cache");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("image-only"), b"private image value").unwrap();
    fixture
        .bind(std::slice::from_ref(&target), "state-1")
        .unwrap();
    assert!(
        fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!target.join("image-only").exists());
    fs::write(target.join("retained"), b"cache value").unwrap();
    assert_eq!(
        fs::read(fixture.0.join("state-1/cache-replaced/0/image-only")).unwrap(),
        b"private image value"
    );
    fs::remove_file(&target).unwrap();
    fixture
        .bind(std::slice::from_ref(&target), "state-2")
        .unwrap();
    assert_eq!(fs::read(target.join("retained")).unwrap(), b"cache value");
    assert!(!target.join("image-only").exists());
}

#[test]
fn cache_symlinks_cannot_redirect_bootstrap_writes() {
    let fixture = Fixture::new();
    let outside = fixture.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"unchanged").unwrap();
    symlink(&outside, fixture.0.join("volume/data/private")).unwrap();
    let target = fixture.0.join("home/cache");
    assert!(
        fixture
            .bind(std::slice::from_ref(&target), "state")
            .is_err()
    );
    assert!(!target.exists());
    assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"unchanged");
    assert_eq!(fs::read_dir(outside).unwrap().count(), 1);
}

#[test]
fn cache_destinations_cannot_replace_protected_or_alias_paths() {
    for mode in [
        "bootstrap",
        "state",
        "volume",
        "relative",
        "overlap",
        "alias",
    ] {
        let fixture = Fixture::new();
        let target = fixture.0.join("home/cache");
        let paths = match mode {
            "bootstrap" => vec![fixture.0.join("bootstrap")],
            "state" => vec![fixture.0.join("state")],
            "volume" => vec![fixture.0.join("volume")],
            "relative" => vec![PathBuf::from("relative")],
            "overlap" => vec![target.clone(), target.join("child")],
            "alias" => {
                symlink(fixture.0.join("home"), fixture.0.join("alias")).unwrap();
                vec![target.clone(), fixture.0.join("alias/cache")]
            }
            _ => unreachable!(),
        };
        assert!(fixture.bind(&paths, "state").is_err(), "{mode}");
        assert!(!target.exists(), "{mode}");
        assert_eq!(fs::read(fixture.0.join("bootstrap")).unwrap(), b"bootstrap");
    }
    for uuid in [
        "",
        "disk2s1",
        "/Volumes/cache",
        "00000000-0000-0000-0000-00000000000g",
    ] {
        assert!(
            Manifest {
                volume_uuid: uuid.into(),
                paths: vec!["/cache".into()]
            }
            .validate()
            .is_err()
        );
    }
    Manifest {
        volume_uuid: "FE40B014-6269-4C9B-A700-5580CF0D55A2".into(),
        paths: vec!["/cache".into()],
    }
    .validate()
    .unwrap();
}
