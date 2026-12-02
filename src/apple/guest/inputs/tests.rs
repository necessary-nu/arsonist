use std::{
    io::Read,
    os::unix::fs::{PermissionsExt, symlink},
};

use super::*;
use crate::initramfs::Cpio;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = nix::unistd::mkdtemp("/tmp/arsonist-input-test-XXXXXX").unwrap();
        super::super::state::consume(&root.join("state"), "boot").unwrap();
        Self(root)
    }
    fn receiver(&self, paths: Vec<PathBuf>, bytes: &[u8]) -> Inputs {
        Inputs::new(
            &self.0.join("state"),
            Manifest {
                paths: paths.iter().map(|p| p.to_str().unwrap().into()).collect(),
                size: bytes.len() as u64,
            },
        )
        .unwrap()
    }
    fn transfer(&self, paths: Vec<PathBuf>, bytes: &[u8]) -> Inputs {
        let mut inputs = self.receiver(paths, bytes);
        for (index, chunk) in bytes.chunks(INPUT_CHUNK).enumerate() {
            inputs
                .chunk((index * INPUT_CHUNK) as u64, &STANDARD.encode(chunk))
                .unwrap();
        }
        inputs
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn files_preserve_modes_and_relative_symlink_targets() {
    let fixture = Fixture::new();
    let source = fixture.0.join("source");
    fs::create_dir(&source).unwrap();
    let data: Vec<_> = (0..100_000).map(|i| (i % 251) as u8).collect();
    fs::write(source.join("script"), &data).unwrap();
    fs::set_permissions(source.join("script"), fs::Permissions::from_mode(0o751)).unwrap();
    symlink("../peer", source.join("link")).unwrap();
    let mut cpio = Cpio::new(vec![]);
    cpio.copy_from_host(&source, "0").unwrap();
    cpio.file("1", 0o600, b"new value").unwrap();
    let bytes = cpio.finish().unwrap();
    let destination = fixture.0.join("destination");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("old-only"), "old").unwrap();
    fs::write(fixture.0.join("peer"), "relative target").unwrap();
    let other = fixture.0.join("other");
    symlink("peer", &other).unwrap();
    let inputs = fixture.transfer(vec![destination.clone(), other.clone()], &bytes);
    assert!(destination.join("old-only").exists());
    assert!(!destination.join("script").exists());
    inputs.install().unwrap();
    assert_eq!(fs::read(destination.join("script")).unwrap(), data);
    assert_eq!(
        fs::metadata(destination.join("script")).unwrap().mode() & 0o777,
        0o751
    );
    assert_eq!(
        fs::read_to_string(destination.join("link")).unwrap(),
        "relative target"
    );
    assert_eq!(fs::read_to_string(&other).unwrap(), "new value");
    assert_eq!(
        fs::read_to_string(fixture.0.join("peer")).unwrap(),
        "relative target"
    );
    assert!(!destination.join("old-only").exists());
    assert!(fixture.0.join("state/replaced-inputs/0/old-only").exists());
}

#[test]
fn chunks_refuse_gaps_duplicates_excess_and_truncation() {
    let fixture = Fixture::new();
    let mut cpio = Cpio::new(vec![]);
    cpio.file("0", 0o600, b"data").unwrap();
    let bytes = cpio.finish().unwrap();
    let target = fixture.0.join("target");
    let mut inputs = fixture.receiver(vec![target.clone()], &bytes);
    assert!(inputs.chunk(1, &STANDARD.encode(&bytes[..1])).is_err());
    assert!(inputs.chunk(0, "invalid base64").is_err());
    assert!(inputs.chunk(0, "").is_err());
    assert!(
        inputs
            .chunk(0, &STANDARD.encode(vec![0; INPUT_CHUNK + 1]))
            .is_err()
    );
    inputs.chunk(0, &STANDARD.encode(&bytes[..1])).unwrap();
    assert!(inputs.chunk(0, &STANDARD.encode(&bytes[..1])).is_err());
    assert!(inputs.chunk(1, &STANDARD.encode(&bytes)).is_err());
    assert!(inputs.install().is_err());
    assert!(!target.exists());
}

#[test]
fn malformed_archives_cannot_install_or_follow_links() {
    for mode in [
        "escape",
        "absolute",
        "symlink",
        "duplicate",
        "device",
        "setid",
        "trailing",
        "missing",
        "truncated",
    ] {
        let fixture = Fixture::new();
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "unchanged").unwrap();
        let source = fixture.0.join("source");
        fs::create_dir(&source).unwrap();
        symlink(&outside, source.join("link")).unwrap();
        let mut cpio = Cpio::new(vec![]);
        cpio.copy_from_host(&source, "0").unwrap();
        match mode {
            "escape" => cpio.file("0/../../outside/secret", 0o600, b"bad").unwrap(),
            "absolute" => cpio
                .file(outside.join("secret").to_str().unwrap(), 0o600, b"bad")
                .unwrap(),
            "symlink" => cpio.file("0/link/secret", 0o600, b"bad").unwrap(),
            "duplicate" => cpio.dir("0", 0o700).unwrap(),
            "device" => cpio.char_device("0/device", 0o600, 1, 1).unwrap(),
            "setid" => cpio.file("0/setid", 0o4755, b"bad").unwrap(),
            _ => {}
        }
        let mut bytes = cpio.finish().unwrap();
        if mode == "trailing" {
            bytes.push(1);
        }
        if mode == "truncated" {
            bytes.truncate(bytes.len() - 1);
        }
        let target = fixture.0.join("target");
        let paths = if mode == "missing" {
            vec![target.clone(), fixture.0.join("second")]
        } else {
            vec![target.clone()]
        };
        assert!(fixture.transfer(paths, &bytes).install().is_err(), "{mode}");
        assert!(!target.exists(), "{mode}");
        assert_eq!(
            fs::read_to_string(outside.join("secret")).unwrap(),
            "unchanged",
            "{mode}"
        );
    }
}

#[test]
fn bootstrap_state_cannot_be_replaced_through_an_alias() {
    let fixture = Fixture::new();
    let alias = fixture.0.join("alias");
    symlink(fixture.0.join("state"), &alias).unwrap();
    let mut cpio = Cpio::new(vec![]);
    cpio.file("0", 0o600, b"bad").unwrap();
    let bytes = cpio.finish().unwrap();
    let error = fixture
        .transfer(vec![alias.join("consumed.json")], &bytes)
        .install()
        .unwrap_err();
    assert!(error.to_string().contains("overlaps the bootstrap"));
    let mut marker = String::new();
    File::open(fixture.0.join("state/consumed.json"))
        .unwrap()
        .read_to_string(&mut marker)
        .unwrap();
    assert!(marker.contains("boot"));
}
