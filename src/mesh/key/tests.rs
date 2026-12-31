use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use arsonist_base::testing::temp_dir;

fn uid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

// [spec:ars:req:mesh.key/test]
#[test]
fn init_writes_a_private_key_returning_its_id() {
    let dir = temp_dir("mesh-key-init");
    let path = dir.join("etc/arsonist/mesh.key");
    let id = init(&path).unwrap();
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.len(), 65);
    let key = load_owned_by(&path, uid()).unwrap();
    assert_eq!(endpoint_id(&key), id);
    assert_eq!(id.to_string(), key.public().to_string());
    assert_ne!(
        init(&dir.join("other.key")).unwrap(),
        id,
        "a fresh key each time"
    );
}

// [spec:ars:req:mesh.key/test]
#[test]
fn init_never_overwrites_an_existing_file() {
    let dir = temp_dir("mesh-key-exists");
    let path = dir.join("mesh.key");
    let id = init(&path).unwrap();
    let before = fs::read(&path).unwrap();
    let e = format!("{:#}", init(&path).unwrap_err());
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(endpoint_id(&load_owned_by(&path, uid()).unwrap()), id);

    let empty = dir.join("empty.key");
    fs::write(&empty, "").unwrap();
    assert!(init(&empty).is_err());
    assert_eq!(fs::read(&empty).unwrap(), b"");
    let link = dir.join("link.key");
    symlink(dir.join("nowhere"), &link).unwrap();
    assert!(init(&link).is_err());
    assert!(
        !dir.join("nowhere").exists(),
        "a dangling link is not followed"
    );
}

// [spec:ars:req:mesh.key/test]
#[test]
fn only_a_root_only_key_file_is_read() {
    let dir = temp_dir("mesh-key-load");
    let path = dir.join("mesh.key");
    init(&path).unwrap();
    assert!(load_owned_by(&path, uid()).is_ok());
    let e = format!("{:#}", load_owned_by(&path, uid() + 1).unwrap_err());
    assert!(e.contains("readable only by root"), "{e}");
    if uid() != 0 {
        assert!(load(&path).is_err(), "not owned by root");
    }
    for mode in [0o640, 0o604, 0o660, 0o606] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert!(load_owned_by(&path, uid()).is_err(), "mode {mode:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load_owned_by(&path, uid()).is_ok());

    let link = dir.join("link.key");
    symlink(&path, &link).unwrap();
    assert!(load_owned_by(&link, uid()).is_err(), "symlinks are refused");
    assert!(load_owned_by(&dir, uid()).is_err());
    assert!(load_owned_by(&dir.join("missing.key"), uid()).is_err());
}

#[test]
fn key_files_hold_64_hex_digits() {
    let dir = temp_dir("mesh-key-text");
    let path = dir.join("mesh.key");
    let write = |text: &str| {
        let _ = fs::remove_file(&path);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        load_owned_by(&path, uid())
    };
    let digits = "07".repeat(32);
    let key = write(&format!("{digits}\n")).unwrap();
    assert_eq!(key.to_bytes(), [7; 32]);
    assert!(write(&digits).is_ok(), "the newline is optional");
    for bad in [
        "".to_string(),
        "07".repeat(31),
        "07".repeat(33),
        "0a".repeat(32).to_uppercase(),
        format!("{digits}\n\n"),
        format!(" {digits}"),
    ] {
        assert!(write(&bad).is_err(), "{bad:?}");
    }
}
