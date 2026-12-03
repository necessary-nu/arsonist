use super::*;
use std::{
    io::{Read, Seek},
    os::unix::fs::symlink,
    time::{SystemTime, UNIX_EPOCH},
};

fn temporary() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "arsonist-clone-{}-{nonce}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    path
}

// [spec:ars:req:crabapple.images.clone/test]
#[test]
fn copy_fallback_preserves_sparse_contents_and_source_position() {
    let path = temporary();
    let mut source = File::create_new(path.join("source")).unwrap();
    source.set_len(3 * 1024 * 1024 + 17).unwrap();
    source.write_all_at(b"begin", 0).unwrap();
    source.write_all_at(b"tail", 3 * 1024 * 1024 + 13).unwrap();
    drop(source);
    source = File::open(path.join("source")).unwrap();
    source.seek(io::SeekFrom::Start(123)).unwrap();
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path.join("copy"))
        .unwrap();
    copy_disk(&source, &output).unwrap();
    assert_eq!(source.stream_position().unwrap(), 123);
    let mut contents = vec![];
    output.read_to_end(&mut contents).unwrap();
    assert_eq!(&contents[..5], b"begin");
    assert!(
        contents[5..contents.len() - 4]
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(&contents[contents.len() - 4..], b"tail");
    assert_eq!(contents.len(), source.metadata().unwrap().len() as usize);
    fs::remove_dir_all(path).unwrap();
}

// [spec:ars:req:crabapple.images.clone/test]
#[test]
fn clones_are_private_independent_and_never_overwrite() {
    let path = temporary();
    let directory = directory(&path).unwrap();
    fs::write(path.join("source"), b"immutable bytes").unwrap();
    fs::set_permissions(path.join("source"), fs::Permissions::from_mode(0o444)).unwrap();
    let source = immutable_file(&directory, c"source").unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    clone_disk(&source, &directory, c"first", uid, gid).unwrap();
    clone_disk(&source, &directory, c"second", uid, gid).unwrap();
    assert!(clone_disk(&source, &directory, c"first", uid, gid).is_err());
    fs::write(path.join("first"), b"job state").unwrap();
    assert_eq!(fs::read(path.join("second")).unwrap(), b"immutable bytes");
    assert_eq!(fs::read(path.join("source")).unwrap(), b"immutable bytes");
    let cloned = fs::metadata(path.join("second")).unwrap();
    assert_eq!(cloned.mode() & 0o777, 0o600);
    assert_eq!(cloned.uid(), uid);
    assert_eq!(cloned.nlink(), 1);
    assert_ne!(cloned.ino(), source.metadata().unwrap().ino());
    fs::remove_file(path.join("source")).unwrap();
    clone_disk(&source, &directory, c"after-prune", uid, gid).unwrap();
    assert_eq!(
        fs::read(path.join("after-prune")).unwrap(),
        b"immutable bytes"
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn source_links_and_replaced_directories_are_rejected() {
    let path = temporary();
    let parent = directory(&path).unwrap();
    fs::write(path.join("source"), b"source").unwrap();
    fs::set_permissions(path.join("source"), fs::Permissions::from_mode(0o444)).unwrap();
    symlink("source", path.join("link")).unwrap();
    assert!(immutable_file(&parent, c"link").is_err());
    fs::hard_link(path.join("source"), path.join("hardlink")).unwrap();
    assert!(immutable_file(&parent, c"source").is_err());
    let owned = Directory::create(&parent, &path, c"owned", false).unwrap();
    fs::rename(&owned.path, path.join("old")).unwrap();
    fs::create_dir(&owned.path).unwrap();
    fs::write(owned.path.join("replacement"), "preserve me").unwrap();
    assert!(owned.remove().is_err());
    assert_eq!(
        fs::read(owned.path.join("replacement")).unwrap(),
        b"preserve me"
    );
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn interrupted_directory_removal_is_safe_to_retry() {
    let path = temporary();
    let parent = directory(&path).unwrap();
    let owned = Directory::create(&parent, &path, c"owned", false).unwrap();
    let locked = owned.path.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("private-state"), "job data").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(owned.remove().is_err());
    assert!(locked.join("private-state").exists());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    owned.remove().unwrap();
    owned.remove().unwrap();
    fs::create_dir(&owned.path).unwrap();
    fs::write(owned.path.join("replacement"), "keep").unwrap();
    assert!(owned.remove().is_err());
    assert_eq!(fs::read(owned.path.join("replacement")).unwrap(), b"keep");
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn acl_grants_cannot_bypass_private_mode_bits() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let path = temporary();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let parent = directory(&path).unwrap();
    fs::write(path.join("source"), b"immutable bytes").unwrap();
    fs::set_permissions(path.join("source"), fs::Permissions::from_mode(0o444)).unwrap();
    immutable_file(&parent, c"source").unwrap();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write,append"])
            .arg(path.join("source"))
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        fs::metadata(path.join("source")).unwrap().mode() & 0o777,
        0o444
    );
    let file_rejected = immutable_file(&parent, c"source").is_err();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow list,search,add_file,add_subdirectory,file_inherit,directory_inherit"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
    let parent_rejected = directory(&path).is_err();
    let child_rejected = Directory::create(&parent, &path, c"child", false).is_err();
    fs::remove_dir_all(path).unwrap();
    assert!(file_rejected, "a write ACL defeats immutable mode bits");
    assert!(
        parent_rejected,
        "a directory ACL grants access outside the slot"
    );
    assert!(child_rejected, "new directories inherit their parent's ACL");
}

#[test]
fn acl_check_follows_the_open_object() {
    let path = temporary();
    fs::write(path.join("original"), b"pinned").unwrap();
    let pinned = File::open(path.join("original")).unwrap();
    fs::rename(path.join("original"), path.join("renamed")).unwrap();
    fs::write(path.join("original"), b"replacement").unwrap();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(path.join("original"))
            .status()
            .unwrap()
            .success()
    );
    permissions::require_no_acl(&pinned).unwrap();
    let replacement = File::open(path.join("original")).unwrap();
    assert!(permissions::require_no_acl(&replacement).is_err());
    fs::remove_file(path.join("renamed")).unwrap();
    permissions::require_no_acl(&pinned).unwrap();
    assert!(permissions::require_no_acl(&File::open("/dev/null").unwrap()).is_err());
    fs::remove_dir_all(path).unwrap();
}
