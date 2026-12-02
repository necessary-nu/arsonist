use std::{
    io::Read,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use super::*;

struct Fixture(PathBuf);
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arsonist-publication-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn digest(number: u8) -> String {
    format!("sha256:{number:064x}")
}
fn pinned(number: u8) -> String {
    format!("example.test/image@{}", digest(number))
}
fn metadata(number: u8) -> Meta {
    Meta {
        image: pinned(number),
        env: vec![],
        macos: None,
    }
}

#[test]
fn failed_or_mismatched_builds_preserve_the_current_generation() {
    let fixture = Fixture::new();
    publish(
        &fixture.0,
        &pinned(1),
        &digest(1),
        Platform::LinuxAmd64,
        |_| Ok(metadata(1)),
    )
    .unwrap();
    assert!(
        publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::LinuxAmd64,
            |dir| {
                fs::write(dir.join("unfinished"), "partial")?;
                anyhow::bail!("interrupted conversion")
            }
        )
        .is_err()
    );
    assert_eq!(
        current_version(&fixture.0).unwrap().unwrap().meta,
        metadata(1)
    );
    assert!(
        publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::LinuxAmd64,
            |_| Ok(metadata(3))
        )
        .is_err()
    );
    assert_eq!(
        current_version(&fixture.0).unwrap().unwrap().meta,
        metadata(1)
    );
    assert!(
        publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::LinuxAmd64,
            |dir| {
                assert!(!dir.join("unfinished").exists());
                Ok(metadata(2))
            }
        )
        .unwrap()
    );
    assert!(
        !publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::LinuxAmd64,
            |_| panic!("rebuilt current digest")
        )
        .unwrap()
    );
    let current = current_version(&fixture.0).unwrap().unwrap();
    fs::write(
        current.dir.join(META),
        serde_json::to_vec(&metadata(3)).unwrap(),
    )
    .unwrap();
    assert!(
        publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::LinuxAmd64,
            |_| panic!("reused corrupt generation")
        )
        .is_err()
    );
}

#[test]
fn pruning_keeps_two_generations_and_preserves_open_files() {
    let fixture = Fixture::new();
    let mut pinned_file = None;
    for number in 1..=3 {
        publish(
            &fixture.0,
            &pinned(number),
            &digest(number),
            Platform::LinuxAmd64,
            |dir| {
                fs::write(dir.join("disk"), [number])?;
                Ok(metadata(number))
            },
        )
        .unwrap();
        let current = current_version(&fixture.0).unwrap().unwrap();
        File::open(&current.dir)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(number as u64)),
            )
            .unwrap();
        if number == 1 {
            pinned_file = Some(File::open(current.dir.join("disk")).unwrap());
        }
    }
    assert!(!fixture.0.join(&digest(1)[7..]).exists());
    assert!(fixture.0.join(&digest(2)[7..]).exists());
    assert!(fixture.0.join(&digest(3)[7..]).exists());
    let mut bytes = vec![];
    pinned_file.unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, [1]);
}

#[test]
fn incomplete_macos_generations_cannot_replace_current() {
    let fixture = Fixture::new();
    publish(
        &fixture.0,
        &pinned(1),
        &digest(1),
        Platform::LinuxAmd64,
        |_| Ok(metadata(1)),
    )
    .unwrap();
    assert!(
        publish(
            &fixture.0,
            &pinned(2),
            &digest(2),
            Platform::MacosArm64,
            |_| {
                let mut meta = metadata(2);
                meta.macos = Some(crate::images::macos::Metadata {
                    format_version: 1,
                    hardware_model: "AQ==".into(),
                    minimum_host_version: "26.2".into(),
                });
                Ok(meta)
            }
        )
        .is_err()
    );
    assert_eq!(
        current_version(&fixture.0).unwrap().unwrap().meta,
        metadata(1)
    );
    assert!(!fixture.0.join(&digest(2)[7..]).exists());
}

#[cfg(all(
    feature = "macos-vm-tests",
    target_os = "macos",
    target_arch = "aarch64"
))]
mod native;
