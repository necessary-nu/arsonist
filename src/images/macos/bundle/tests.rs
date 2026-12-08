#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs::File,
    io::Read,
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
            "arsonist-macos-bundle-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn layer(&self, name: &str, entries: &[(&str, &[u8])]) -> PathBuf {
        let path = self.0.join(name);
        let mut archive = tar::Builder::new(File::create(&path).unwrap());
        for (name, bytes) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, name, *bytes).unwrap();
        }
        archive.finish().unwrap();
        path
    }
    fn output(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const META: &[u8] = br#"{"hardware_model":"AQ=="}"#;

// [spec:ars:req:crabapple.images.bundle/test]
#[test]
fn bundles_follow_layer_precedence_and_publish_private_files() {
    let fixture = Fixture::new();
    let first = fixture.layer(
        "base.tar",
        &[
            ("macos.json", META),
            ("disk.img", b"base"),
            ("nvram.bin", b"nvram"),
        ],
    );
    let second = fixture.layer("next.tar", &[("disk.img", b"updated")]);
    let output = fixture.output("complete");
    let meta = extract(&[first, second], &output).unwrap();
    assert_eq!(meta.hardware_model, "AQ==");
    assert_eq!(fs::read(output.join("disk.img")).unwrap(), b"updated");
    assert_eq!(fs::read(output.join("nvram.bin")).unwrap(), b"nvram");
    #[cfg(unix)]
    for name in ["disk.img", "nvram.bin"] {
        let metadata = fs::metadata(output.join(name)).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o444);
        assert_eq!(metadata.nlink(), 1);
    }
}

#[test]
fn missing_whiteouted_or_oversized_inputs_are_rejected() {
    let fixture = Fixture::new();
    let missing = fixture.layer(
        "missing.tar",
        &[("macos.json", META), ("disk.img", b"disk")],
    );
    assert!(extract(&[missing], &fixture.output("missing")).is_err());
    let base = fixture.layer(
        "base.tar",
        &[
            ("macos.json", META),
            ("disk.img", b"disk"),
            ("nvram.bin", b"nvram"),
        ],
    );
    let removed = fixture.layer("removed.tar", &[(".wh.nvram.bin", b"")]);
    assert!(extract(&[base, removed], &fixture.output("removed")).is_err());
    let huge = fixture.layer("huge.tar", &[("macos.json", &vec![b' '; 65537])]);
    assert!(extract(&[huge], &fixture.output("huge")).is_err());
}

#[test]
fn sparse_extraction_preserves_zero_extents_and_trailing_length() {
    let fixture = Fixture::new();
    let path = fixture.0.join("sparse.img");
    let mut sparse = sparse::Sparse::new(File::create(&path).unwrap());
    sparse.write_all(&[0; 65536]).unwrap();
    sparse.write_all(b"data").unwrap();
    sparse.write_all(&[0; 65536]).unwrap();
    sparse.finish().unwrap();
    let mut bytes = vec![];
    File::open(path).unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 131076);
    assert!(bytes[..65536].iter().all(|byte| *byte == 0));
    assert_eq!(&bytes[65536..65540], b"data");
    assert!(bytes[65540..].iter().all(|byte| *byte == 0));
}
