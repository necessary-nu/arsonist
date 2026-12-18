//! `arsonist images import`: a macOS VM's disk, auxiliary storage and
//! metadata from a local directory, published as a new generation of a
//! `local/` image through the updater's own publication.

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use super::{
    DISK_FILE, METADATA_FILE, METADATA_LIMIT, Metadata, NVRAM_FILE, bundle::sparse::Sparse,
};
use crate::{
    backend::Backend,
    config::Config,
    images::{
        Local, Meta, Version, acquire_images_lock, canonical_reference, check_local,
        current_version, image_dir, publish,
    },
};

/// Publish `source`'s `disk.img`, `nvram.bin` and `macos.json` as the new
/// current generation of the local image `image`.
// [spec:ars:req:images.local.import]
pub fn import(config: &Config, image: &str, source: &Path) -> Result<Version> {
    check_local(image)?;
    ensure!(
        config.backend == Backend::Crabapple,
        "local images are macOS images: importing one needs backend = \"crabapple\""
    );
    let _lock = acquire_images_lock(config)?;
    publish_import(
        &image_dir(config, image, crate::registry::Platform::MacosArm64),
        image,
        source,
        SystemTime::now(),
    )
}

/// What a source directory holds, checked before anything is staged.
struct Input {
    source: PathBuf,
    metadata: Metadata,
    metadata_bytes: Vec<u8>,
    disk: u64,
    nvram: u64,
}

// [spec:ars:req:images.local.import]
fn read_input(source: &Path) -> Result<Input> {
    let source = fs::canonicalize(source).with_context(|| format!("{}", source.display()))?;
    ensure!(source.is_dir(), "{} is not a directory", source.display());
    let regular = |name: &str| -> Result<u64> {
        let path = source.join(name);
        let metadata =
            fs::symlink_metadata(&path).with_context(|| format!("{}", path.display()))?;
        ensure!(
            metadata.is_file(),
            "{} is not a regular file",
            path.display()
        );
        Ok(metadata.len())
    };
    let disk = regular(DISK_FILE)?;
    let nvram = regular(NVRAM_FILE)?;
    for (name, length) in [(DISK_FILE, disk), (NVRAM_FILE, nvram)] {
        ensure!(length > 0, "{} is empty", source.join(name).display());
    }
    regular(METADATA_FILE)?;
    let path = source.join(METADATA_FILE);
    let mut metadata_bytes = vec![];
    open_source(&path)?
        .take(METADATA_LIMIT as u64 + 1)
        .read_to_end(&mut metadata_bytes)
        .with_context(|| format!("{}", path.display()))?;
    let metadata =
        Metadata::parse(&metadata_bytes).with_context(|| format!("{}", path.display()))?;
    Ok(Input {
        source,
        metadata,
        metadata_bytes,
        disk,
        nvram,
    })
}

/// The import's generation: unique to the import, not to its content, so
/// importing the same files twice still moves `current`.
// [spec:ars:def:images.local.version]
fn generation(image: &str, metadata: &[u8], nanos: u128) -> String {
    let mut hasher = Sha256::new();
    hasher.update(image.as_bytes());
    hasher.update(b"\0");
    hasher.update(metadata);
    hasher.update(b"\0");
    hasher.update(nanos.to_be_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// [spec:ars:req:images.local.import]
// [spec:ars:def:images.local.version]
pub(in crate::images) fn publish_import(
    dir: &Path,
    image: &str,
    source: &Path,
    at: SystemTime,
) -> Result<Version> {
    check_local(image)?;
    let reference = canonical_reference(image)?;
    let input = read_input(source)?;
    let since_epoch = at.duration_since(UNIX_EPOCH)?;
    let name = generation(image, &input.metadata_bytes, since_epoch.as_nanos());
    let pinned = format!("{image}@import:{name}");
    let meta = Meta {
        image: pinned.clone(),
        platform: Some(crate::registry::Platform::MacosArm64),
        macos: Some(input.metadata.clone()),
        local: Some(Local {
            source: input.source.clone(),
            imported_at: since_epoch.as_secs(),
        }),
        ..Default::default()
    };
    publish(dir, &name, &pinned, &reference, &mut |staging| {
        for (file, length) in [(DISK_FILE, input.disk), (NVRAM_FILE, input.nvram)] {
            let from = input.source.join(file);
            let to = staging.join(file);
            clone_or_copy(&from, &to)?;
            let copied = fs::metadata(&to)?.len();
            ensure!(
                copied == length,
                "{} changed while it was imported: {length} bytes, then {copied}",
                from.display()
            );
            #[cfg(unix)]
            fs::set_permissions(&to, fs::Permissions::from_mode(0o444))?;
        }
        Ok(meta.clone())
    })?;
    current_version(dir)?.context("no current generation after the import")
}

fn open_source(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    options
        .open(path)
        .with_context(|| format!("{}", path.display()))
}

/// An APFS clone where the filesystem makes one, otherwise a copy that seeks
/// over zero runs and so leaves them unallocated.
// [spec:ars:req:images.local.copy]
pub(super) fn clone_or_copy(from: &Path, to: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        // From sys/clonefile.h. Without CLONE_NOOWNERCOPY the clone keeps the
        // source's owner, who could then make it writable and change a
        // published image under the slots booting it.
        const CLONE_NOFOLLOW: u32 = 0x0001;
        const CLONE_NOOWNERCOPY: u32 = 0x0002;
        let source = CString::new(from.as_os_str().as_bytes())?;
        let destination = CString::new(to.as_os_str().as_bytes())?;
        // SAFETY: both are NUL-terminated paths that outlive the call.
        let cloned = unsafe {
            libc::clonefile(
                source.as_ptr(),
                destination.as_ptr(),
                CLONE_NOFOLLOW | CLONE_NOOWNERCOPY,
            )
        };
        if cloned == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::ENOTSUP | libc::EXDEV)) {
            return Err(error).with_context(|| format!("cloning {}", from.display()));
        }
    }
    sparse_copy(from, to).with_context(|| format!("copying {}", from.display()))
}

// [spec:ars:req:images.local.copy]
fn sparse_copy(from: &Path, to: &Path) -> Result<()> {
    let mut source = open_source(from)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut output = Sparse::new(options.open(to)?);
    let mut buffer = vec![0; 1 << 20];
    loop {
        let mut filled = 0;
        while filled < buffer.len() {
            match source.read(&mut buffer[filled..])? {
                0 => break,
                read => filled += read,
            }
        }
        if filled == 0 {
            break;
        }
        // Sparse skips only a write that is all zeros, so smaller writes find
        // more of the disk's zero runs.
        for block in buffer[..filled].chunks(64 << 10) {
            output.write_all(block)?;
        }
    }
    output.finish()?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::{
        io::{Seek, SeekFrom},
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use anyhow::bail;

    use super::*;
    use crate::images;

    struct Fixture(PathBuf);
    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "arsonist-macos-import-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn config(&self) -> Config {
            Config::parse(
                &format!(
                    "state_dir = '{}'\n[pools.m]\nimage = \"local/xcode:16\"\ncount = 0\nmemory = \"8G\"\n",
                    self.0.join("state").display()
                ),
                &self.0.join("config.toml"),
                8,
            )
            .unwrap()
        }
        /// A VM directory whose disk has a 16 MiB zero run between its data.
        fn source(&self, name: &str) -> PathBuf {
            let dir = self.0.join(name);
            fs::create_dir(&dir).unwrap();
            let mut disk = File::create(dir.join(DISK_FILE)).unwrap();
            disk.write_all(b"boot").unwrap();
            disk.seek(SeekFrom::Start(16 << 20)).unwrap();
            disk.write_all(b"data").unwrap();
            fs::write(dir.join(NVRAM_FILE), b"nvram").unwrap();
            fs::write(dir.join(METADATA_FILE), br#"{"hardware_model":"AQ=="}"#).unwrap();
            dir
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_nanos(7)
    }

    /// Every entry of an image directory but `current`, sorted.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "current")
            .collect();
        names.sort();
        names
    }

    // [spec:ars:req:images.local.import/test]
    // [spec:ars:req:images.local.copy/test]
    // [spec:ars:def:images.local.version/test]
    #[test]
    fn imports_publish_private_generations_as_current() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let source = fixture.source("vm");
        // Where a slot or sandbox booting the pool's image looks for it.
        let pool = config.pools.values().next().unwrap();
        let dir = images::image_dir(&config, &pool.image, crate::registry::Platform::MacosArm64);
        assert_eq!(
            dir,
            images::image_dir(
                &config,
                "local/xcode:16",
                crate::registry::Platform::MacosArm64
            )
        );

        let first = publish_import(&dir, "local/xcode:16", &source, at(1_796_810_400)).unwrap();
        let current = images::current_version(&dir).unwrap().unwrap();
        assert_eq!(current.dir, first.dir);
        let name = current.dir.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(current.meta.image, format!("local/xcode:16@import:{name}"));
        assert_eq!(current.meta.reference.as_deref(), Some("local/xcode:16"));
        assert_eq!(
            current.meta.macos,
            Some(Metadata {
                hardware_model: "AQ==".into()
            })
        );
        assert_eq!(
            current.meta.local,
            Some(Local {
                source: fs::canonicalize(&source).unwrap(),
                imported_at: 1_796_810_400,
            })
        );
        assert!(current.meta.env.is_empty() && current.meta.windows.is_none());
        for file in [DISK_FILE, NVRAM_FILE] {
            assert_eq!(
                fs::read(current.dir.join(file)).unwrap(),
                fs::read(source.join(file)).unwrap()
            );
            #[cfg(unix)]
            {
                let metadata = fs::metadata(current.dir.join(file)).unwrap();
                assert_eq!(metadata.mode() & 0o777, 0o444);
                assert_eq!(metadata.nlink(), 1);
            }
        }
        #[cfg(unix)]
        {
            let disk = fs::metadata(current.dir.join(DISK_FILE)).unwrap();
            assert_eq!(disk.len(), (16 << 20) + 4);
            // The copy writes whole 64 KiB pieces, so it may allocate a
            // little more than its source, but not the 16 MiB zero run
            // unless the source's filesystem allocated that too.
            let source = fs::metadata(source.join(DISK_FILE)).unwrap().blocks();
            assert!(
                disk.blocks() * 512 <= source * 512 + (1 << 20),
                "the copy allocates {} blocks, its source {source}",
                disk.blocks()
            );
        }

        // The same files again are a new generation; retention keeps two.
        let second = publish_import(&dir, "local/xcode:16", &source, at(1_796_810_401)).unwrap();
        assert_ne!(second.dir, first.dir);
        let third = publish_import(&dir, "local/xcode:16", &source, at(1_796_810_402)).unwrap();
        assert_eq!(
            images::current_version(&dir).unwrap().unwrap().dir,
            third.dir
        );
        let mut kept = vec![
            second
                .dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            third
                .dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ];
        kept.sort();
        assert_eq!(entries(&dir), kept);
        assert_eq!(fs::read(source.join(NVRAM_FILE)).unwrap(), b"nvram");
    }

    // [spec:ars:req:images.local.import/test]
    #[test]
    fn bad_imports_leave_current_and_no_staging() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let dir = images::image_dir(
            &config,
            "local/xcode:16",
            crate::registry::Platform::MacosArm64,
        );
        let good = fixture.source("good");
        let published = publish_import(&dir, "local/xcode:16", &good, at(1)).unwrap();
        let before = entries(&dir);

        let mut refused = vec![];
        let missing = fixture.source("missing");
        fs::remove_file(missing.join(NVRAM_FILE)).unwrap();
        refused.push(("local/xcode:16", missing));
        let empty = fixture.source("empty");
        File::create(empty.join(DISK_FILE)).unwrap();
        refused.push(("local/xcode:16", empty));
        let directory = fixture.source("directory");
        fs::remove_file(directory.join(NVRAM_FILE)).unwrap();
        fs::create_dir(directory.join(NVRAM_FILE)).unwrap();
        refused.push(("local/xcode:16", directory));
        #[cfg(unix)]
        {
            let linked = fixture.source("linked");
            fs::remove_file(linked.join(DISK_FILE)).unwrap();
            symlink(good.join(DISK_FILE), linked.join(DISK_FILE)).unwrap();
            refused.push(("local/xcode:16", linked));
        }
        for (name, metadata) in [
            (
                "unknown",
                &br#"{"hardware_model":"AQ==","os":"darwin"}"#[..],
            ),
            ("unnamed", br#"{"hardware_model":""}"#),
            ("undecodable", br#"{"hardware_model":"not base64!"}"#),
            ("malformed", b"{"),
        ] {
            let source = fixture.source(name);
            fs::write(source.join(METADATA_FILE), metadata).unwrap();
            refused.push(("local/xcode:16", source));
        }
        let oversized = fixture.source("oversized");
        let mut padded = br#"{"hardware_model":"AQ==""#.to_vec();
        padded.extend(vec![b' '; METADATA_LIMIT]);
        padded.push(b'}');
        fs::write(oversized.join(METADATA_FILE), padded).unwrap();
        refused.push(("local/xcode:16", oversized));
        refused.push(("ghcr.io/example/macos:latest", good.clone()));
        refused.push((
            "local/xcode@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            good.clone(),
        ));
        refused.push(("local/Xcode", good.clone()));
        refused.push(("local/xcode:16", fixture.0.join("absent")));

        for (seconds, (image, source)) in (2..).zip(refused) {
            assert!(
                publish_import(&dir, image, &source, at(seconds)).is_err(),
                "{image} from {} was published",
                source.display()
            );
            assert_eq!(
                images::current_version(&dir).unwrap().unwrap().dir,
                published.dir
            );
            assert_eq!(entries(&dir), before);
        }

        // A failure while staging leaves the same.
        assert!(
            images::publish(
                &dir,
                &"f".repeat(64),
                "failing",
                "local/xcode:16",
                &mut |staging| {
                    fs::write(staging.join(DISK_FILE), b"partial")?;
                    bail!("the copy failed")
                }
            )
            .is_err()
        );
        assert_eq!(
            images::current_version(&dir).unwrap().unwrap().dir,
            published.dir
        );
        assert_eq!(entries(&dir), before);
    }

    // [spec:ars:req:images.local.import/test]
    #[test]
    fn only_crabapple_hosts_import() {
        let fixture = Fixture::new();
        let source = fixture.source("vm");
        let error = import(&fixture.config(), "local/xcode:16", &source).unwrap_err();
        assert!(format!("{error:#}").contains("crabapple"), "{error:#}");
        assert!(!fixture.0.join("state").exists());
        assert!(import(&fixture.config(), "docker.io/local/xcode", &source).is_err());
    }
}
