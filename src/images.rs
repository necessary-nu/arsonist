//! Turning the kernel image and the pools' images into what Firecracker
//! boots, once per digest. Each lives in a directory named by its digest,
//! and an atomically replaced `current` symlink says which one slots boot.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::cmd::Cmd;
use crate::config::Config;
use crate::layers;
use crate::registry::{Client, Credentials, Platform, Reference, Resolved};
use crate::{error, info};

/// The current version and the one before it.
const VERSIONS_KEPT: usize = 2;
const META: &str = "image.json";
pub mod macos;
pub mod windows;
pub const KERNEL_FILE: &str = "vmlinux";
pub const ROOTFS_FILE: &str = "rootfs.erofs";
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

// [spec:ars:def:images.versions.directory+1]
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// `registry/repository@sha256:…`
    pub image: String,
    /// The image config's `Env`, which Docker would have set.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<macos::Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<windows::Metadata>,
}

#[derive(Debug, Clone)]
pub struct Version {
    pub dir: PathBuf,
    pub meta: Meta,
}

pub fn kernel_dir(config: &Config) -> PathBuf {
    config.state_dir.join("kernel")
}

/// One directory per configured ref, tag included, digest left out.
// [spec:ars:def:images.versions.directory+1]
pub fn image_dir(config: &Config, image: &str) -> PathBuf {
    let without_digest = image.split('@').next().unwrap_or(image);
    let name: String = without_digest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    config.state_dir.join("images").join(name)
}

fn read_current(dir: &Path) -> Result<Option<PathBuf>> {
    #[cfg(unix)]
    {
        match fs::read_link(dir.join("current")) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}/current", dir.display())),
        }
    }
    #[cfg(windows)]
    {
        let pointer = dir.join("current");
        match fs::read_to_string(&pointer) {
            Ok(name) => {
                let name = name.trim();
                Ok((!name.is_empty()).then(|| PathBuf::from(name)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}", pointer.display())),
        }
    }
}

pub fn current_version(dir: &Path) -> Result<Option<Version>> {
    let Some(target) = read_current(dir)? else {
        return Ok(None);
    };
    let version_dir = dir.join(target);
    let meta_path = version_dir.join(META);
    let meta = serde_json::from_slice(
        &fs::read(&meta_path).with_context(|| format!("{}", meta_path.display()))?,
    )
    .with_context(|| format!("{}", meta_path.display()))?;
    Ok(Some(Version {
        dir: version_dir,
        meta,
    }))
}

pub(crate) fn set_current(dir: &Path, name: &str) -> Result<()> {
    let next = dir.join("current.next");
    let _ = fs::remove_file(&next);
    #[cfg(unix)]
    std::os::unix::fs::symlink(name, &next)?;
    #[cfg(windows)]
    fs::write(&next, name)?;
    fs::rename(&next, dir.join("current"))?;
    Ok(())
}

/// A running VM boots from hard links (Linux) or clones (macOS/Windows) of
/// its version's files, so removing that version does not pull the disk out
/// from under it.
// [spec:ars:req:images.versions.retention]
fn prune(dir: &Path) -> Result<()> {
    let current =
        read_current(dir)?.with_context(|| format!("{}/current missing", dir.display()))?;
    let mut versions: Vec<(SystemTime, String)> = vec![];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".partial") {
            windows::destroy_container_layers(&entry.path());
            fs::remove_dir_all(entry.path())?;
            continue;
        }
        versions.push((entry.metadata()?.modified()?, name));
    }
    versions.sort_by_key(|v| std::cmp::Reverse(v.0));
    let mut keep = vec![current.to_string_lossy().into_owned()];
    for (_, name) in &versions {
        if keep.len() >= VERSIONS_KEPT {
            break;
        }
        if !keep.contains(name) {
            keep.push(name.clone());
        }
    }
    for (_, name) in versions {
        if !keep.contains(&name) {
            let old = dir.join(&name);
            info!("removing {}", old.display());
            windows::destroy_container_layers(&old);
            fs::remove_dir_all(old)?;
        }
    }
    Ok(())
}

type Build<'a> = &'a mut dyn FnMut(&mut Client, &Reference, &Resolved, &Path) -> Result<Meta>;

/// Point `dir/current` at the conversion of the digest `image` resolves to,
/// converting it first if it is new. Returns whether `current` moved.
// [spec:ars:req:images.versions]
fn update(client: &mut Client, dir: &Path, image: &str, build: Build) -> Result<bool> {
    let reference = Reference::parse(image)?;
    let resolved = client.resolve(&reference)?;
    let hex = &resolved.digest["sha256:".len()..];
    let version_dir = dir.join(hex);
    if let Some(current) = current_version(dir)?
        && current.dir == version_dir
    {
        return Ok(false);
    }

    fs::create_dir_all(dir)?;
    if !version_dir.join(META).exists() {
        if version_dir.exists() {
            windows::destroy_container_layers(&version_dir);
            let _ = fs::remove_dir_all(&version_dir);
        }
        let partial = dir.join(format!("{hex}.partial"));
        windows::destroy_container_layers(&partial);
        let _ = fs::remove_dir_all(&partial);
        fs::create_dir_all(&partial)?;
        let pinned = reference.pinned(&resolved.digest);
        info!("converting {pinned}");
        let started = Instant::now();
        let meta = build(client, &reference, &resolved, &partial)?;
        fs::rename(&partial, &version_dir)?;
        #[cfg(windows)]
        if let Some(win_meta) = &meta.windows
            && !win_meta.layers.is_empty()
        {
            windows::finalize_container_layers(&version_dir, win_meta)?;
        }
        fs::write(version_dir.join(META), serde_json::to_vec_pretty(&meta)?)?;
        info!("converted {pinned} in {}s", started.elapsed().as_secs());
    }
    set_current(dir, hex)?;
    info!("{}: current is now {}", dir.display(), resolved.digest);
    prune(dir)?;
    Ok(true)
}

/// Download every layer into `dir/blobs`, base layer first.
fn download_layers(
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
) -> Result<Vec<PathBuf>> {
    let blobs = dir.join("blobs");
    fs::create_dir_all(&blobs)?;
    let total: u64 = resolved.manifest.layers.iter().map(|l| l.size).sum();
    info!(
        "downloading {} layers, {} MiB",
        resolved.manifest.layers.len(),
        total >> 20
    );
    let mut paths = vec![];
    for (i, layer) in resolved.manifest.layers.iter().enumerate() {
        let path = blobs.join(i.to_string());
        client.blob_to_file(r, layer, &path)?;
        paths.push(path);
    }
    Ok(paths)
}

// [spec:ars:sem:images.versions.environment]
pub fn parse_env(entries: &[String]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// [spec:ars:req:images.versions.kernel]
fn build_kernel(
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
) -> Result<Meta> {
    let blobs = download_layers(client, r, resolved, dir)?;
    let plan = layers::plan(&blobs)?;
    let dest = dir.join(KERNEL_FILE);
    let mut out = BufWriter::new(File::create(&dest)?);
    if !layers::extract(&blobs, &plan, KERNEL_FILE, &mut out)? {
        bail!("{r} has no /{KERNEL_FILE}");
    }
    out.flush()?;
    drop(out);
    fs::remove_dir_all(dir.join("blobs"))?;
    let mut magic = [0u8; 4];
    std::io::Read::read_exact(&mut File::open(&dest)?, &mut magic)?;
    if magic != *b"\x7fELF" {
        bail!("{r}: /{KERNEL_FILE} is not an uncompressed ELF kernel");
    }
    #[cfg(unix)]
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    Ok(Meta {
        image: r.pinned(&resolved.digest),
        ..Default::default()
    })
}

/// Stream the flattened layers through `mkfs.erofs --tar`.
pub fn make_erofs(
    blobs: &[PathBuf],
    plan: &layers::Plan,
    dest: &Path,
    compression: &str,
) -> Result<()> {
    let mut cmd = Command::new("mkfs.erofs");
    cmd.arg("--tar=f").arg("--quiet");
    if compression != "none" {
        cmd.arg(format!("-z{compression}"));
    }
    cmd.arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .context("could not run mkfs.erofs (erofs-utils)")?;
    let stdin = child.stdin.take().expect("stdin is piped");
    let written = layers::write_tar(blobs, plan, BufWriter::with_capacity(1 << 20, stdin));
    let status = child.wait()?;
    if !status.success() {
        bail!("mkfs.erofs exited with {status}");
    }
    written?;
    Ok(())
}

// [spec:ars:req:images.versions.rootfs+1]
fn build_image(
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
    compression: &str,
) -> Result<Meta> {
    let image_config = client.image_config(r, &resolved.manifest)?;
    client
        .platform
        .check(&image_config)
        .with_context(|| format!("checking {r}"))?;
    let env = parse_env(image_config.config.env.as_deref().unwrap_or_default());

    let blobs = download_layers(client, r, resolved, dir)?;
    let plan = layers::plan(&blobs)?;

    let rootfs = dir.join(ROOTFS_FILE);
    make_erofs(&blobs, &plan, &rootfs, compression)?;
    fs::remove_dir_all(dir.join("blobs"))?;
    Cmd::new("fsck.erofs")
        .arg(&rootfs)
        .run()
        .context("checking the new root filesystem")?;
    #[cfg(unix)]
    fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o644))?;
    info!(
        "{}: {} paths, {} MiB",
        r,
        plan.path_count(),
        fs::metadata(&rootfs)?.len() >> 20
    );
    Ok(Meta {
        image: r.pinned(&resolved.digest),
        env,
        entrypoint: image_config.config.entrypoint.unwrap_or_default(),
        cmd: image_config.config.cmd.unwrap_or_default(),
        user: image_config.config.user.filter(|s| !s.is_empty()),
        working_dir: image_config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: None,
    })
}

fn backend_platform(backend: crate::backend::Backend) -> Platform {
    match backend {
        crate::backend::Backend::Firecracker => Platform::LinuxAmd64,
        crate::backend::Backend::Crabapple => Platform::MacosArm64,
        crate::backend::Backend::WindowsContainer
        | crate::backend::Backend::WindowsHyperv
        | crate::backend::Backend::WindowsKvm => Platform::WindowsAmd64,
    }
}

fn acquire_images_lock(config: &Config) -> Result<File> {
    config.backend.check_host()?;
    fs::create_dir_all(&config.state_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o711))?;
    let lock = File::create(config.state_dir.join("images.lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// Pull and convert one image (plus the Firecracker kernel on Linux if not yet
/// converted), for standalone on-demand sandboxes outside `[pools.*]`.
// [spec:ars:req:images.versions]
pub fn pull_one(config: &Config, image: &str) -> Result<bool> {
    let _lock = acquire_images_lock(config)?;
    let platform = backend_platform(config.backend);
    let mut client = Client::new(Credentials::load(&config.images.auth_file)?, platform);
    if platform == Platform::LinuxAmd64 && current_version(&kernel_dir(config))?.is_none() {
        update(
            &mut client,
            &kernel_dir(config),
            &config.kernel.image,
            &mut build_kernel,
        )?;
    }
    let compression = &config.images.compression;
    let backend = config.backend;
    let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| match backend {
        crate::backend::Backend::Firecracker => build_image(c, r, res, d, compression),
        crate::backend::Backend::Crabapple => macos::build(c, r, res, d),
        crate::backend::Backend::WindowsContainer => windows::build_container(c, r, res, d),
        crate::backend::Backend::WindowsHyperv => windows::build_vm(c, r, res, d),
        crate::backend::Backend::WindowsKvm => windows::build_kvm(c, r, res, d),
    };
    let moved = update(&mut client, &image_dir(config, image), image, &mut build)?;
    if !moved {
        info!("{image}: up to date");
    }
    Ok(moved)
}

/// All locally converted images under `<state_dir>/images/`.
pub fn list_installed(config: &Config) -> Result<Vec<(String, Meta)>> {
    let root = config.state_dir.join("images");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e).with_context(|| format!("{}", root.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(version) = current_version(&entry.path())? {
            out.push((
                entry.file_name().to_string_lossy().into_owned(),
                version.meta,
            ));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Bring the kernel and every pool's image up to date. A failure on one
/// leaves the others to be tried, and the whole run fails at the end.
// [spec:ars:req:images.versions.refresh]
pub fn update_all(config: &Config) -> Result<()> {
    let _lock = acquire_images_lock(config)?;
    let platform = backend_platform(config.backend);
    let mut client = Client::new(Credentials::load(&config.images.auth_file)?, platform);
    let compression = &config.images.compression;
    let mut failures = vec![];

    if platform == Platform::LinuxAmd64 {
        match update(
            &mut client,
            &kernel_dir(config),
            &config.kernel.image,
            &mut build_kernel,
        ) {
            Ok(false) => info!("{}: up to date", config.kernel.image),
            Ok(true) => {}
            Err(e) => {
                error!("{}: {e:#}", config.kernel.image);
                failures.push(config.kernel.image.clone());
            }
        }
    }
    if config.backend == crate::backend::Backend::WindowsKvm
        && let Some(uvm_image) = &config.windows_kvm.uvm_image
    {
        let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| {
            windows::build_kvm(c, r, res, d)
        };
        match update(
            &mut client,
            &image_dir(config, uvm_image),
            uvm_image,
            &mut build,
        ) {
            Ok(false) => info!("{uvm_image}: up to date"),
            Ok(true) => {}
            Err(e) => {
                error!("{uvm_image}: {e:#}");
                failures.push(uvm_image.clone());
            }
        }
    }
    for image in config.pool_images() {
        let backend = config.backend;
        let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| match backend {
            crate::backend::Backend::Firecracker => build_image(c, r, res, d, compression),
            crate::backend::Backend::Crabapple => macos::build(c, r, res, d),
            crate::backend::Backend::WindowsContainer => windows::build_container(c, r, res, d),
            crate::backend::Backend::WindowsHyperv | crate::backend::Backend::WindowsKvm => {
                windows::build_vm(c, r, res, d)
            }
        };
        match update(&mut client, &image_dir(config, image), image, &mut build) {
            Ok(false) => info!("{image}: up to date"),
            Ok(true) => {}
            Err(e) => {
                error!("{image}: {e:#}");
                failures.push(image.to_string());
            }
        }
    }
    if !failures.is_empty() {
        bail!("could not update {}", failures.join(", "));
    }
    Ok(())
}

/// `arsonist image export`: the flattened image as a tar, for looking at
/// what a guest would get.
// [spec:ars:sem:images.versions.export]
pub fn export(auth_file: &Path, image: &str, platform: Platform, out: impl Write) -> Result<()> {
    let r = Reference::parse(image)?;
    let mut client = Client::new(Credentials::load(auth_file)?, platform);
    let resolved = client.resolve(&r)?;
    platform.check(&client.image_config(&r, &resolved.manifest)?)?;
    info!("{}", r.pinned(&resolved.digest));
    let dir = std::env::temp_dir().join(format!("arsonist-export-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let result = (|| {
        let blobs = download_layers(&mut client, &r, &resolved, &dir)?;
        let plan = layers::plan(&blobs)?;
        layers::write_tar(&blobs, &plan, out)
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:sem:images.versions.environment/test]
    #[test]
    fn image_env_is_split_at_the_first_equals() {
        let env = parse_env(&[
            "PATH=/a:/b".into(),
            "EMPTY=".into(),
            "WITH_EQ=a=b".into(),
            "BROKEN".into(),
            "=x".into(),
        ]);
        assert_eq!(
            env,
            [
                ("PATH".into(), "/a:/b".into()),
                ("EMPTY".into(), "".into()),
                ("WITH_EQ".into(), "a=b".into())
            ]
        );
    }

    // [spec:ars:def:images.versions.directory+1/test]
    #[test]
    fn each_configured_ref_gets_its_own_directory() {
        let config = Config::parse(
            "[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n",
            Path::new("c.toml"),
            2,
        )
        .unwrap();
        assert_eq!(
            image_dir(
                &config,
                "ghcr.io/divvun/divvun-actions:ubuntu-latest@sha256:00"
            ),
            config
                .state_dir
                .join("images")
                .join("ghcr.io_divvun_divvun-actions_ubuntu-latest")
        );
        assert_ne!(
            image_dir(&config, "ghcr.io/divvun/divvun-actions:alpine-latest"),
            image_dir(&config, "ghcr.io/divvun/divvun-actions:ubuntu-latest")
        );
        let parsed: Meta = serde_json::from_str(
            r#"{"image":"x@sha256:1","entrypoint":["/bin/app"],"cmd":["--once"],"user":"node","working_dir":"/work"}"#,
        )
        .unwrap();
        assert_eq!(parsed.entrypoint, ["/bin/app"]);
        assert_eq!(parsed.cmd, ["--once"]);
        assert_eq!(parsed.user.as_deref(), Some("node"));
        assert_eq!(parsed.working_dir.as_deref(), Some("/work"));
    }

    #[test]
    fn backend_platform_and_list_installed_work() {
        assert_eq!(
            backend_platform(crate::backend::Backend::Firecracker),
            Platform::LinuxAmd64
        );
        assert_eq!(
            backend_platform(crate::backend::Backend::Crabapple),
            Platform::MacosArm64
        );
        assert_eq!(
            backend_platform(crate::backend::Backend::WindowsContainer),
            Platform::WindowsAmd64
        );
        assert_eq!(
            backend_platform(crate::backend::Backend::WindowsHyperv),
            Platform::WindowsAmd64
        );
        let dir = std::env::temp_dir().join(format!("arsonist-img-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let config = Config::parse(
            &format!(
                "state_dir = '{}'\n[pools.a]\nimage = \"x\"\ncount = 0\nmemory = \"1G\"\n",
                dir.display()
            ),
            Path::new("config.toml"),
            8,
        )
        .unwrap();
        assert!(list_installed(&config).unwrap().is_empty());
        let img = image_dir(&config, "ghcr.io/example/agent:latest");
        let ver = img.join("abc123");
        fs::create_dir_all(&ver).unwrap();
        let meta = Meta {
            image: "ghcr.io/example/agent@sha256:abc123".into(),
            ..Default::default()
        };
        fs::write(ver.join(META), serde_json::to_vec(&meta).unwrap()).unwrap();
        set_current(&img, "abc123").unwrap();
        let found = list_installed(&config).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.image, "ghcr.io/example/agent@sha256:abc123");
        fs::remove_dir_all(dir).unwrap();
    }
}
