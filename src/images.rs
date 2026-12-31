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

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::cmd::Cmd;
use crate::config::Config;
use crate::layers;
use crate::registry::{Client, Credentials, Platform, Reference, Resolved};
use crate::{error, info};

/// The current version and the one before it.
const VERSIONS_KEPT: usize = 2;
pub(crate) const META: &str = "image.json";
pub mod macos;
pub mod tools;
pub mod windows;
pub use macos::import;
pub const KERNEL_FILE: &str = "vmlinux";
pub const KERNEL_FILE_ARM64: &str = "Image";
pub const ROOTFS_FILE: &str = "rootfs.erofs";

// [spec:ars:req:macos-linux.kernel.arm64]
pub fn kernel_file_for(platform: Platform) -> &'static str {
    match platform {
        Platform::LinuxArm64 => KERNEL_FILE_ARM64,
        _ => KERNEL_FILE,
    }
}

// [spec:ars:def:images.versions.directory+3]
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// `registry/repository@sha256:…`
    pub image: String,
    /// The complete canonical reference the generation was published for.
    /// `image` pins the manifest converted, which is not the digest a
    /// reference pinning an index names. Absent from generations published
    /// before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Target OCI platform (`os/arch`) this generation was built for. Absent
    /// from legacy generations published before multi-platform keying.
    // [spec:ars:req:macos-linux.images.store-keying]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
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
    /// Set on a generation `images import` published, which has no registry
    /// digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<Local>,
}

// [spec:ars:def:images.local.version]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Local {
    /// The directory the generation's files were imported from.
    pub source: PathBuf,
    /// Seconds since the Unix epoch.
    pub imported_at: u64,
}

#[derive(Debug, Clone)]
pub struct Version {
    pub dir: PathBuf,
    pub meta: Meta,
}

pub const LOCAL_PREFIX: &str = "local/";

// [spec:ars:sem:images.local.reference]
pub fn is_local(image: &str) -> bool {
    image.starts_with(LOCAL_PREFIX)
}

/// Refuse anything but `local/NAME[:TAG]`, whose name and tag follow the
/// registry reference syntax.
// [spec:ars:sem:images.local.reference]
pub fn check_local(image: &str) -> Result<()> {
    ensure!(
        is_local(image),
        "{image} is not a local image; local images are named {LOCAL_PREFIX}NAME[:TAG]"
    );
    let reference = Reference::parse(image)?;
    ensure!(
        reference.digest.is_none(),
        "{image}: a local image has no digest"
    );
    Ok(())
}

// [spec:ars:req:macos-linux.images.store-keying]
pub fn kernel_dir(config: &Config, platform: Platform) -> PathBuf {
    match platform {
        Platform::LinuxArm64 => config.state_dir.join("kernel-arm64"),
        _ => config.state_dir.join("kernel"),
    }
}

/// A registry image with its registry and repository spelled out, `latest`
/// when it names neither tag nor digest, and its digest kept; a local image
/// as written.
// [spec:ars:def:images.versions.directory+3]
pub fn canonical_reference(image: &str) -> Result<String> {
    if is_local(image) {
        check_local(image)?;
        return Ok(image.to_string());
    }
    let mut reference = Reference::parse(image)?;
    if reference.tag.is_none() && reference.digest.is_none() {
        reference.tag = Some("latest".into());
    }
    Ok(reference.to_string())
}

/// The directories named before keys were hashed never contain it, so a
/// name without it is a directory no current reference can select.
const KEY_SEPARATOR: char = '+';

/// How a host spells a reference's key: a readable hint of at most `hint`
/// characters, then the first `hash` hex digits of the SHA-256 of the
/// complete canonical reference.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyForm {
    pub(crate) hint: usize,
    pub(crate) hash: usize,
}

pub(crate) const READABLE_KEY: KeyForm = KeyForm { hint: 48, hash: 64 };

/// HCS opens a container layer's utility VM disks by paths beneath the
/// image directory, which must fit in `MAX_PATH`, so a Windows key gives up
/// the hint and keeps 128 bits of the hash, still far from colliding.
// [spec:ars:req:arrowslit.images.windows-paths]
pub(crate) const WINDOWS_KEY: KeyForm = KeyForm { hint: 0, hash: 32 };

/// This host's form. No reference selects a directory named in another.
const KEY: KeyForm = if cfg!(windows) {
    WINDOWS_KEY
} else {
    READABLE_KEY
};

impl KeyForm {
    /// An invalid reference is hashed as written: every canonical reference
    /// is valid, so it cannot collide with one, and nothing is converted for
    /// it.
    // [spec:ars:def:images.versions.directory+3]
    // [spec:ars:req:images.versions.identity]
    // [spec:ars:req:macos-linux.images.store-keying]
    pub(crate) fn key(self, image: &str, platform: Platform) -> String {
        let canonical = canonical_reference(image).unwrap_or_else(|_| image.to_string());
        let hint: String = canonical
            .split('@')
            .next()
            .unwrap_or_default()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(self.hint)
            .collect();
        // Keep legacy single-platform keys identical while ensuring linux/arm64
        // never collides with linux/amd64 or darwin/arm64 in a shared store.
        let hash_input = match platform {
            Platform::LinuxArm64 => format!("{canonical}#{}", platform.as_str()),
            _ => canonical,
        };
        let hash = crate::registry::sha256_hex(hash_input.as_bytes());
        format!("{hint}{KEY_SEPARATOR}{}", &hash[..self.hash])
    }

    fn matches(self, name: &str) -> bool {
        name.rsplit_once(KEY_SEPARATOR).is_some_and(|(hint, hash)| {
            hint.len() <= self.hint
                && hint
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
                && hash.len() == self.hash
                && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }
}

// [spec:ars:def:images.versions.directory+3]
// [spec:ars:req:images.versions.identity]
// [spec:ars:req:stack.images]
// [spec:ars:req:macos-linux.images.store-keying]
pub(crate) fn ref_key(image: &str, platform: Platform) -> String {
    KEY.key(image, platform)
}

fn is_ref_key(name: &str) -> bool {
    KEY.matches(name)
}

/// One directory per complete canonical reference and target platform.
// [spec:ars:def:images.versions.directory+3]
// [spec:ars:req:images.versions.identity]
// [spec:ars:req:macos-linux.images.store-keying]
pub fn image_dir(config: &Config, image: &str, platform: Platform) -> PathBuf {
    config
        .state_dir
        .join("images")
        .join(ref_key(image, platform))
}

/// Verify that `meta` was built for `expected` (inferring the legacy
/// single-platform target when `meta.platform` is absent).
// [spec:ars:req:macos-linux.images.store-keying]
pub fn verify_platform(meta: &Meta, expected: Platform) -> Result<()> {
    match meta.platform {
        Some(recorded) => ensure!(
            recorded == expected,
            "generation {} was built for {recorded}, not {expected}",
            meta.image
        ),
        None => {
            let inferred = if meta.macos.is_some() {
                Platform::MacosArm64
            } else if meta.windows.is_some() {
                Platform::WindowsAmd64
            } else {
                Platform::LinuxAmd64
            };
            ensure!(
                inferred == expected,
                "legacy generation {} without recorded platform cannot be loaded for {expected}",
                meta.image
            );
        }
    }
    Ok(())
}

/// Refuse a generation unless its record is a conversion of `image`: the
/// same registry and repository, the digest `image` pins, and, once
/// recorded, the same complete reference.
// [spec:ars:req:images.versions.identity]
pub fn verify(meta: &Meta, image: &str) -> Result<()> {
    let canonical = canonical_reference(image)?;
    let mismatch = || {
        format!(
            "the generation recorded as {} is not a conversion of {canonical}",
            meta.image
        )
    };
    if let Some(recorded) = &meta.reference {
        ensure!(
            *recorded == canonical,
            "{}: it was published for {recorded}",
            mismatch()
        );
    }
    if is_local(&canonical) {
        let generation = meta
            .image
            .strip_prefix(canonical.as_str())
            .and_then(|rest| rest.strip_prefix("@import:"));
        ensure!(
            meta.local.is_some() && generation.is_some_and(|g| !g.is_empty()),
            "{}",
            mismatch()
        );
        return Ok(());
    }
    let reference = Reference::parse(&canonical)?;
    let (name, digest) = meta
        .image
        .split_once('@')
        .unwrap_or((meta.image.as_str(), ""));
    ensure!(
        meta.local.is_none() && name == reference.name(),
        "{}",
        mismatch()
    );
    if let Some(pinned) = &reference.digest {
        // A pinned index selects a manifest with another digest: only the
        // recorded reference, compared above, can vouch for that selection.
        ensure!(
            digest == pinned || meta.reference.is_some(),
            "{}",
            mismatch()
        );
    }
    Ok(())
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

/// The generation `dir/current` selects. In a directory named for a
/// reference, it must have been published for that reference.
// [spec:ars:req:images.versions.identity]
pub fn current_version(dir: &Path) -> Result<Option<Version>> {
    let Some(target) = read_current(dir)? else {
        return Ok(None);
    };
    let version_dir = dir.join(target);
    let meta_path = version_dir.join(META);
    let meta: Meta = serde_json::from_slice(
        &fs::read(&meta_path).with_context(|| format!("{}", meta_path.display()))?,
    )
    .with_context(|| format!("{}", meta_path.display()))?;
    if let Some(key) = dir
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_ref_key(name))
    {
        let reference = meta
            .reference
            .as_deref()
            .with_context(|| format!("{} records no reference", meta_path.display()))?;
        let expected_key = ref_key(reference, meta.platform.unwrap_or(Platform::LinuxAmd64));
        ensure!(
            expected_key == key,
            "{} was published for {reference}, which this directory is not named for",
            meta_path.display()
        );
        verify(&meta, reference).with_context(|| format!("{}", meta_path.display()))?;
    }
    Ok(Some(Version {
        dir: version_dir,
        meta,
    }))
}

/// The current generation of `image` for `platform`, refused unless it is a
/// conversion of that exact reference and target platform.
// [spec:ars:req:images.versions.identity]
// [spec:ars:req:macos-linux.images.store-keying]
pub fn current_image(config: &Config, image: &str, platform: Platform) -> Result<Option<Version>> {
    canonical_reference(image)?;
    let Some(version) = current_version(&image_dir(config, image, platform))? else {
        return Ok(None);
    };
    verify(&version.meta, image).with_context(|| format!("{}", version.dir.display()))?;
    verify_platform(&version.meta, platform)
        .with_context(|| format!("{}", version.dir.display()))?;
    Ok(Some(version))
}

/// Look up a specific generation `hex` of a locally published image `local_ref`
/// for `platform`, verifying its identity and platform match.
// [spec:ars:req:stack.images.local]
pub fn local_image_generation(
    config: &Config,
    local_ref: &str,
    hex: &str,
    platform: Platform,
) -> Result<Option<Version>> {
    check_local(local_ref)?;
    let dir = image_dir(config, local_ref, platform).join(hex);
    let meta_path = dir.join(META);
    let bytes = match fs::read(&meta_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", meta_path.display())),
    };
    let meta: Meta =
        serde_json::from_slice(&bytes).with_context(|| format!("{}", meta_path.display()))?;
    verify(&meta, local_ref).with_context(|| format!("{}", meta_path.display()))?;
    verify_platform(&meta, platform).with_context(|| format!("{}", meta_path.display()))?;
    let expected = format!("{local_ref}@import:{hex}");
    ensure!(
        meta.image == expected,
        "{} records {}, not {expected}",
        meta_path.display(),
        meta.image
    );
    Ok(Some(Version { dir, meta }))
}

/// The current kernel for `platform`, refused unless it is a conversion of the
/// configured kernel image and platform.
// [spec:ars:req:images.versions.identity]
// [spec:ars:req:macos-linux.images.store-keying]
pub fn current_kernel(config: &Config, platform: Platform) -> Result<Option<Version>> {
    let Some(version) = current_version(&kernel_dir(config, platform))? else {
        return Ok(None);
    };
    verify(&version.meta, &config.kernel.image)
        .with_context(|| format!("{}", version.dir.display()))?;
    verify_platform(&version.meta, platform)
        .with_context(|| format!("{}", version.dir.display()))?;
    Ok(Some(version))
}

fn read_meta(version_dir: &Path) -> Option<Meta> {
    serde_json::from_slice(&fs::read(version_dir.join(META)).ok()?).ok()
}

/// Replaces `image.json` whole, so a reader never sees half a record.
fn write_meta(version_dir: &Path, meta: &Meta) -> Result<()> {
    let next = version_dir.join(format!("{META}.next"));
    fs::write(&next, serde_json::to_vec_pretty(meta)?)?;
    fs::rename(&next, version_dir.join(META))?;
    Ok(())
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
// [spec:ars:req:images.local.registry]
fn update(client: &mut Client, dir: &Path, image: &str, build: Build) -> Result<bool> {
    ensure!(
        !is_local(image),
        "{image} is a local image, published by `arsonist images import`, not pulled"
    );
    let canonical = canonical_reference(image)?;
    let reference = Reference::parse(image)?;
    let resolved = client.resolve(&reference)?;
    let hex = &resolved.digest["sha256:".len()..];
    let pinned = reference.pinned(&resolved.digest);
    publish(dir, hex, &pinned, &canonical, &mut |partial| {
        build(client, &reference, &resolved, partial)
    })
}

/// Make `dir/name` the current generation of `reference`, building it in a
/// staging directory first unless it is already complete. A failed build
/// leaves `current` alone and removes its staging directory. Returns whether
/// `current` moved.
// [spec:ars:req:images.versions]
// [spec:ars:req:images.versions.identity]
pub(crate) fn publish(
    dir: &Path,
    name: &str,
    pinned: &str,
    reference: &str,
    build: &mut dyn FnMut(&Path) -> Result<Meta>,
) -> Result<bool> {
    let converted = complete(dir, name, pinned, reference, build)?;
    let version_dir = dir.join(name);
    if !converted && read_current(dir)?.is_some_and(|current| dir.join(current) == version_dir) {
        return Ok(false);
    }
    set_current(dir, name)?;
    info!("{}: current is now {pinned}", dir.display());
    prune(dir)?;
    Ok(true)
}

/// Make `dir/name` a complete generation of `pinned` recorded for
/// `reference`, building it in a staging directory first unless it already
/// is one. Until `image.json` is written, the directory is not complete. A
/// failed build removes its staging directory. Returns whether it built.
// [spec:ars:req:images.versions]
// [spec:ars:req:images.versions.identity]
// [spec:ars:req:stack.images]
pub(crate) fn complete(
    dir: &Path,
    name: &str,
    pinned: &str,
    reference: &str,
    build: &mut dyn FnMut(&Path) -> Result<Meta>,
) -> Result<bool> {
    let version_dir = dir.join(name);
    // A complete generation pinned to the same manifest is its conversion
    // whichever reference selected it, so it is recorded for this one rather
    // than converted again. Any other record is rebuilt, never selected.
    if let Some(mut meta) = read_meta(&version_dir).filter(|meta| meta.image == pinned) {
        if meta.reference.as_deref() != Some(reference) {
            meta.reference = Some(reference.to_string());
            write_meta(&version_dir, &meta)?;
        }
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    if version_dir.exists() {
        windows::destroy_container_layers(&version_dir);
        let _ = fs::remove_dir_all(&version_dir);
    }
    let partial = dir.join(format!("{name}.partial"));
    windows::destroy_container_layers(&partial);
    let _ = fs::remove_dir_all(&partial);
    fs::create_dir_all(&partial)?;
    info!("converting {pinned}");
    let started = Instant::now();
    let mut meta = match build(&partial) {
        Ok(meta) => meta,
        Err(e) => {
            windows::destroy_container_layers(&partial);
            let _ = fs::remove_dir_all(&partial);
            return Err(e);
        }
    };
    fs::rename(&partial, &version_dir)?;
    #[cfg(windows)]
    if let Some(win_meta) = &meta.windows
        && !win_meta.layers.is_empty()
    {
        windows::finalize_container_layers(&version_dir, win_meta)?;
    }
    meta.reference = Some(reference.to_string());
    write_meta(&version_dir, &meta)?;
    info!("converted {pinned} in {}s", started.elapsed().as_secs());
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

// [spec:ars:req:images.versions.kernel+1]
// [spec:ars:req:macos-linux.images.store-keying]
pub(crate) fn build_kernel(
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
) -> Result<Meta> {
    let kernel_file = kernel_file_for(client.platform);
    let blobs = download_layers(client, r, resolved, dir)?;
    let plan = layers::plan(&blobs)?;
    let dest = dir.join(kernel_file);
    let mut out = BufWriter::new(File::create(&dest)?);
    if !layers::extract(&blobs, &plan, kernel_file, &mut out)? {
        bail!("{r} has no /{kernel_file}");
    }
    out.flush()?;
    drop(out);
    fs::remove_dir_all(dir.join("blobs"))?;
    check_kernel_magic(&dest, client.platform, r)?;
    #[cfg(unix)]
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    Ok(Meta {
        image: r.pinned(&resolved.digest),
        platform: Some(client.platform),
        ..Default::default()
    })
}

fn check_kernel_magic(path: &Path, platform: Platform, r: &Reference) -> Result<()> {
    let mut file = File::open(path)?;
    match platform {
        Platform::LinuxArm64 => {
            let mut header = [0u8; 64];
            std::io::Read::read_exact(&mut file, &mut header)
                .with_context(|| format!("{r}: /{KERNEL_FILE_ARM64} is truncated"))?;
            if &header[0x38..0x3c] != b"ARM\x64" {
                bail!("{r}: /{KERNEL_FILE_ARM64} is not an uncompressed arm64 Linux Image");
            }
        }
        _ => {
            let mut magic = [0u8; 4];
            std::io::Read::read_exact(&mut file, &mut magic)
                .with_context(|| format!("{r}: /{KERNEL_FILE} is truncated"))?;
            if magic != *b"\x7fELF" {
                bail!("{r}: /{KERNEL_FILE} is not an uncompressed ELF kernel");
            }
        }
    }
    Ok(())
}

/// Stream the flattened layers through `mkfs.erofs --tar`.
// [spec:ars:req:macos-linux.images.host-tools]
pub fn make_erofs(
    blobs: &[PathBuf],
    plan: &layers::Plan,
    dest: &Path,
    compression: &str,
    host_tools: &crate::config::Tools,
) -> Result<()> {
    let mkfs = tools::HostTool::MkfsErofs.resolve(host_tools)?;
    let mut cmd = Command::new(&mkfs);
    // Pin 4 KiB blocks so Apple silicon hosts (16 KiB page size) emit EROFS
    // images mountable by 4 KiB-page Linux guest kernels.
    cmd.arg("-b4096").arg("--tar=f").arg("--quiet");
    if compression != "none" {
        cmd.arg(format!("-z{compression}"));
    }
    cmd.arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("could not run {} (erofs-utils)", mkfs.display()))?;
    let stdin = child.stdin.take().expect("stdin is piped");
    let written = layers::write_tar(blobs, plan, BufWriter::with_capacity(1 << 20, stdin));
    let status = child.wait()?;
    if !status.success() {
        bail!("mkfs.erofs exited with {status}");
    }
    written?;
    Ok(())
}

// [spec:ars:req:images.versions.rootfs+2]
// [spec:ars:req:macos-linux.images.store-keying]
// [spec:ars:req:macos-linux.images.host-tools]
pub(crate) fn build_image(
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
    compression: &str,
    host_tools: &crate::config::Tools,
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
    make_erofs(&blobs, &plan, &rootfs, compression, host_tools)?;
    fs::remove_dir_all(dir.join("blobs"))?;
    let fsck = tools::HostTool::FsckErofs.resolve(host_tools)?;
    Cmd::new(&fsck)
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
        reference: None,
        platform: Some(client.platform),
        env,
        entrypoint: image_config.config.entrypoint.unwrap_or_default(),
        cmd: image_config.config.cmd.unwrap_or_default(),
        user: image_config.config.user.filter(|s| !s.is_empty()),
        working_dir: image_config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: None,
        local: None,
    })
}

fn build_for_platform(
    config: &Config,
    platform: Platform,
    client: &mut Client,
    r: &Reference,
    resolved: &Resolved,
    dir: &Path,
) -> Result<Meta> {
    match (config.backend, platform) {
        (_, Platform::LinuxAmd64 | Platform::LinuxArm64) => build_image(
            client,
            r,
            resolved,
            dir,
            &config.images.compression,
            &config.tools,
        ),
        (crate::backend::Backend::Crabapple, Platform::MacosArm64) => {
            macos::build(client, r, resolved, dir)
        }
        (crate::backend::Backend::WindowsContainer, Platform::WindowsAmd64) => {
            windows::build_container(client, r, resolved, dir)
        }
        (crate::backend::Backend::WindowsHyperv, Platform::WindowsAmd64) => {
            windows::build_vm(client, r, resolved, dir)
        }
        (crate::backend::Backend::WindowsKvm, Platform::WindowsAmd64) => {
            windows::build_kvm(client, r, resolved, dir)
        }
        _ => bail!(
            "backend {} does not support guest platform {platform}",
            config.backend.name()
        ),
    }
}

fn acquire_images_lock(config: &Config) -> Result<File> {
    config.backend.check_host()?;
    #[cfg(windows)]
    crate::windows::service::check_host_dirs(config)?;
    fs::create_dir_all(&config.state_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o711))?;
    let lock = File::create(config.state_dir.join("images.lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// Pull and convert one image for `platform` (plus the Linux kernel for that
/// platform if not yet converted), for standalone on-demand sandboxes outside
/// `[pools.*]`.
// [spec:ars:req:images.versions]
// [spec:ars:req:images.local.registry]
// [spec:ars:req:macos-linux.images.store-keying]
pub fn pull_one(config: &Config, image: &str, platform: Platform) -> Result<bool> {
    ensure!(
        !is_local(image),
        "{image} is a local image: publish it with `arsonist images import {image} <directory>`"
    );
    config.backend.check_guest_platform(platform)?;
    let _lock = acquire_images_lock(config)?;
    let mut client = Client::new(Credentials::load(&config.images.auth_file)?, platform);
    if platform.is_linux() && !matches!(current_kernel(config, platform), Ok(Some(_))) {
        update(
            &mut client,
            &kernel_dir(config, platform),
            &config.kernel.image,
            &mut build_kernel,
        )?;
    }
    let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| {
        build_for_platform(config, platform, c, r, res, d)
    };
    let moved = update(
        &mut client,
        &image_dir(config, image, platform),
        image,
        &mut build,
    )?;
    if !moved {
        info!("{image}: up to date");
    }
    Ok(moved)
}

/// Ensure the configured Linux kernel image is installed for `platform`,
/// pulling and converting it once if absent.
// [spec:ars:req:images.versions]
// [spec:ars:req:macos-linux.images.store-keying]
pub fn ensure_kernel(config: &Config, platform: Platform) -> Result<Version> {
    ensure!(
        platform.is_linux(),
        "{platform} does not use a Linux kernel"
    );
    if let Ok(Some(version)) = current_kernel(config, platform) {
        return Ok(version);
    }
    let _lock = acquire_images_lock(config)?;
    if let Ok(Some(version)) = current_kernel(config, platform) {
        return Ok(version);
    }
    let mut client = Client::new(Credentials::load(&config.images.auth_file)?, platform);
    update(
        &mut client,
        &kernel_dir(config, platform),
        &config.kernel.image,
        &mut build_kernel,
    )?;
    current_kernel(config, platform)?.with_context(|| {
        format!(
            "kernel {} was not installed for {platform}",
            config.kernel.image
        )
    })
}

/// All locally converted images under `<state_dir>/images/`, by directory
/// name. A directory whose name is not a reference key predates those keys:
/// nothing selects it, so it is not listed.
// [spec:ars:req:images.versions.identity]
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
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.file_type()?.is_dir() || !is_ref_key(&name) {
            continue;
        }
        if let Some(version) = current_version(&entry.path())? {
            out.push((name, version.meta));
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
    let mut failures = vec![];

    for linux_platform in config.linux_platforms() {
        let mut client = Client::new(Credentials::load(&config.images.auth_file)?, linux_platform);
        match update(
            &mut client,
            &kernel_dir(config, linux_platform),
            &config.kernel.image,
            &mut build_kernel,
        ) {
            Ok(false) => info!("{} ({linux_platform}): up to date", config.kernel.image),
            Ok(true) => {}
            Err(e) => {
                error!("{} ({linux_platform}): {e:#}", config.kernel.image);
                failures.push(config.kernel.image.clone());
            }
        }
    }
    if config.backend == crate::backend::Backend::WindowsKvm
        && let Some(uvm_image) = &config.windows_kvm.uvm_image
    {
        let mut client = Client::new(
            Credentials::load(&config.images.auth_file)?,
            Platform::WindowsAmd64,
        );
        let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| {
            windows::build_kvm(c, r, res, d)
        };
        match update(
            &mut client,
            &image_dir(config, uvm_image, Platform::WindowsAmd64),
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
    for (image, platform) in config.pool_image_platforms() {
        if is_local(image) {
            if let Err(e) = check_imported(config, image, platform) {
                error!("{image}: {e:#}");
                failures.push(image.to_string());
            }
            continue;
        }
        let mut client = Client::new(Credentials::load(&config.images.auth_file)?, platform);
        let mut build = |c: &mut Client, r: &Reference, res: &Resolved, d: &Path| {
            build_for_platform(config, platform, c, r, res, d)
        };
        match update(
            &mut client,
            &image_dir(config, image, platform),
            image,
            &mut build,
        ) {
            Ok(false) => info!("{image} ({platform}): up to date"),
            Ok(true) => {}
            Err(e) => {
                error!("{image} ({platform}): {e:#}");
                failures.push(image.to_string());
            }
        }
    }
    if !failures.is_empty() {
        bail!("could not update {}", failures.join(", "));
    }
    Ok(())
}

/// A local pool image has nothing to pull: it is up to date if something
/// has been imported.
// [spec:ars:req:images.local.registry]
fn check_imported(config: &Config, image: &str, platform: Platform) -> Result<()> {
    match current_image(config, image, platform)? {
        Some(version) => {
            info!("{}: up to date", describe(&version.meta));
            Ok(())
        }
        None => bail!("nothing imported yet: run `arsonist images import {image} <directory>`"),
    }
}

/// How `status` and `images import` name a generation: a pulled one by its
/// pinned reference, a local one by its name, source and import time.
// [spec:ars:req:images.local.status]
pub fn describe(meta: &Meta) -> String {
    let Some(local) = &meta.local else {
        return meta.image.clone();
    };
    let (name, generation) = meta
        .image
        .split_once("@import:")
        .unwrap_or((meta.image.as_str(), ""));
    format!(
        "{name} (local import {}, {} from {})",
        &generation[..generation.len().min(12)],
        utc(local.imported_at),
        local.source.display()
    )
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let minutes = unix % 86_400 / 60;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}

/// Publish a locally built OCI image for `platform` as a new generation of
/// `local/<name>` through the same staging, atomic `current` switch, and
/// retention policy as pulled images ([spec:ars:req:build.load]).
// [spec:ars:req:build.load]
pub fn publish_built_local(
    config: &Config,
    image_name: &str,
    platform: Platform,
    manifest_digest: &str,
    layer_blobs: &[PathBuf],
    mut meta: Meta,
) -> Result<Version> {
    let local_ref = if is_local(image_name) {
        image_name.to_owned()
    } else {
        format!("{LOCAL_PREFIX}{image_name}")
    };
    check_local(&local_ref)?;
    let hex = manifest_digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .with_context(|| format!("invalid built image digest {manifest_digest:?}"))?;
    let pinned = format!("{local_ref}@import:{hex}");
    meta.image = pinned.clone();
    meta.reference = Some(local_ref.clone());
    meta.platform = Some(platform);

    let _lock = acquire_images_lock(config)?;
    let dir = image_dir(config, &local_ref, platform);
    publish(&dir, hex, &pinned, &local_ref, &mut |partial| {
        if !layer_blobs.is_empty() && platform.is_linux() {
            let plan = layers::plan(layer_blobs)?;
            let rootfs = partial.join(ROOTFS_FILE);
            make_erofs(
                layer_blobs,
                &plan,
                &rootfs,
                &config.images.compression,
                &config.tools,
            )?;
            #[cfg(unix)]
            fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o644))?;
        }
        Ok(meta.clone())
    })?;
    current_version(&dir)?
        .with_context(|| format!("published {local_ref} but current version is missing"))
}

/// `arsonist image export`: the flattened image as a tar, for looking at
/// what a guest would get.
// [spec:ars:sem:images.versions.export]
// [spec:ars:req:images.local.registry]
pub fn export(auth_file: &Path, image: &str, platform: Platform, out: impl Write) -> Result<()> {
    ensure!(
        !is_local(image),
        "{image} is a local image, which is not in any registry"
    );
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

    const DA: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DB: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn config_in(state: &Path) -> Config {
        Config::parse(
            &format!(
                "state_dir = '{}'\n[pools.a]\nimage = \"x\"\ncount = 0\nmemory = \"1G\"\n",
                state.display()
            ),
            Path::new("config.toml"),
            8,
        )
        .unwrap()
    }

    fn plant(dir: &Path, name: &str, meta: &Meta) {
        fs::create_dir_all(dir.join(name)).unwrap();
        fs::write(dir.join(name).join(META), serde_json::to_vec(meta).unwrap()).unwrap();
        set_current(dir, name).unwrap();
    }

    fn pulled(image: &str, reference: Option<&str>) -> Meta {
        Meta {
            image: image.into(),
            reference: reference.map(Into::into),
            ..Default::default()
        }
    }

    // [spec:ars:def:images.versions.directory+3/test]
    // [spec:ars:req:images.versions.identity/test]
    // [spec:ars:req:arrowslit.images.windows-paths/test]
    #[test]
    fn each_canonical_reference_gets_its_own_directory() {
        use std::collections::HashSet;
        let config = config_in(Path::new("/state"));
        let dir = |image: &str| image_dir(&config, image, Platform::LinuxAmd64);
        for spelling in [
            "ubuntu:latest",
            "library/ubuntu",
            "docker.io/library/ubuntu:latest",
            "index.docker.io/library/ubuntu",
        ] {
            assert_eq!(dir(spelling), dir("ubuntu"), "{spelling}");
        }
        // Including pairs the sanitized names of earlier versions merged.
        let distinct = [
            "ubuntu".to_string(),
            "ubuntu:22.04".into(),
            format!("ubuntu@{DA}"),
            format!("ubuntu@{DB}"),
            format!("ubuntu:22.04@{DA}"),
            "a/b:c".into(),
            "a_b:c".into(),
            "a/b:c_d".into(),
            "a/b_c:d".into(),
            "ghcr.io/a/b".into(),
            "local/xcode".into(),
            "local/xcode:latest".into(),
            "docker.io/local/xcode".into(),
            "Not A Reference".into(),
        ];
        let (mut seen, mut windows) = (HashSet::new(), HashSet::new());
        for image in &distinct {
            assert!(seen.insert(dir(image)), "{image} shares a directory");
            assert!(
                windows.insert(WINDOWS_KEY.key(image, Platform::WindowsAmd64)),
                "{image} shares a key"
            );
            if let Ok(canonical) = canonical_reference(image) {
                assert_eq!(canonical_reference(&canonical).unwrap(), canonical);
            }
        }
        assert_eq!(
            canonical_reference("ubuntu").unwrap(),
            "docker.io/library/ubuntu:latest"
        );
        assert_eq!(
            canonical_reference(&format!("ubuntu@{DA}")).unwrap(),
            format!("docker.io/library/ubuntu@{DA}")
        );
        assert_eq!(
            canonical_reference("local/xcode:16").unwrap(),
            "local/xcode:16"
        );
        assert!(canonical_reference("local/Xcode").is_err());

        let pinned = format!("ghcr.io/divvun/divvun-actions:ubuntu-latest@{DA}");
        let hash = crate::registry::sha256_hex(pinned.as_bytes());
        assert_eq!(
            dir(&pinned),
            config
                .state_dir
                .join("images")
                .join(KEY.key(&pinned, Platform::LinuxAmd64))
        );
        assert_eq!(
            READABLE_KEY.key(&pinned, Platform::LinuxAmd64),
            format!("ghcr.io_divvun_divvun-actions_ubuntu-latest+{hash}")
        );
        assert_eq!(
            WINDOWS_KEY.key(&pinned, Platform::WindowsAmd64),
            format!("+{}", &hash[..32])
        );
        let long = format!("ghcr.io/{}:{}", "a".repeat(200), "T".repeat(128));
        assert!(is_ref_key(
            dir(&long).file_name().unwrap().to_str().unwrap()
        ));
        for form in [READABLE_KEY, WINDOWS_KEY] {
            let key = form.key(&long, Platform::LinuxAmd64);
            assert!(form.matches(&key), "{key}");
            assert_eq!(key.len(), form.hint + 1 + form.hash);
        }
        assert!(!WINDOWS_KEY.matches(&READABLE_KEY.key(&pinned, Platform::LinuxAmd64)));
        assert!(!READABLE_KEY.matches(&WINDOWS_KEY.key(&pinned, Platform::WindowsAmd64)));
        for earlier in [
            "ghcr.io_divvun_divvun-actions_ubuntu-latest",
            "local_xcode_16",
        ] {
            assert!(!is_ref_key(earlier), "{earlier}");
            assert!(!WINDOWS_KEY.matches(earlier), "{earlier}");
        }

        let parsed: Meta = serde_json::from_str(
            r#"{"image":"x@sha256:1","entrypoint":["/bin/app"],"cmd":["--once"],"user":"node","working_dir":"/work"}"#,
        )
        .unwrap();
        assert_eq!(parsed.reference, None);
        assert_eq!(parsed.entrypoint, ["/bin/app"]);
        assert_eq!(parsed.cmd, ["--once"]);
        assert_eq!(parsed.user.as_deref(), Some("node"));
        assert_eq!(parsed.working_dir.as_deref(), Some("/work"));
    }

    // [spec:ars:def:images.versions.directory+3/test]
    #[test]
    fn image_json_records_the_published_reference() {
        let root = std::env::temp_dir().join(format!("arsonist-img-record-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let reference = format!("docker.io/library/ubuntu@{DA}");
        let recorded = pulled(&format!("docker.io/library/ubuntu@{DB}"), Some(&reference));
        write_meta(&root, &recorded).unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join(META)).unwrap()).unwrap();
        assert_eq!(json["reference"], reference.as_str());
        assert_eq!(read_meta(&root), Some(recorded));

        let unrecorded = pulled(&format!("docker.io/library/ubuntu@{DB}"), None);
        write_meta(&root, &unrecorded).unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join(META)).unwrap()).unwrap();
        assert!(json.get("reference").is_none());
        assert_eq!(read_meta(&root), Some(unrecorded));
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:images.versions.identity/test]
    #[test]
    fn only_conversions_of_the_requested_reference_are_accepted() {
        let ubuntu = pulled(
            &format!("docker.io/library/ubuntu@{DA}"),
            Some("docker.io/library/ubuntu:latest"),
        );
        verify(&ubuntu, "ubuntu").unwrap();
        verify(&ubuntu, "docker.io/library/ubuntu:latest").unwrap();
        for other in [
            "ubuntu:22.04".to_string(),
            "debian".into(),
            format!("ubuntu@{DA}"),
            "local/ubuntu".into(),
            "Not A Reference".into(),
        ] {
            assert!(verify(&ubuntu, &other).is_err(), "{other}");
        }

        // Recorded before references were: the pinned reference alone.
        let unrecorded = pulled(&format!("docker.io/library/ubuntu@{DA}"), None);
        verify(&unrecorded, "ubuntu:22.04").unwrap();
        verify(&unrecorded, &format!("ubuntu@{DA}")).unwrap();
        for other in [
            "debian".to_string(),
            "ghcr.io/library/ubuntu".into(),
            format!("ubuntu@{DB}"),
        ] {
            assert!(verify(&unrecorded, &other).is_err(), "{other}");
        }

        // A pinned index selects a manifest with another digest.
        let index = pulled(
            &format!("docker.io/library/ubuntu@{DB}"),
            Some(&format!("docker.io/library/ubuntu@{DA}")),
        );
        verify(&index, &format!("ubuntu@{DA}")).unwrap();
        assert!(verify(&index, &format!("ubuntu@{DB}")).is_err());
        let index = pulled(&format!("docker.io/library/ubuntu@{DB}"), None);
        assert!(verify(&index, &format!("ubuntu@{DA}")).is_err());

        let import = Meta {
            image: format!("local/xcode:16@import:{}", "a".repeat(64)),
            reference: Some("local/xcode:16".into()),
            local: Some(Local {
                source: "/vm".into(),
                imported_at: 0,
            }),
            ..Default::default()
        };
        verify(&import, "local/xcode:16").unwrap();
        for other in [
            "local/xcode",
            "local/xcode:1",
            "docker.io/local/xcode:16",
            "xcode:16",
        ] {
            assert!(verify(&import, other).is_err(), "{other}");
        }
        let unmarked = Meta {
            local: None,
            ..import.clone()
        };
        assert!(verify(&unmarked, "local/xcode:16").is_err());
        let marked = Meta {
            local: import.local.clone(),
            ..pulled(
                &format!("docker.io/local/xcode@{DA}"),
                Some("docker.io/local/xcode:16"),
            )
        };
        assert!(verify(&marked, "docker.io/local/xcode:16").is_err());
    }

    // [spec:ars:req:images.versions.identity/test]
    #[test]
    fn mismatched_generations_fail_closed() {
        let root =
            std::env::temp_dir().join(format!("arsonist-img-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let config = config_in(&root);
        let hex = &DA["sha256:".len()..];
        let agent = "ghcr.io/example/agent:1";
        let dir = image_dir(&config, agent, Platform::LinuxAmd64);
        assert!(
            current_image(&config, agent, Platform::LinuxAmd64)
                .unwrap()
                .is_none()
        );

        // As if another reference's key collided with this one's.
        for meta in [
            pulled(
                &format!("ghcr.io/example/agent@{DA}"),
                Some("ghcr.io/example/agent:2"),
            ),
            pulled(
                &format!("ghcr.io/example/other@{DA}"),
                Some("ghcr.io/example/agent:1"),
            ),
            pulled(&format!("ghcr.io/example/agent@{DA}"), None),
        ] {
            plant(&dir, hex, &meta);
            assert!(
                current_image(&config, agent, Platform::LinuxAmd64).is_err(),
                "{meta:?}"
            );
            assert!(current_version(&dir).is_err(), "{meta:?}");
            assert!(list_installed(&config).is_err(), "{meta:?}");
        }
        let meta = pulled(
            &format!("ghcr.io/example/agent@{DA}"),
            Some("ghcr.io/example/agent:1"),
        );
        plant(&dir, hex, &meta);
        assert_eq!(
            current_image(&config, agent, Platform::LinuxAmd64)
                .unwrap()
                .unwrap()
                .meta,
            meta
        );
        assert!(
            current_image(
                &config,
                &format!("ghcr.io/example/agent@{DB}"),
                Platform::LinuxAmd64
            )
            .unwrap()
            .is_none()
        );
        assert!(current_image(&config, "Not A Reference", Platform::LinuxAmd64).is_err());

        // The kernel's directory is not named for a reference.
        let kernel = kernel_dir(&config, Platform::LinuxAmd64);
        let name = Reference::parse(&config.kernel.image).unwrap().name();
        let pinned = format!("{name}@{DA}");
        let reference = canonical_reference(&config.kernel.image).unwrap();
        plant(
            &kernel,
            hex,
            &pulled(&format!("ghcr.io/example/kernel@{DA}"), None),
        );
        assert!(current_kernel(&config, Platform::LinuxAmd64).is_err());
        plant(
            &kernel,
            hex,
            &pulled(&pinned, Some("ghcr.io/example/kernel:latest")),
        );
        assert!(current_kernel(&config, Platform::LinuxAmd64).is_err());
        plant(&kernel, hex, &pulled(&pinned, None));
        current_kernel(&config, Platform::LinuxAmd64)
            .unwrap()
            .unwrap();

        // Publishing the same manifest records the reference without a
        // conversion; a generation recorded for another image is rebuilt.
        let mut builds = 0;
        let mut build = |_: &Path| -> Result<Meta> {
            builds += 1;
            Ok(pulled(&pinned, None))
        };
        assert!(!publish(&kernel, hex, &pinned, &reference, &mut build).unwrap());
        plant(
            &kernel,
            hex,
            &pulled(&format!("ghcr.io/example/kernel@{DA}"), None),
        );
        assert!(publish(&kernel, hex, &pinned, &reference, &mut build).unwrap());
        assert_eq!(builds, 1);
        assert_eq!(
            current_kernel(&config, Platform::LinuxAmd64)
                .unwrap()
                .unwrap()
                .meta,
            pulled(&pinned, Some(&reference))
        );
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:sem:images.local.reference/test]
    #[test]
    fn local_references_are_their_own_namespace() {
        assert!(is_local("local/xcode"));
        assert!(!is_local("docker.io/local/xcode"));
        assert!(!is_local("localhost/xcode"));
        assert!(!is_local("localhost:5000/xcode"));
        for good in [
            "local/xcode",
            "local/xcode:16.2",
            "local/ci/macos-15:latest",
        ] {
            check_local(good).unwrap();
        }
        for bad in [
            "xcode",
            "docker.io/local/xcode",
            "local/Xcode",
            "local/xcode:-16",
            "local/xcode@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(check_local(bad).is_err(), "{bad}");
        }
        let config = Config::parse(
            "[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n",
            Path::new("c.toml"),
            2,
        )
        .unwrap();
        assert_ne!(
            image_dir(&config, "local/xcode", Platform::MacosArm64),
            image_dir(&config, "docker.io/local/xcode", Platform::MacosArm64)
        );
    }

    // [spec:ars:req:images.local.registry/test]
    #[test]
    fn local_images_are_never_pulled() {
        let dir = std::env::temp_dir().join(format!("arsonist-img-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let config = Config::parse(
            &format!(
                "state_dir = '{}'\n[images]\nauth_file = '{}'\n[pools.a]\nimage = \"local/xcode\"\ncount = 0\nmemory = \"1G\"\n",
                dir.join("state").display(),
                dir.join("auth.json").display(),
            ),
            Path::new("config.toml"),
            8,
        )
        .unwrap();
        let pull = pull_one(&config, "local/xcode", Platform::MacosArm64).unwrap_err();
        assert!(format!("{pull:#}").contains("images import"), "{pull:#}");
        assert!(
            export(
                &config.images.auth_file,
                "local/xcode",
                Platform::MacosArm64,
                vec![]
            )
            .is_err()
        );
        let mut client = Client::new(
            Credentials::load(&config.images.auth_file).unwrap(),
            Platform::MacosArm64,
        );
        let target = image_dir(&config, "local/xcode", Platform::MacosArm64);
        let mut build = |_: &mut Client, _: &Reference, _: &Resolved, _: &Path| -> Result<Meta> {
            panic!("a local image was converted")
        };
        assert!(update(&mut client, &target, "local/xcode", &mut build).is_err());
        assert!(!dir.exists(), "nothing is written for a refused pull");

        assert!(check_imported(&config, "local/xcode", Platform::MacosArm64).is_err());
        let version = target.join("a".repeat(64));
        fs::create_dir_all(&version).unwrap();
        let meta = Meta {
            image: format!("local/xcode@import:{}", "a".repeat(64)),
            reference: Some("local/xcode".into()),
            platform: Some(Platform::MacosArm64),
            local: Some(Local {
                source: "/vm".into(),
                imported_at: 0,
            }),
            ..Default::default()
        };
        fs::write(version.join(META), serde_json::to_vec(&meta).unwrap()).unwrap();
        set_current(&target, &"a".repeat(64)).unwrap();
        check_imported(&config, "local/xcode", Platform::MacosArm64).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:images.local.status/test]
    #[test]
    fn status_shows_local_images_as_imported() {
        let generation = "3f2a9c1d0b4e".to_string() + &"0".repeat(52);
        let local = Meta {
            image: format!("local/xcode:16@import:{generation}"),
            local: Some(Local {
                source: "/Users/admin/xcode-16".into(),
                imported_at: 1_796_810_400,
            }),
            ..Default::default()
        };
        assert_eq!(
            describe(&local),
            "local/xcode:16 (local import 3f2a9c1d0b4e, 2026-12-09 10:00 UTC from /Users/admin/xcode-16)"
        );
        let pulled = Meta {
            image: "ghcr.io/example/macos@sha256:abc".into(),
            ..Default::default()
        };
        assert_eq!(describe(&pulled), pulled.image);
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_825_599), "2000-02-29 11:59 UTC");
        assert_eq!(utc(4_107_542_399), "2100-02-28 23:59 UTC");
    }

    #[test]
    fn backend_platform_and_list_installed_work() {
        assert_eq!(
            crate::backend::Backend::Firecracker.default_platform(),
            Platform::LinuxAmd64
        );
        assert_eq!(
            crate::backend::Backend::Crabapple.default_platform(),
            Platform::MacosArm64
        );
        assert_eq!(
            crate::backend::Backend::WindowsContainer.default_platform(),
            Platform::WindowsAmd64
        );
        assert_eq!(
            crate::backend::Backend::WindowsHyperv.default_platform(),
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
        let img = image_dir(
            &config,
            "ghcr.io/example/agent:latest",
            Platform::LinuxAmd64,
        );
        let meta = pulled(
            "ghcr.io/example/agent@sha256:abc123",
            Some("ghcr.io/example/agent:latest"),
        );
        plant(&img, "abc123", &meta);
        let found = list_installed(&config).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.image, "ghcr.io/example/agent@sha256:abc123");
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:images.versions.identity/test]
    #[test]
    fn directories_named_before_keys_were_hashed_are_ignored() {
        let dir = std::env::temp_dir().join(format!("arsonist-img-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let config = config_in(&dir);
        let legacy = config
            .state_dir
            .join("images")
            .join("ghcr.io_example_agent_latest");
        plant(
            &legacy,
            "abc123",
            &pulled("ghcr.io/example/agent@sha256:abc123", None),
        );
        assert!(list_installed(&config).unwrap().is_empty());
        assert!(
            current_image(
                &config,
                "ghcr.io/example/agent:latest",
                Platform::LinuxAmd64
            )
            .unwrap()
            .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:macos-linux.kernel.arm64/test]
    #[test]
    fn kernel_build_supports_multi_arch_arm64_image() -> Result<()> {
        struct Observed {
            amd64_file: &'static str,
            arm64_file: &'static str,
            dockerfile: &'static str,
            workflow: &'static str,
            common_cfg: &'static str,
            x86_cfg: &'static str,
            arm64_cfg: &'static str,
        }
        fn produce() -> Observed {
            Observed {
                amd64_file: kernel_file_for(Platform::LinuxAmd64),
                arm64_file: kernel_file_for(Platform::LinuxArm64),
                dockerfile: include_str!("../kernel/Dockerfile"),
                workflow: include_str!("../.github/workflows/kernel.yml"),
                common_cfg: include_str!("../kernel/arsonist.config"),
                x86_cfg: include_str!("../kernel/arsonist-x86_64.config"),
                arm64_cfg: include_str!("../kernel/arsonist-arm64.config"),
            }
        }
        fn check(
            Observed {
                amd64_file,
                arm64_file,
                dockerfile,
                workflow,
                common_cfg,
                x86_cfg,
                arm64_cfg,
            }: Observed,
        ) -> Result<()> {
            ensure!(amd64_file == "vmlinux", "{amd64_file}");
            ensure!(arm64_file == "Image", "{arm64_file}");
            ensure!(
                workflow.contains("platforms: linux/amd64,linux/arm64"),
                "kernel workflow missing multi-arch platforms"
            );
            for needle in [
                "microvm-kernel-ci-x86_64-6.18.config",
                "microvm-kernel-ci-aarch64-6.18.config",
                "arch/arm64/boot/Image",
                "arsonist-x86_64.config",
                "arsonist-arm64.config",
            ] {
                ensure!(dockerfile.contains(needle), "Dockerfile missing {needle}");
            }
            ensure!(
                dockerfile.lines().any(|l| l == "ARG TARGETARCH"),
                "a default for TARGETARCH overrides each platform's own"
            );
            // Without -h, grep starts each line of two files with its file's
            // name, and no option is found in the final .config.
            ensure!(
                dockerfile.contains("grep -hE '^(CONFIG_"),
                "the check of the final .config names files"
            );
            for x86_only in [
                "CONFIG_SERIO_I8042=y",
                "CONFIG_SERIO_LIBPS2=y",
                "CONFIG_KEYBOARD_ATKBD=y",
            ] {
                ensure!(
                    !common_cfg.contains(x86_only),
                    "common config still contains x86-only {x86_only}"
                );
                ensure!(x86_cfg.contains(x86_only), "x86 config missing {x86_only}");
            }
            for req in [
                "CONFIG_BLK_DEV_INITRD=y",
                "CONFIG_DEVTMPFS=y",
                "CONFIG_TMPFS=y",
                "CONFIG_OVERLAY_FS=y",
                "CONFIG_EXT4_FS=y",
                "CONFIG_EROFS_FS=y",
                "CONFIG_EROFS_FS_XATTR=y",
                "CONFIG_EROFS_FS_POSIX_ACL=y",
                "CONFIG_EROFS_FS_SECURITY=y",
                "CONFIG_EROFS_FS_ZIP=y",
                "CONFIG_VIRTIO_BLK=y",
                "CONFIG_VIRTIO_NET=y",
                "CONFIG_IP_PNP=y",
                "CONFIG_CGROUPS=y",
            ] {
                ensure!(common_cfg.contains(req), "common config missing {req}");
            }
            for arm_req in [
                "CONFIG_PCI_HOST_GENERIC=y",
                "CONFIG_VIRTIO_PCI=y",
                "CONFIG_HVC_DRIVER=y",
                "CONFIG_VIRTIO_CONSOLE=y",
                "CONFIG_VIRTIO_VSOCKETS=y",
            ] {
                ensure!(
                    arm64_cfg.contains(arm_req),
                    "arm64 config missing {arm_req}"
                );
            }
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:macos-linux.images.store-keying/test]
    #[test]
    fn store_keys_isolate_platforms_and_verify_metadata() -> Result<(), String> {
        struct Observed {
            legacy_amd64_matches: bool,
            arm64_distinct_from_amd64: bool,
            arm64_distinct_from_macos: bool,
            arm64_matches_ref_key_syntax: bool,
            kernel_dirs_distinct: bool,
            loaded_arm64_platform: Option<Platform>,
            loaded_macos_platform: Option<Platform>,
            mismatched_platform_rejected: bool,
            legacy_amd64_accepted_for_amd64: bool,
            legacy_amd64_rejected_for_arm64: bool,
            arm64_kernel_magic_ok: bool,
            arm64_kernel_elf_rejected: bool,
        }
        fn produce() -> Observed {
            let root = std::env::temp_dir()
                .join(format!("arsonist-store-keying-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let config = config_in(&root);
            let reference = format!("ghcr.io/example/multiarch@{DA}");
            let amd64_dir = image_dir(&config, &reference, Platform::LinuxAmd64);
            let macos_dir = image_dir(&config, &reference, Platform::MacosArm64);
            let arm64_dir = image_dir(&config, &reference, Platform::LinuxArm64);

            let legacy_amd64_matches = amd64_dir
                == config
                    .state_dir
                    .join("images")
                    .join(ref_key(&reference, Platform::LinuxAmd64));
            let arm64_distinct_from_amd64 = arm64_dir != amd64_dir;
            let arm64_distinct_from_macos = arm64_dir != macos_dir;
            let arm64_matches_ref_key_syntax =
                is_ref_key(arm64_dir.file_name().unwrap().to_str().unwrap());
            let kernel_dirs_distinct = kernel_dir(&config, Platform::LinuxAmd64)
                != kernel_dir(&config, Platform::LinuxArm64);

            let canonical = canonical_reference(&reference).unwrap();
            let arm64_meta = Meta {
                image: format!("ghcr.io/example/multiarch@{DB}"),
                reference: Some(canonical.clone()),
                platform: Some(Platform::LinuxArm64),
                ..Default::default()
            };
            plant(&arm64_dir, "arm64gen", &arm64_meta);

            let macos_meta = Meta {
                image: format!("ghcr.io/example/multiarch@{DA}"),
                reference: Some(canonical.clone()),
                platform: Some(Platform::MacosArm64),
                macos: Some(macos::Metadata {
                    hardware_model: "AQ==".into(),
                }),
                ..Default::default()
            };
            plant(&macos_dir, "macosgen", &macos_meta);

            let loaded_arm64_platform = current_image(&config, &reference, Platform::LinuxArm64)
                .unwrap()
                .and_then(|v| v.meta.platform);
            let loaded_macos_platform = current_image(&config, &reference, Platform::MacosArm64)
                .unwrap()
                .and_then(|v| v.meta.platform);
            let mismatched_platform_rejected =
                verify_platform(&arm64_meta, Platform::LinuxAmd64).is_err();

            let legacy_meta = pulled(&format!("ghcr.io/example/multiarch@{DA}"), Some(&canonical));
            let legacy_amd64_accepted_for_amd64 =
                verify_platform(&legacy_meta, Platform::LinuxAmd64).is_ok();
            let legacy_amd64_rejected_for_arm64 =
                verify_platform(&legacy_meta, Platform::LinuxArm64).is_err();

            let r = Reference::parse(&reference).unwrap();
            let arm_img = root.join("Image");
            let mut header = [0u8; 64];
            header[0x38..0x3c].copy_from_slice(b"ARM\x64");
            fs::write(&arm_img, header).unwrap();
            let arm64_kernel_magic_ok =
                check_kernel_magic(&arm_img, Platform::LinuxArm64, &r).is_ok();
            let elf_img = root.join("vmlinux");
            fs::write(
                &elf_img,
                b"\x7fELF000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap();
            let arm64_kernel_elf_rejected =
                check_kernel_magic(&elf_img, Platform::LinuxArm64, &r).is_err();

            let _ = fs::remove_dir_all(&root);
            Observed {
                legacy_amd64_matches,
                arm64_distinct_from_amd64,
                arm64_distinct_from_macos,
                arm64_matches_ref_key_syntax,
                kernel_dirs_distinct,
                loaded_arm64_platform,
                loaded_macos_platform,
                mismatched_platform_rejected,
                legacy_amd64_accepted_for_amd64,
                legacy_amd64_rejected_for_arm64,
                arm64_kernel_magic_ok,
                arm64_kernel_elf_rejected,
            }
        }
        fn check(
            Observed {
                legacy_amd64_matches,
                arm64_distinct_from_amd64,
                arm64_distinct_from_macos,
                arm64_matches_ref_key_syntax,
                kernel_dirs_distinct,
                loaded_arm64_platform,
                loaded_macos_platform,
                mismatched_platform_rejected,
                legacy_amd64_accepted_for_amd64,
                legacy_amd64_rejected_for_arm64,
                arm64_kernel_magic_ok,
                arm64_kernel_elf_rejected,
            }: Observed,
        ) -> Result<(), String> {
            if !legacy_amd64_matches {
                return Err("linux/amd64 key drifted from legacy layout".into());
            }
            if !arm64_distinct_from_amd64 || !arm64_distinct_from_macos {
                return Err("linux/arm64 collided with another platform key".into());
            }
            if !arm64_matches_ref_key_syntax || !kernel_dirs_distinct {
                return Err("arm64 store keying invalid".into());
            }
            if loaded_arm64_platform != Some(Platform::LinuxArm64)
                || loaded_macos_platform != Some(Platform::MacosArm64)
            {
                return Err("multi-platform store load returned wrong platform".into());
            }
            if !mismatched_platform_rejected
                || !legacy_amd64_accepted_for_amd64
                || !legacy_amd64_rejected_for_arm64
            {
                return Err("platform verification rules failed".into());
            }
            if !arm64_kernel_magic_ok || !arm64_kernel_elf_rejected {
                return Err("arm64 kernel magic check failed".into());
            }
            Ok(())
        }
        check(produce())
    }
}
