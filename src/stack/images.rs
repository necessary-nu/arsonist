//! The stacks' own store of converted unit images and the stack kernel,
//! `state_dir/stacks/images/<key>/<hex>/`: one directory per complete
//! canonical reference, keyed as the pool side keys its own, holding the
//! generation of the digest that reference pins. There is no `current` link:
//! a unit boots the generation its digest names, so its image changes only
//! when a registration pins another digest. Nothing the pool side
//! converts, selects or prunes lives here, and nothing here touches the pool
//! side's images.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use super::{Stack, StacksLock, Unit, lock_file, registration, stacks_dir};
use crate::config::Config;
use crate::images::{self, META, Meta, ROOTFS_FILE, Version};
use crate::registry::{Client, Credentials, Platform, Reference, valid_digest};
use crate::{error, info, warn};

/// The dot puts this name outside the stack-name syntax, so no stack's own
/// directory under `state_dir/stacks` can be the store, whose retention
/// removes whatever it does not pin.
const STORE_DIR: &str = "images.store";
const STORE_LOCK: &str = "images.lock";

// [spec:ars:req:stack.images]
pub fn store_dir(state_dir: &Path) -> PathBuf {
    stacks_dir(state_dir).join(STORE_DIR)
}

/// Held while converting into or pruning the stacks' store. It is not the
/// pool side's `images.lock`, so neither side waits on the other. A
/// conversion can hold it for minutes, and no unit boots while anyone holds
/// [`StacksLock`], so whoever needs both takes this one first.
// [spec:ars:req:stack.images]
pub struct StoreLock {
    _lock: super::HeldLock,
}

impl StoreLock {
    // [spec:ars:req:stack.images]
    pub fn acquire(state_dir: &Path) -> Result<StoreLock> {
        let lock = lock_file(&stacks_dir(state_dir), STORE_LOCK)?;
        Ok(StoreLock { _lock: lock })
    }
}

/// Refuses a registry image unless it names a `sha256` digest, and refuses
/// `local/` references (used for `stacks.kernel` and remote unit images).
// [spec:ars:req:stack.images]
pub fn check_pinned(image: &str) -> Result<()> {
    pinned_digest(image).map(drop)
}

/// Validates a stack unit's `image`: either a digest-pinned registry image or a
/// locally loaded image (`local/<name>[:<tag>]`, optionally pinned with
/// `@sha256:<64 hex>`).
// [spec:ars:req:stack.images]
// [spec:ars:req:stack.images.local]
pub fn check_unit_image(image: &str) -> Result<()> {
    if images::is_local(image) {
        parse_local_image(image).map(drop)
    } else {
        check_pinned(image)
    }
}

fn parse_local_image(image: &str) -> Result<(&str, Option<&str>)> {
    if let Some((name, digest)) = image.split_once('@') {
        images::check_local(name)?;
        ensure!(
            valid_digest(digest),
            "{image}: the digest must be sha256:<64 hex digits>"
        );
        Ok((name, Some(&digest["sha256:".len()..])))
    } else {
        images::check_local(image)?;
        Ok((image, None))
    }
}

fn pinned_digest(image: &str) -> Result<String> {
    ensure!(
        !images::is_local(image),
        "{image} is a local image; stacks pull every image from a registry by digest"
    );
    let reference = Reference::parse(image)?;
    let Some(digest) = reference.digest else {
        bail!(
            "{image} must name the image by digest, as in {}@sha256:<64 hex digits>",
            reference.name()
        );
    };
    Ok(digest)
}

/// What a generation must hold for a unit to boot it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Payload {
    Rootfs,
    Kernel,
}

impl Payload {
    fn file(self, platform: Platform) -> &'static str {
        match self {
            Payload::Rootfs => ROOTFS_FILE,
            Payload::Kernel => images::kernel_file_for(platform),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PinSource {
    Registry,
    Local { local_ref: String },
}

/// A digest-pinned image and the generation that holds its conversion.
#[derive(Debug, Clone)]
struct Pin {
    /// As the stack file or host configuration writes it.
    image: String,
    canonical: String,
    /// The digest the reference pins, which names the generation even when
    /// it is an index's and the manifest converted has another.
    hex: String,
    payload: Payload,
    platform: Platform,
    source: PinSource,
}

impl Pin {
    // [spec:ars:req:stack.images]
    // [spec:ars:req:stack.images.local]
    // [spec:ars:req:macos-linux.images.store-keying]
    fn new(image: &str, payload: Payload, platform: Platform) -> Result<Pin> {
        if payload == Payload::Rootfs && images::is_local(image) {
            let (local_ref, hex) = parse_local_image(image)?;
            let hex = hex.with_context(|| {
                format!("{image} must be resolved to a sha256 digest before staging")
            })?;
            return Ok(Pin {
                image: image.to_string(),
                canonical: format!("{local_ref}@sha256:{hex}"),
                hex: hex.to_string(),
                payload,
                platform,
                source: PinSource::Local {
                    local_ref: local_ref.to_string(),
                },
            });
        }
        let digest = pinned_digest(image)?;
        Ok(Pin {
            image: image.to_string(),
            canonical: images::canonical_reference(image)?,
            hex: digest["sha256:".len()..].to_string(),
            payload,
            platform,
            source: PinSource::Registry,
        })
    }

    /// The same encoding as the pool side's directories, so two references
    /// share one only if they are the same complete canonical reference and
    /// target platform.
    // [spec:ars:req:stack.images]
    // [spec:ars:req:macos-linux.images.store-keying]
    fn key(&self) -> String {
        images::ref_key(&self.canonical, self.platform)
    }

    fn dir(&self, store: &Path) -> PathBuf {
        store.join(self.key()).join(&self.hex)
    }
}

/// The completed generation `pin` names, refused unless it is a conversion
/// of exactly its canonical reference, digest, and platform holding what it
/// boots; none while it is not converted yet.
// [spec:ars:req:stack.images]
// [spec:ars:req:stack.images.local]
// [spec:ars:req:macos-linux.images.store-keying]
fn lookup(store: &Path, pin: &Pin) -> Result<Option<Version>> {
    let dir = pin.dir(store);
    let path = dir.join(META);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        // A conversion writes its record last.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let meta: Meta =
        serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display()))?;
    let recorded = meta.reference.as_deref().unwrap_or("no reference");
    ensure!(
        recorded == pin.canonical,
        "{} records {recorded}, not {}",
        path.display(),
        pin.canonical
    );
    match &pin.source {
        PinSource::Registry => {
            images::verify(&meta, &pin.canonical).with_context(|| format!("{}", path.display()))?;
        }
        PinSource::Local { local_ref } => {
            let expected = format!("{local_ref}@import:{}", pin.hex);
            ensure!(
                meta.local.is_some() && meta.image == expected,
                "{}: generation recorded as {} is not local pin {}",
                path.display(),
                meta.image,
                pin.canonical
            );
        }
    }
    images::verify_platform(&meta, pin.platform).with_context(|| format!("{}", path.display()))?;
    let payload_file = pin.payload.file(pin.platform);
    let payload = dir.join(payload_file);
    ensure!(
        fs::symlink_metadata(&payload).is_ok_and(|m| m.is_file()),
        "{} has no {payload_file}, so it is not what {} boots",
        dir.display(),
        pin.image
    );
    Ok(Some(Version { dir, meta }))
}

fn stacks_platform(config: &Config) -> Result<Platform> {
    config
        .backend
        .stacks_platform()
        .context("stacks are not supported on this backend")
}

fn local_current_hex(config: &Config, local_ref: &str, platform: Platform) -> Result<String> {
    let version = images::current_image(config, local_ref, platform)?.with_context(|| {
        format!(
            "{local_ref}: not installed for {platform}; build and load it with `arsonist build --load`"
        )
    })?;
    ensure!(
        fs::symlink_metadata(version.dir.join(ROOTFS_FILE)).is_ok_and(|m| m.is_file()),
        "{local_ref}: installed local image has no {ROOTFS_FILE} for {platform}"
    );
    let prefix = format!("{local_ref}@import:");
    let hex = version
        .meta
        .image
        .strip_prefix(&prefix)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .with_context(|| {
            format!(
                "{local_ref}: local generation {} does not carry a 64-hex sha256 digest",
                version.meta.image
            )
        })?;
    Ok(hex.to_string())
}

/// Resolves any unpinned `local/<name>[:<tag>]` unit image in `stack` to the
/// host's current loaded generation (`local/<name>[:<tag>]@sha256:<hex>`) for
/// the stack's Linux platform so registration records an immutable digest.
// [spec:ars:req:stack.images.local]
pub fn resolve_local_images(config: &Config, stack: &mut Stack) -> Result<()> {
    let platform = stacks_platform(config)?;
    for (name, unit) in stack.services.iter_mut() {
        if images::is_local(&unit.image) {
            let (local_ref, opt_hex) =
                parse_local_image(&unit.image).with_context(|| format!("services.{name}.image"))?;
            if opt_hex.is_none() {
                let hex = local_current_hex(config, local_ref, platform)
                    .with_context(|| format!("services.{name}.image"))?;
                unit.image = format!("{local_ref}@sha256:{hex}");
            }
        }
    }
    for (name, unit) in stack.jobs.iter_mut() {
        if images::is_local(&unit.image) {
            let (local_ref, opt_hex) =
                parse_local_image(&unit.image).with_context(|| format!("jobs.{name}.image"))?;
            if opt_hex.is_none() {
                let hex = local_current_hex(config, local_ref, platform)
                    .with_context(|| format!("jobs.{name}.image"))?;
                unit.image = format!("{local_ref}@sha256:{hex}");
            }
        }
    }
    Ok(())
}

/// The generation `unit` boots: the conversion of the digest its image
/// names, and no other. None until it is converted.
// [spec:ars:req:stack.images]
// [spec:ars:req:stack.images.local]
pub fn unit_image(config: &Config, unit: &Unit) -> Result<Option<Version>> {
    let platform = stacks_platform(config)?;
    let image = if images::is_local(&unit.image) {
        let (local_ref, opt_hex) = parse_local_image(&unit.image)?;
        match opt_hex {
            Some(_) => unit.image.clone(),
            None => match images::current_image(config, local_ref, platform)? {
                Some(v) => {
                    let prefix = format!("{local_ref}@import:");
                    let Some(hex) = v.meta.image.strip_prefix(&prefix) else {
                        return Ok(None);
                    };
                    format!("{local_ref}@sha256:{hex}")
                }
                None => return Ok(None),
            },
        }
    } else {
        unit.image.clone()
    };
    let pin = Pin::new(&image, Payload::Rootfs, platform)?;
    lookup(&store_dir(&config.state_dir), &pin)
}

/// The kernel every unit boots: the conversion of the `stacks.kernel`
/// digest. None until it is converted.
// [spec:ars:req:stack.images]
pub fn stack_kernel(config: &Config) -> Result<Option<Version>> {
    let pin = Pin::new(
        &config.stacks()?.kernel,
        Payload::Kernel,
        stacks_platform(config)?,
    )
    .context("stacks.kernel")?;
    lookup(&store_dir(&config.state_dir), &pin)
}

/// The kernel pin, then each distinct unit image, and the fields of any
/// refused.
// [spec:ars:req:stack.images]
fn stack_pins(kernel: &str, stack: &Stack, platform: Platform) -> (Vec<Pin>, Vec<String>) {
    let units = stack.units().map(|(name, kind, unit)| {
        let field = format!("{}.{name}.image", kind.table());
        (field, unit.image.as_str(), Payload::Rootfs)
    });
    let wanted = std::iter::once(("stacks.kernel".to_string(), kernel, Payload::Kernel));
    let mut pins: Vec<Pin> = vec![];
    let mut refused = vec![];
    for (field, image, payload) in wanted.chain(units) {
        let pin = match Pin::new(image, payload, platform) {
            Ok(pin) => pin,
            Err(e) => {
                error!("{field}: {e:#}");
                refused.push(field);
                continue;
            }
        };
        match pins.iter().find(|p| p.canonical == pin.canonical) {
            None => pins.push(pin),
            Some(seen) if seen.payload == payload => {}
            // One generation cannot hold both.
            Some(_) => {
                error!("{field}: {image} is the stacks kernel, not a root filesystem");
                refused.push(field);
            }
        }
    }
    (pins, refused)
}

type Convert<'a> = &'a mut dyn FnMut(&Pin, &Path) -> Result<()>;

/// Converts `pin` into `store` unless it has a completed generation. A
/// generation that fails verification is removed and converted again.
/// Returns whether it converted.
// [spec:ars:req:stack.images]
fn ensure_converted(store: &Path, pin: &Pin, convert: Convert) -> Result<bool> {
    match lookup(store, pin) {
        Ok(Some(_)) => return Ok(false),
        Ok(None) => {}
        Err(e) => {
            warn!("{}: {e:#}; converting it again", pin.image);
            remove(&pin.dir(store))?;
        }
    }
    convert(pin, &store.join(pin.key()))?;
    lookup(store, pin)?.with_context(|| format!("converting {} left no generation", pin.image))?;
    Ok(true)
}

/// Tries every pin even after another fails, and returns those that did.
// [spec:ars:req:stack.images]
fn convert_missing(store: &Path, pins: &[Pin], convert: Convert) -> Vec<String> {
    let mut failures = vec![];
    for pin in pins {
        match ensure_converted(store, pin, convert) {
            Ok(false) => info!("{}: converted already", pin.image),
            Ok(true) => {}
            Err(e) => {
                error!("{}: {e:#}", pin.image);
                failures.push(pin.image.clone());
            }
        }
    }
    failures
}

// [spec:ars:req:stack.images]
fn convert(
    client: &mut Client,
    compression: &str,
    host_tools: &crate::config::Tools,
    pin: &Pin,
    dir: &Path,
) -> Result<()> {
    let reference = Reference::parse(&pin.canonical)?;
    let resolved = client.resolve(&reference)?;
    let pinned = reference.pinned(&resolved.digest);
    images::complete(
        dir,
        &pin.hex,
        &pinned,
        &pin.canonical,
        &mut |staging| match pin.payload {
            Payload::Kernel => images::build_kernel(client, &reference, &resolved, staging),
            Payload::Rootfs => images::build_image(
                client,
                &reference,
                &resolved,
                staging,
                compression,
                host_tools,
            ),
        },
    )?;
    Ok(())
}

// [spec:ars:req:stack.images.local]
fn stage_local(config: &Config, local_ref: &str, pin: &Pin, dir: &Path) -> Result<()> {
    let source = images::local_image_generation(config, local_ref, &pin.hex, pin.platform)?
        .with_context(|| {
            format!(
                "{}: local image generation not found for {}; run `arsonist build --load` first",
                pin.image, pin.platform
            )
        })?;
    let src_rootfs = source.dir.join(ROOTFS_FILE);
    ensure!(
        fs::symlink_metadata(&src_rootfs).is_ok_and(|m| m.is_file()),
        "{}: local image has no {ROOTFS_FILE} for {}",
        pin.image,
        pin.platform
    );
    images::complete(
        dir,
        &pin.hex,
        &source.meta.image,
        &pin.canonical,
        &mut |staging| {
            let dst = staging.join(ROOTFS_FILE);
            if fs::hard_link(&src_rootfs, &dst).is_err() {
                fs::copy(&src_rootfs, &dst).with_context(|| {
                    format!("copying {} to {}", src_rootfs.display(), dst.display())
                })?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))?;
            }
            Ok(source.meta.clone())
        },
    )?;
    Ok(())
}

/// Converts the `stacks.kernel` digest and each digest `stack` pins that
/// has no completed generation, pulling registry images with the credentials
/// in `images.auth_file` and staging `local/` images directly from the host's
/// local image store. Every image is tried even after another fails; the pull
/// then fails naming each that did.
// [spec:ars:req:stack.images]
// [spec:ars:req:stack.images.local]
pub fn pull_stack(config: &Config, stack: &Stack) -> Result<()> {
    let platform = stacks_platform(config)?;
    let mut resolved = stack.clone();
    resolve_local_images(config, &mut resolved)?;
    let (pins, mut failures) = stack_pins(&config.stacks()?.kernel, &resolved, platform);
    let _lock = StoreLock::acquire(&config.state_dir)?;
    let credentials = Credentials::load(&config.images.auth_file)?;
    let mut client = Client::new(credentials, platform);
    let compression = &config.images.compression;
    let host_tools = &config.tools;
    let mut convert_pin = |pin: &Pin, dir: &Path| match &pin.source {
        PinSource::Local { local_ref } => stage_local(config, local_ref, pin, dir),
        PinSource::Registry => convert(&mut client, compression, host_tools, pin, dir),
    };
    let store = store_dir(&config.state_dir);
    failures.extend(convert_missing(&store, &pins, &mut convert_pin));
    if !failures.is_empty() {
        bail!(
            "stack {}: could not convert {}",
            stack.name,
            failures.join(", ")
        );
    }
    Ok(())
}

/// Removes every generation but those the images of registered units and
/// the `stacks.kernel` pin name, and any partial conversion, once no
/// conversion is running. The caller must not hold the stacks lock, which
/// this takes so that no registration changes during the prune. A running
/// boot's hard links keep its files alive after its generation is removed.
// [spec:ars:req:stack.images]
pub fn prune_store(config: &Config) -> Result<()> {
    let _store = StoreLock::acquire(&config.state_dir)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let registered = registration::load_all(&lock)?;
    let retained = super::releases::retained_release_images(&lock)?;
    let pinned = registered
        .iter()
        .flat_map(|stack| stack.units().map(|(_, _, unit)| unit.image.as_str()))
        .chain(retained.iter().map(String::as_str));
    keep_only(config, pinned)
}

// [spec:ars:req:stack.images]
fn keep_only<'a>(config: &Config, pinned: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let platform = stacks_platform(config)?;
    let kernel =
        Pin::new(&config.stacks()?.kernel, Payload::Kernel, platform).context("stacks.kernel")?;
    let mut keep = vec![kernel];
    for image in pinned {
        keep.push(Pin::new(image, Payload::Rootfs, platform)?);
    }
    prune(&store_dir(&config.state_dir), &keep)
}

// [spec:ars:req:stack.images]
fn prune(store: &Path, keep: &[Pin]) -> Result<()> {
    let mut kept: HashMap<String, HashSet<&str>> = HashMap::new();
    for pin in keep {
        kept.entry(pin.key()).or_default().insert(&pin.hex);
    }
    let entries = match fs::read_dir(store) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("{}", store.display())),
    };
    for entry in entries {
        let entry = entry?;
        let generations = entry
            .file_name()
            .to_str()
            .and_then(|key| kept.get(key))
            .filter(|_| entry.file_type().is_ok_and(|t| t.is_dir()));
        let Some(generations) = generations else {
            remove(&entry.path())?;
            continue;
        };
        for generation in fs::read_dir(entry.path())? {
            let generation = generation?;
            let name = generation.file_name();
            if !name.to_str().is_some_and(|n| generations.contains(n)) {
                remove(&generation.path())?;
            }
        }
    }
    Ok(())
}

/// Removes a directory tree, or a file or link itself, never what a link
/// points to.
fn remove(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
    };
    info!("removing {}", path.display());
    if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
    .with_context(|| format!("removing {}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::stack::testing::{DIGEST, Rng, cicada, temp_dir};

    const KERNEL_DIGEST: &str =
        "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn kernel() -> String {
        format!("ghcr.io/example/kernel@{KERNEL_DIGEST}")
    }

    fn config_in(root: &Path) -> Config {
        let text = format!(
            "state_dir = '{}'\n[images]\nauth_file = '{}'\n[stacks]\nkernel = \"{}\"\n",
            root.join("state").display(),
            root.join("auth.json").display(),
            kernel()
        );
        Config::parse(&text, Path::new("config.toml"), 8).unwrap()
    }

    fn stack() -> Stack {
        Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap()
    }

    fn pinned_name(pin: &Pin) -> String {
        Reference::parse(&pin.canonical)
            .unwrap()
            .pinned(&format!("sha256:{}", pin.hex))
    }

    /// What a conversion leaves, without a registry.
    fn fake_build(pin: &Pin, staging: &Path) -> Result<Meta> {
        fs::write(
            staging.join(pin.payload.file(pin.platform)),
            pin.image.as_bytes(),
        )?;
        Ok(Meta {
            image: pinned_name(pin),
            platform: Some(pin.platform),
            ..Default::default()
        })
    }

    fn fake_convert(pin: &Pin, dir: &Path) -> Result<()> {
        let pinned = pinned_name(pin);
        images::complete(dir, &pin.hex, &pinned, &pin.canonical, &mut |staging| {
            fake_build(pin, staging)
        })?;
        Ok(())
    }

    fn plant(store: &Path, pin: &Pin) -> PathBuf {
        let dir = store.join(pin.key());
        fake_convert(pin, &dir).unwrap();
        pin.dir(store)
    }

    fn write_meta(dir: &Path, meta: &Meta) {
        fs::write(dir.join(META), serde_json::to_vec(meta).unwrap()).unwrap();
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn every_stack_image_must_name_a_digest() {
        let named = format!("ghcr.io/divvun/cicada-server@{DIGEST}");
        check_pinned(&named).unwrap();
        check_pinned(&format!("garage:v2.1.0@{DIGEST}")).unwrap();
        let refused = [
            ("ghcr.io/divvun/cicada-server", "by digest"),
            ("ghcr.io/divvun/cicada-server:1.2", "by digest"),
            ("garage", "docker.io/library/garage@sha256:"),
            ("ghcr.io/a/b@sha256:abc", "64 hex digits"),
            ("ghcr.io/a/b@sha512:abc", "64 hex digits"),
            ("local/xcode:16", "local image"),
            ("Not A Reference", "Not A Reference"),
        ];
        for (image, expected) in refused {
            let e = format!("{:#}", check_pinned(image).unwrap_err());
            assert!(e.contains(expected), "{image}: {e}");
        }

        let unpinned =
            |table: &str| format!("name = \"s\"\n[{table}.a]\nimage = \"ghcr.io/a/b:latest\"\n");
        for table in ["services", "jobs"] {
            let text = unpinned(table);
            let e = Stack::parse(&text, Path::new("/s/stack.toml")).unwrap_err();
            let e = format!("{e:#}");
            assert!(e.contains(&format!("{table}.a.image")), "{e}");
            assert!(e.contains("by digest"), "{e}");
        }
        let mut registered = stack();
        registered.services["ui"].image = "ghcr.io/divvun/cicada-ui".into();
        assert!(registered.validate().is_err());

        for kernel in ["ghcr.io/a/k:latest", "local/k"] {
            let text = format!("[stacks]\nkernel = \"{kernel}\"\n");
            let e = Config::parse(&text, Path::new("c.toml"), 8).unwrap_err();
            assert!(format!("{e:#}").contains("stacks.kernel"), "{e:#}");
        }
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn the_store_is_apart_from_pool_images() {
        let config = config_in(Path::new("/state-root"));
        let state = &config.state_dir;
        let store = store_dir(state);
        assert_eq!(store, state.join("stacks/images.store"));
        let image = format!("ghcr.io/divvun/cicada-server@{DIGEST}");
        let pin = Pin::new(&image, Payload::Rootfs, Platform::LinuxAmd64).unwrap();
        let pool_dir = images::image_dir(&config, &image, Platform::LinuxAmd64);
        assert_eq!(pool_dir.parent().unwrap(), state.join("images"));
        assert_eq!(
            pin.dir(&store),
            store
                .join(pool_dir.file_name().unwrap())
                .join(&DIGEST["sha256:".len()..])
        );

        // Distinct canonical references never share a directory; spellings
        // of one always do.
        let spellings = [
            format!("garage@{DIGEST}"),
            format!("docker.io/library/garage@{DIGEST}"),
            format!("index.docker.io/library/garage@{DIGEST}"),
        ];
        let key = |image: &str| {
            Pin::new(image, Payload::Rootfs, Platform::LinuxAmd64)
                .unwrap()
                .key()
        };
        assert!(spellings.iter().all(|s| key(s) == key(&spellings[0])));
        let distinct = [
            spellings[0].clone(),
            format!("garage:v2@{DIGEST}"),
            format!("garage@{KERNEL_DIGEST}"),
            format!("dxflrs/garage@{DIGEST}"),
            format!("ghcr.io/library/garage@{DIGEST}"),
        ];
        let keys: HashSet<String> = distinct.iter().map(|i| key(i)).collect();
        assert_eq!(keys.len(), distinct.len());

        let root = temp_dir("store-lock");
        let config = config_in(&root);
        let held = StoreLock::acquire(&config.state_dir).unwrap();
        let path = stacks_dir(&config.state_dir).join(STORE_LOCK);
        let other = fs::File::open(&path).unwrap();
        assert!(other.try_lock().is_err(), "a second holder got the lock");
        // Neither the stacks lock nor the pool side's image lock waits on it.
        let pool_lock = fs::File::create(config.state_dir.join("images.lock")).unwrap();
        pool_lock.try_lock().unwrap();
        drop(StacksLock::acquire(&config.state_dir).unwrap());
        drop(held);
        other.try_lock().unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn units_boot_only_their_verified_generation() {
        let root = temp_dir("store-lookup");
        let config = config_in(&root);
        let store = store_dir(&config.state_dir);
        let stack = stack();
        let server = &stack.services["server"];
        assert!(unit_image(&config, server).unwrap().is_none());
        assert!(stack_kernel(&config).unwrap().is_none());

        let pin = Pin::new(&server.image, Payload::Rootfs, Platform::LinuxAmd64).unwrap();
        let dir = plant(&store, &pin);
        let version = unit_image(&config, server).unwrap().unwrap();
        assert_eq!(version.dir, dir);
        assert_eq!(version.meta.reference.as_deref(), Some(&*pin.canonical));
        assert!(version.dir.join(ROOTFS_FILE).is_file());
        assert!(stack_kernel(&config).unwrap().is_none());
        let kernel = Pin::new(&kernel(), Payload::Kernel, Platform::LinuxAmd64).unwrap();
        plant(&store, &kernel);
        let booted = stack_kernel(&config).unwrap().unwrap();
        assert!(booted.dir.join(images::KERNEL_FILE).is_file());

        // Another digest of the same image is another generation.
        let mut moved = server.clone();
        moved.image = server.image.replace(DIGEST, KERNEL_DIGEST);
        assert!(unit_image(&config, &moved).unwrap().is_none());
        let mut unpinned = server.clone();
        unpinned.image = "ghcr.io/divvun/cicada-server:latest".into();
        assert!(unit_image(&config, &unpinned).is_err());

        let good: Meta = serde_json::from_slice(&fs::read(dir.join(META)).unwrap()).unwrap();
        // A pinned index converts a manifest with another digest.
        let index = Meta {
            image: format!("ghcr.io/divvun/cicada-server@{KERNEL_DIGEST}"),
            ..good.clone()
        };
        write_meta(&dir, &index);
        unit_image(&config, server).unwrap().unwrap();

        let mismatched = [
            Meta {
                reference: None,
                ..good.clone()
            },
            Meta {
                reference: Some(format!("ghcr.io/divvun/cicada-ui@{DIGEST}")),
                ..good.clone()
            },
            Meta {
                image: format!("ghcr.io/divvun/cicada-ui@{DIGEST}"),
                ..good.clone()
            },
            Meta {
                local: Some(images::Local {
                    source: "/vm".into(),
                    imported_at: 0,
                }),
                ..good.clone()
            },
        ];
        for meta in mismatched {
            write_meta(&dir, &meta);
            assert!(unit_image(&config, server).is_err(), "{meta:?}");
        }
        fs::write(dir.join(META), b"{").unwrap();
        assert!(unit_image(&config, server).is_err());
        write_meta(&dir, &good);
        fs::remove_file(dir.join(ROOTFS_FILE)).unwrap();
        fs::write(dir.join(images::KERNEL_FILE), b"\x7fELF").unwrap();
        let e = format!("{:#}", unit_image(&config, server).unwrap_err());
        assert!(e.contains(ROOTFS_FILE), "{e}");

        // Still converting: the record comes last.
        fs::remove_file(dir.join(META)).unwrap();
        assert!(unit_image(&config, server).unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn no_stack_name_reaches_the_store() {
        let state = Path::new("/var/lib/arsonist");
        let store = store_dir(state);
        let name = store.file_name().unwrap().to_str().unwrap();
        assert!(!crate::config::valid_pool_name(name), "{name}");
        assert_ne!(store, stacks_dir(state).join("images"));
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn pulls_convert_each_missing_pin_once() {
        let root = temp_dir("store-pull");
        let store = root.join("images");
        let stack = stack();
        let (pins, refused) = stack_pins(&kernel(), &stack, Platform::LinuxAmd64);
        assert!(refused.is_empty(), "{refused:?}");
        // The kernel, then fdb, garage (a service and a job), server, ui.
        assert_eq!(pins.len(), 5);
        assert_eq!(pins[0].payload, Payload::Kernel);
        assert!(pins[1..].iter().all(|p| p.payload == Payload::Rootfs));

        let mut converted = vec![];
        let mut counting = |pin: &Pin, dir: &Path| {
            converted.push(pin.image.clone());
            fake_convert(pin, dir)
        };
        assert!(convert_missing(&store, &pins[..2], &mut counting).is_empty());
        assert!(convert_missing(&store, &pins, &mut counting).is_empty());
        assert!(convert_missing(&store, &pins, &mut counting).is_empty());
        let images: Vec<String> = pins.iter().map(|p| p.image.clone()).collect();
        assert_eq!(converted, images);
        for pin in &pins {
            lookup(&store, pin).unwrap().unwrap();
        }

        // A tampered generation is converted again; a failure does not stop
        // the rest.
        write_meta(&pins[2].dir(&store), &Meta::default());
        fs::remove_dir_all(pins[3].dir(&store)).unwrap();
        fs::remove_dir_all(pins[4].dir(&store)).unwrap();
        let mut attempts = vec![];
        let mut flaky = |pin: &Pin, dir: &Path| {
            attempts.push(pin.image.clone());
            if !pin.image.contains("cicada-server") {
                return fake_convert(pin, dir);
            }
            images::complete(
                dir,
                &pin.hex,
                &pinned_name(pin),
                &pin.canonical,
                &mut |staging| {
                    fake_build(pin, staging)?;
                    bail!("mkfs.erofs exited with 1")
                },
            )
            .map(drop)
        };
        let failures = convert_missing(&store, &pins, &mut flaky);
        assert_eq!(failures, [pins[3].image.clone()]);
        assert_eq!(attempts, images[2..]);
        assert!(lookup(&store, &pins[3]).unwrap().is_none());
        lookup(&store, &pins[2]).unwrap().unwrap();
        lookup(&store, &pins[4]).unwrap().unwrap();
        let entries = fs::read_dir(store.join(pins[3].key())).unwrap().count();
        assert_eq!(entries, 0, "a failed conversion leaves no staging");

        let mut silent = |_: &Pin, _: &Path| Ok(());
        fs::remove_dir_all(pins[4].dir(&store)).unwrap();
        assert_eq!(
            convert_missing(&store, &pins[4..], &mut silent),
            [pins[4].image.clone()]
        );

        let mut odd = stack.clone();
        odd.services["ui"].image = kernel();
        odd.jobs["garage-layout"].image = "ghcr.io/a/b:latest".into();
        let (pins, refused) = stack_pins(&kernel(), &odd, Platform::LinuxAmd64);
        assert_eq!(pins.len(), 4);
        assert_eq!(refused, ["services.ui.image", "jobs.garage-layout.image"]);
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn pulls_use_the_host_auth_file() {
        let root = temp_dir("store-auth");
        let config = config_in(&root);
        let store = store_dir(&config.state_dir);
        let stack = stack();
        let (pins, _) = stack_pins(
            &config.stacks().unwrap().kernel,
            &stack,
            Platform::LinuxAmd64,
        );
        for pin in &pins {
            plant(&store, pin);
        }
        // Everything converted: nothing to pull, so no registry is asked.
        pull_stack(&config, &stack).unwrap();
        fs::write(&config.images.auth_file, b"not json").unwrap();
        let e = format!("{:#}", pull_stack(&config, &stack).unwrap_err());
        assert!(
            e.contains(&*config.images.auth_file.to_string_lossy()),
            "{e}"
        );
        fs::write(&config.images.auth_file, br#"{"auths":{}}"#).unwrap();
        pull_stack(&config, &stack).unwrap();
        assert!(!config.state_dir.join("images").exists());
        assert!(!config.state_dir.join("images.lock").exists());
        assert!(!config.state_dir.join("kernel").exists());
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:stack.images/test]
    #[test]
    fn the_store_keeps_exactly_what_is_pinned() {
        let root = temp_dir("store-prune");
        let config = config_in(&root);
        let store = store_dir(&config.state_dir);
        let kernel = Pin::new(&kernel(), Payload::Kernel, Platform::LinuxAmd64).unwrap();
        let digests = [DIGEST, KERNEL_DIGEST];
        let images: Vec<String> = (0..4)
            .flat_map(|r| digests.map(|d| format!("ghcr.io/example/r{r}@{d}")))
            .collect();
        let pool_image = format!("ghcr.io/example/r0@{DIGEST}");
        let pool = images::image_dir(&config, &pool_image, Platform::LinuxAmd64).join("abc");
        fs::create_dir_all(&pool).unwrap();
        let mut rng = Rng::new(17);
        let mut present: HashSet<&str> = HashSet::new();
        for round in 0..40 {
            for image in images.iter().filter(|_| rng.chance(60)) {
                let pin = Pin::new(image, Payload::Rootfs, Platform::LinuxAmd64).unwrap();
                let dir = plant(&store, &pin);
                fs::create_dir_all(dir.with_extension("partial")).unwrap();
                present.insert(image);
            }
            plant(&store, &kernel);
            fs::write(store.join("stray"), b"").unwrap();
            let pinned: Vec<&str> = images
                .iter()
                .filter(|_| rng.chance(40))
                .map(String::as_str)
                .collect();
            keep_only(&config, pinned.iter().copied()).unwrap();
            present.retain(|image| pinned.contains(image));
            let mut expected: HashSet<PathBuf> = present
                .iter()
                .map(|i| {
                    Pin::new(i, Payload::Rootfs, Platform::LinuxAmd64)
                        .unwrap()
                        .dir(&store)
                })
                .collect();
            expected.insert(kernel.dir(&store));
            let mut kept = HashSet::new();
            for key in fs::read_dir(&store).unwrap() {
                for generation in fs::read_dir(key.unwrap().path()).unwrap() {
                    kept.insert(generation.unwrap().path());
                }
            }
            assert_eq!(kept, expected, "round {round}");
        }
        assert!(pool.is_dir(), "pruning reached a pool image");

        // A running boot's hard links outlive its generation.
        let pin = Pin::new(&images[1], Payload::Rootfs, Platform::LinuxAmd64).unwrap();
        let dir = plant(&store, &pin);
        let jailed = root.join("jailed-rootfs");
        fs::hard_link(dir.join(ROOTFS_FILE), &jailed).unwrap();
        let e = keep_only(&config, [images[1].as_str(), "ghcr.io/a/b:1"]);
        assert!(e.is_err());
        assert!(dir.is_dir(), "a refused prune removed something");
        keep_only(&config, []).unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read(&jailed).unwrap(), images[1].as_bytes());
        assert!(stack_kernel(&config).unwrap().is_some());
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:stack.images.local/test]
    #[test]
    fn stacks_resolve_stage_and_prune_local_images() -> Result<()> {
        struct Facts {
            accepts_unpinned_and_pinned_local: bool,
            rejects_bad_local_and_unpinned_remote: bool,
            resolves_to_new_digest_on_rebuild: bool,
            stages_without_registry_and_preserves_meta: bool,
            prunes_superseded_local_generation: bool,
            refuses_missing_or_non_linux_local: bool,
        }

        fn produce() -> Facts {
            let root = temp_dir("store-local");
            let config = config_in(&root);
            let store = store_dir(&config.state_dir);
            let platform = stacks_platform(&config).unwrap();

            let hex1 = "1111111111111111111111111111111111111111111111111111111111111111";
            let hex2 = "2222222222222222222222222222222222222222222222222222222222222222";
            let kpin = Pin::new(&kernel(), Payload::Kernel, platform).unwrap();
            plant(&store, &kpin);

            let accepts_unpinned_and_pinned_local = check_unit_image("local/kahvi-server").is_ok()
                && check_unit_image("local/kahvi-server:dev").is_ok()
                && check_unit_image(&format!("local/kahvi-server@sha256:{hex1}")).is_ok();
            let rejects_bad_local_and_unpinned_remote = check_unit_image("local/").is_err()
                && check_unit_image("local/kahvi-server@sha256:abc").is_err()
                && check_unit_image("ghcr.io/a/b:latest").is_err()
                && check_pinned("local/kahvi-server").is_err();

            let stack_toml = "name = \"dev\"\n[services.app]\nimage = \"local/kahvi-server\"\n";
            let mut s1 = Stack::parse(stack_toml, Path::new("/dev/stack.toml")).unwrap();
            let missing_err = resolve_local_images(&config, &mut s1).is_err();

            let publish_fake = |hex: &str, rootfs_bytes: Option<&[u8]>, ver_env: &str| {
                let local_ref = "local/kahvi-server";
                let pinned = format!("{local_ref}@import:{hex}");
                let dir = images::image_dir(&config, local_ref, platform);
                images::publish(&dir, hex, &pinned, local_ref, &mut |staging| {
                    if let Some(bytes) = rootfs_bytes {
                        fs::write(staging.join(ROOTFS_FILE), bytes)?;
                    }
                    Ok(Meta {
                        image: pinned.clone(),
                        reference: Some(local_ref.into()),
                        platform: Some(platform),
                        env: vec![("VER".into(), ver_env.into())],
                        entrypoint: vec!["/usr/local/bin/kahvi-server".into()],
                        user: Some("10001:10001".into()),
                        working_dir: Some("/var/lib/kahvi".into()),
                        local: Some(images::Local {
                            source: PathBuf::from("/src/image.styx"),
                            imported_at: 1,
                        }),
                        ..Default::default()
                    })
                })
                .unwrap();
            };

            publish_fake(hex1, None, "0");
            let no_rootfs_err = resolve_local_images(&config, &mut s1).is_err();
            let refuses_missing_or_non_linux_local = missing_err && no_rootfs_err;

            fs::remove_dir_all(images::image_dir(&config, "local/kahvi-server", platform)).unwrap();
            publish_fake(hex1, Some(b"EROFS-V1"), "v1");
            resolve_local_images(&config, &mut s1).unwrap();
            let pinned1 = format!("local/kahvi-server@sha256:{hex1}");
            pull_stack(&config, &s1).unwrap();
            let loaded1 = unit_image(&config, &s1.services["app"])
                .unwrap()
                .expect("staged v1");
            let stages_without_registry_and_preserves_meta = s1.services["app"].image == pinned1
                && fs::read(loaded1.dir.join(ROOTFS_FILE)).unwrap() == b"EROFS-V1"
                && loaded1.meta.user.as_deref() == Some("10001:10001")
                && loaded1.meta.env.contains(&("VER".into(), "v1".into()));

            publish_fake(hex2, Some(b"EROFS-V2"), "v2");
            let mut s2 = Stack::parse(stack_toml, Path::new("/dev/stack.toml")).unwrap();
            resolve_local_images(&config, &mut s2).unwrap();
            let pinned2 = format!("local/kahvi-server@sha256:{hex2}");
            let resolves_to_new_digest_on_rebuild =
                s2.services["app"].image == pinned2 && s1.services["app"].image != pinned2;
            pull_stack(&config, &s2).unwrap();
            keep_only(&config, [pinned2.as_str()]).unwrap();
            let prunes_superseded_local_generation =
                unit_image(&config, &s1.services["app"]).unwrap().is_none()
                    && unit_image(&config, &s2.services["app"]).unwrap().is_some();

            fs::remove_dir_all(root).unwrap();
            Facts {
                accepts_unpinned_and_pinned_local,
                rejects_bad_local_and_unpinned_remote,
                resolves_to_new_digest_on_rebuild,
                stages_without_registry_and_preserves_meta,
                prunes_superseded_local_generation,
                refuses_missing_or_non_linux_local,
            }
        }

        fn check(
            Facts {
                accepts_unpinned_and_pinned_local,
                rejects_bad_local_and_unpinned_remote,
                resolves_to_new_digest_on_rebuild,
                stages_without_registry_and_preserves_meta,
                prunes_superseded_local_generation,
                refuses_missing_or_non_linux_local,
            }: Facts,
        ) -> Result<()> {
            ensure!(accepts_unpinned_and_pinned_local);
            ensure!(rejects_bad_local_and_unpinned_remote);
            ensure!(resolves_to_new_digest_on_rebuild);
            ensure!(stages_without_registry_and_preserves_meta);
            ensure!(prunes_superseded_local_generation);
            ensure!(refuses_missing_or_non_linux_local);
            Ok(())
        }

        check(produce())
    }
}
