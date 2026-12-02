use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Instant, SystemTime},
};

use anyhow::{Context, Result, ensure};

use super::{META, Meta, Version, current_version};
use crate::{
    info,
    registry::{Client, Platform, Reference, Resolved, valid_digest},
};

const VERSIONS_KEPT: usize = 2;
type Build<'a> = &'a mut dyn FnMut(&mut Client, &Reference, &Resolved, &Path) -> Result<Meta>;

pub(super) fn update(client: &mut Client, dir: &Path, image: &str, build: Build) -> Result<bool> {
    let reference = Reference::parse(image)?;
    let resolved = client.resolve(&reference)?;
    let pinned = reference.pinned(&resolved.digest);
    publish(dir, &pinned, &resolved.digest, client.platform, |partial| {
        build(client, &reference, &resolved, partial)
    })
}

// [spec:ars:req:images.versions]
// [spec:ars:req:crabapple.images.bundle]
fn publish(
    dir: &Path,
    pinned: &str,
    digest: &str,
    platform: Platform,
    build: impl FnOnce(&Path) -> Result<Meta>,
) -> Result<bool> {
    ensure!(valid_digest(digest), "invalid generation digest");
    let hex = &digest[7..];
    let version_dir = dir.join(hex);
    if let Some(current) = current_version(dir)?
        && current.dir == version_dir
    {
        validate(&current, pinned, platform)?;
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    if !version_dir.join(META).exists() {
        let partial = dir.join(format!("{hex}.partial"));
        if partial.try_exists()? {
            fs::remove_dir_all(&partial)?;
        }
        fs::create_dir(&partial)?;
        if platform == Platform::MacosArm64 {
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o700))?;
        }
        info!("converting {pinned}");
        let started = Instant::now();
        let meta = build(&partial)?;
        let bytes = serde_json::to_vec_pretty(&meta)?;
        let mut file = File::create(partial.join(META))?;
        file.write_all(&bytes)?;
        if platform == Platform::MacosArm64 {
            ensure!(
                bytes.len() <= 64 * 1024,
                "macOS image metadata exceeds 64 KiB"
            );
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        file.sync_all()?;
        validate(
            &Version {
                dir: partial.clone(),
                meta,
            },
            pinned,
            platform,
        )?;
        File::open(&partial)?.sync_all()?;
        fs::rename(&partial, &version_dir)?;
        info!("converted {pinned} in {}s", started.elapsed().as_secs());
    } else {
        let meta = serde_json::from_slice(&fs::read(version_dir.join(META))?)?;
        validate(
            &Version {
                dir: version_dir,
                meta,
            },
            pinned,
            platform,
        )?;
    }
    let next = dir.join("current.next");
    match fs::remove_file(&next) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    std::os::unix::fs::symlink(hex, &next)?;
    fs::rename(&next, dir.join("current"))?;
    File::open(dir)?.sync_all()?;
    info!("{}: current is now {digest}", dir.display());
    prune(dir)?;
    Ok(true)
}

fn validate(version: &Version, pinned: &str, platform: Platform) -> Result<()> {
    ensure!(
        version.meta.image == pinned,
        "generation metadata does not match its registry digest"
    );
    match platform {
        Platform::LinuxAmd64 => ensure!(
            version.meta.macos.is_none(),
            "Linux image has macOS metadata"
        ),
        Platform::MacosArm64 => {
            version
                .meta
                .macos
                .as_ref()
                .context("macOS image lacks platform metadata")?
                .validate()?;
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            crate::apple::image::Generation::open(version)?.check_host()?;
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            anyhow::bail!("macOS image publication requires an Apple silicon macOS host");
        }
    }
    Ok(())
}

// Linux boots retain hard links; macOS preparation pins sources until private clones exist.
// [spec:ars:req:images.versions.retention]
fn prune(dir: &Path) -> Result<()> {
    let current = fs::read_link(dir.join("current"))?;
    let mut versions: Vec<(SystemTime, String)> = vec![];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".partial") {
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
            info!("removing {}", dir.join(&name).display());
            fs::remove_dir_all(dir.join(&name))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
