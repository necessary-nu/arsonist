use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::renameat,
    sys::stat::{Mode, mkdirat},
    unistd::symlinkat,
};

use super::{inputs::archive::directory, paths};
use crate::{apple::session::protocol::Cache as Manifest, cmd::Cmd, protocol::cache_subdir};

pub(super) struct Cache {
    volume: File,
    _data: File,
}

impl Cache {
    pub fn prepare(manifest: &Manifest, state: &Path, executable: &Path) -> Result<Self> {
        manifest.validate()?;
        paths::validate(&manifest.paths)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let info = loop {
            let info = crate::apple::cache::plist(Cmd::new("/usr/sbin/diskutil").args([
                "info",
                "-plist",
                &manifest.volume_uuid,
            ]));
            if let Ok(info) = info
                && info["MountPoint"].as_str().is_some_and(|p| !p.is_empty())
            {
                break info;
            }
            ensure!(
                Instant::now() < deadline,
                "assigned cache volume did not mount"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        ensure!(
            info["VolumeUUID"]
                .as_str()
                .is_some_and(|uuid| uuid.eq_ignore_ascii_case(&manifest.volume_uuid))
                && info["FilesystemType"] == "apfs"
                && info["WritableVolume"] == true,
            "mounted cache does not match the assigned writable APFS volume"
        );
        let mount = Path::new(info["MountPoint"].as_str().unwrap()).canonicalize()?;
        let volume = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&mount)?;
        ensure!(
            volume.metadata()?.dev() != fs::metadata(state)?.dev(),
            "cache volume must be separate from the private guest root"
        );
        let data = directory(&volume, OsStr::new("data"))?;
        ensure!(
            data.metadata()?.dev() == volume.metadata()?.dev(),
            "cache data changed filesystems"
        );
        bind_paths(
            &manifest.paths,
            &data,
            &mount.join("data"),
            state,
            executable,
        )?;
        Ok(Self {
            volume,
            _data: data,
        })
    }

    pub fn sync(&self) -> Result<()> {
        self.volume.sync_all()?;
        // SAFETY: sync has no pointer arguments and flushes this guest's dirty filesystem data.
        unsafe { libc::sync() };
        Ok(())
    }
}

fn bind_paths(
    paths: &[String],
    data: &File,
    data_path: &Path,
    state: &Path,
    executable: &Path,
) -> Result<()> {
    let state = state.canonicalize()?;
    let executable = executable.canonicalize()?;
    let data_path = data_path.canonicalize()?;
    let destinations = paths::prepare(
        paths,
        &[
            &state,
            &executable,
            data_path.parent().context("missing cache mount")?,
        ],
    )?;
    let state_dir = File::open(&state)?;
    crate::apple::permissions::require_no_acl(&state_dir)?;
    let backup_path = state.join("cache-replaced");
    fs::DirBuilder::new().mode(0o700).create(&backup_path)?;
    let backup = directory(&state_dir, OsStr::new("cache-replaced"))?;
    for (index, ((destination, parent), original)) in
        destinations.into_iter().zip(paths).enumerate()
    {
        ensure!(
            parent.metadata()?.dev() == backup.metadata()?.dev(),
            "cache destination must be on the private guest root filesystem"
        );
        let relative = cache_subdir(original);
        let mut source = data.try_clone()?;
        for component in Path::new(relative).components() {
            let Component::Normal(name) = component else {
                anyhow::bail!("invalid cache path");
            };
            match mkdirat(&source, name, Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(error) => return Err(error.into()),
            }
            source = directory(&source, name)?;
            ensure!(
                source.metadata()?.dev() == data.metadata()?.dev(),
                "cache path changed filesystems"
            );
        }
        let name = destination
            .file_name()
            .context("cache destination has no name")?;
        match renameat(&parent, name, &backup, index.to_string().as_str()) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(error) => return Err(error).context("preserving replaced cache destination"),
        }
        symlinkat(&data_path.join(relative), &parent, name)?;
        parent.sync_all()?;
    }
    backup.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests;
