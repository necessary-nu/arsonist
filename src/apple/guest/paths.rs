use std::{
    fs::File,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    sys::stat::{Mode, mkdirat},
};

use super::inputs::archive::directory;

pub(super) fn validate(paths: &[String]) -> Result<()> {
    for (index, path) in paths.iter().enumerate() {
        let path = Path::new(path);
        ensure!(
            path.is_absolute()
                && path.file_name().is_some()
                && path
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
            "invalid guest destination"
        );
        ensure!(
            !paths[..index]
                .iter()
                .any(|other| path.starts_with(other) || Path::new(other).starts_with(path)),
            "guest destinations overlap"
        );
    }
    Ok(())
}

pub(super) fn prepare(paths: &[String], protected: &[&Path]) -> Result<Vec<(PathBuf, File)>> {
    validate(paths)?;
    let mut destinations = vec![];
    for path in paths {
        let destination = resolve(Path::new(path))?;
        for protected in protected {
            ensure!(
                !destination.starts_with(protected) && !protected.starts_with(&destination),
                "guest destination overlaps the bootstrap or cache volume"
            );
        }
        ensure!(
            !destinations.iter().any(
                |(other, _): &(PathBuf, File)| destination.starts_with(other)
                    || other.starts_with(&destination)
            ),
            "guest destinations overlap"
        );
        let mut parent = File::open("/")?;
        for component in destination.parent().unwrap().components() {
            let Component::Normal(name) = component else {
                continue;
            };
            match mkdirat(&parent, name, Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(error) => return Err(error.into()),
            }
            parent = directory(&parent, name)?;
        }
        destinations.push((destination, parent));
    }
    Ok(destinations)
}

fn resolve(path: &Path) -> Result<PathBuf> {
    let mut parent = path.parent().context("guest destination has no parent")?;
    let mut missing = vec![];
    while !parent.try_exists()? {
        missing.push(parent.file_name().context("guest parent has no name")?);
        parent = parent.parent().context("guest parent is missing")?;
    }
    let mut resolved = parent.canonicalize()?;
    for name in missing.into_iter().rev() {
        resolved.push(name);
    }
    resolved.push(path.file_name().context("guest destination has no name")?);
    Ok(resolved)
}
