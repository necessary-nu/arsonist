//! What a build takes from the machine it runs on.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::image::AssembledPlatformImage;
use super::step::StepRunner;

/// An image published into the machine's own store by `--load`.
// [spec:ars:req:build.load]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedImage {
    /// What sandboxes and stacks run it by, `local/<image>`.
    pub name: String,
    /// The generation published, pinned by digest.
    pub image: String,
}

pub trait BuildHost {
    /// A runner that gives each step a microVM of its own, keeping its
    /// caches under `cache_root` for the store `store_key`; none if this
    /// machine cannot boot one. Where a kernel is all it lacks, it pulls
    /// one if `pull_kernel`, and an error is why that pull failed.
    // [spec:ars:req:build.step.isolation]
    fn vm_runner(
        &self,
        store_key: &str,
        cache_root: &Path,
        pull_kernel: bool,
    ) -> Result<Option<Box<dyn StepRunner>>>;

    /// Publishes `assembled`, built from the recipe at `source_path`, as
    /// `local/<image_name>`. `layer_blobs` are its layers, lowest first.
    // [spec:ars:req:build.load]
    fn load_image(
        &self,
        image_name: &str,
        assembled: &AssembledPlatformImage,
        layer_blobs: &[PathBuf],
        source_path: &Path,
    ) -> Result<LoadedImage>;
}

/// A machine that boots no microVM and stores no image.
#[cfg(test)]
pub(crate) struct BareHost;

#[cfg(test)]
impl BuildHost for BareHost {
    fn vm_runner(&self, _: &str, _: &Path, _: bool) -> Result<Option<Box<dyn StepRunner>>> {
        Ok(None)
    }

    fn load_image(
        &self,
        image_name: &str,
        _: &AssembledPlatformImage,
        _: &[PathBuf],
        _: &Path,
    ) -> Result<LoadedImage> {
        anyhow::bail!("no store to load {image_name} into")
    }
}
