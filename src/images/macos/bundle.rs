#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use super::Metadata;
use crate::{
    images::{Meta, download_layers, parse_env},
    layers,
    registry::{Client, Platform, Reference, Resolved},
};

mod sparse;

// [spec:ars:req:crabapple.images.bundle]
pub(in crate::images) fn build(
    client: &mut Client,
    reference: &Reference,
    resolved: &Resolved,
    directory: &Path,
) -> Result<Meta> {
    let config = client.image_config(reference, &resolved.manifest)?;
    Platform::MacosArm64.check(&config)?;
    let blobs = download_layers(client, reference, resolved, directory)?;
    let metadata = extract(&blobs, directory)?;
    fs::remove_dir_all(directory.join("blobs"))?;
    Ok(Meta {
        image: reference.pinned(&resolved.digest),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        macos: Some(metadata),
        ..Default::default()
    })
}

fn extract(blobs: &[PathBuf], directory: &Path) -> Result<Metadata> {
    let plan = layers::plan(blobs)?;
    let mut metadata = Limited {
        bytes: vec![],
        limit: 64 * 1024,
    };
    ensure!(
        layers::extract(blobs, &plan, "macos.json", &mut metadata)?,
        "macOS image lacks regular /macos.json"
    );
    let metadata: Metadata =
        serde_json::from_slice(&metadata.bytes).context("invalid /macos.json")?;
    ensure!(
        !metadata.hardware_model.is_empty(),
        "/macos.json has no hardware_model"
    );
    for name in ["disk.img", "nvram.bin"] {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let file = options.open(directory.join(name))?;
        let mut output = sparse::Sparse::new(file);
        ensure!(
            layers::extract(blobs, &plan, name, &mut output)?,
            "macOS image lacks regular /{name}"
        );
        let file = output.finish()?;
        ensure!(file.metadata()?.len() > 0, "macOS /{name} is empty");
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o444))?;
        file.sync_all()?;
    }
    Ok(metadata)
}

struct Limited {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("macOS metadata exceeds limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
