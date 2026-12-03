use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    process::Command,
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    config::Config,
    images::{self, Meta},
};

pub fn fingerprint(path: &Path) -> (u64, u64, i64, i64) {
    let m = fs::metadata(path).unwrap();
    (m.ino(), m.len(), m.mtime(), m.mtime_nsec())
}

pub fn publish(config: &Config, source: &Path) -> Result<Meta> {
    let name = &config.pools[0].image;
    let directory = images::image_dir(config, name);
    let generation = directory.join("b".repeat(64));
    fs::create_dir_all(&generation)?;
    for name in ["disk.img", "nvram.bin"] {
        ensure!(
            Command::new("/bin/cp")
                .arg("-c")
                .arg(source.join(name))
                .arg(generation.join(name))
                .status()?
                .success(),
            "cloning fixture failed"
        );
        fs::set_permissions(generation.join(name), fs::Permissions::from_mode(0o444))?;
    }
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json"))?)?;
    let metadata = Meta {
        image: format!("{name}@synthetic"),
        env: vec![],
        macos: Some(images::macos::Metadata {
            format_version: 1,
            hardware_model: original["hardwareModel"]
                .as_str()
                .context("missing hardware model")?
                .into(),
            minimum_host_version: "26.0".into(),
        }),
    };
    fs::write(
        generation.join("image.json"),
        serde_json::to_vec(&metadata)?,
    )?;
    fs::set_permissions(
        generation.join("image.json"),
        fs::Permissions::from_mode(0o444),
    )?;
    symlink(generation.file_name().unwrap(), directory.join("current"))?;
    Ok(metadata)
}
