//! The slot's cache disk: a raw image holding one APFS volume, kept in the
//! slot's sandbox container from boot to boot. The guest mounts it, and
//! empties it itself once it is too full; the host only ever replaces it.

use std::{fs, io, path::Path};

use anyhow::{Context, Result};
use serde_json::Value;

use super::protocol::{CACHE_DATA, CACHE_VOLUME};
use crate::{cmd::Cmd, info, slot::cache::Policy};

pub const DISK: &str = "cache.img";

// [spec:ars:req:crabapple.isolation.cache]
// [spec:ars:sem:runtime.slots.cache]
pub fn prepare(disk: &Path, policy: &Policy) -> Result<()> {
    let marker = disk.with_extension("image");
    let existing = fs::metadata(disk).ok().map(|meta| meta.len());
    let made_for = fs::read_to_string(&marker).unwrap_or_default();
    let Some(reason) = policy.identity(existing, &made_for) else {
        return Ok(());
    };
    info!("making a new cache disk at {}: {reason}", disk.display());
    match fs::remove_file(disk) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    create_apfs(disk, policy.bytes, CACHE_VOLUME)?;
    fs::write(marker, format!("{}\n", policy.image))?;
    Ok(())
}

pub(crate) fn create_apfs(disk: &Path, bytes: u64, volume_name: &str) -> Result<()> {
    Cmd::new("/usr/sbin/diskutil")
        .args([
            "image", "create", "blank", "--format", "RAW", "--fs", "APFS",
        ])
        .arg("--size")
        .arg(bytes.to_string())
        .args(["--volumeName", volume_name])
        .arg(disk)
        .run()?;
    // A new volume's root is root's, and the guest's user is not. Mount it
    // here, ignoring ownership, to make it a directory anyone can write.
    let attached = plist(
        Cmd::new("/usr/bin/hdiutil")
            .args(["attach", "-nomount", "-noverify", "-noautofsck", "-plist"])
            .arg(disk),
    )?;
    let entities = attached["system-entities"]
        .as_array()
        .context("hdiutil attach listed no devices")?;
    let device = |pick: &dyn Fn(&Value) -> bool| {
        entities
            .iter()
            .find(|e| pick(e))
            .and_then(|e| e["dev-entry"].as_str())
            .map(String::from)
    };
    let whole = device(&|e| e["content-hint"] == "GUID_partition_scheme")
        .context("the new cache disk has no partition map")?;
    let result = (|| {
        let volume = device(&|e| e["volume-kind"] == "apfs")
            .context("the new cache disk has no APFS volume")?;
        let mount = nix::unistd::mkdtemp(&disk.with_extension("mount.XXXXXX"))?;
        Cmd::new("/usr/sbin/diskutil")
            .args(["mount", "-mountOptions", "noowners", "-mountPoint"])
            .arg(&mount)
            .arg(&volume)
            .run()?;
        let data = mount.join(CACHE_DATA);
        let made = fs::create_dir(&data)
            .and_then(|()| {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&data, fs::Permissions::from_mode(0o1777))
            })
            .with_context(|| format!("making {}", data.display()));
        Cmd::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg(&volume)
            .run()?;
        fs::remove_dir(&mount)?;
        made
    })();
    Cmd::new("/usr/bin/hdiutil")
        .arg("detach")
        .arg(&whole)
        .run()?;
    result
}

fn plist(command: Cmd) -> Result<Value> {
    let xml = command.run()?.stdout;
    let json = Cmd::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(xml.into_bytes())
        .run()?
        .stdout;
    Ok(serde_json::from_str(&json)?)
}
