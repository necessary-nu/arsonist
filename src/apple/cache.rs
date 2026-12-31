//! The slot's cache disk: a raw image holding one APFS volume, kept in the
//! slot's sandbox container from boot to boot. The guest mounts it, and
//! empties it itself once it is too full; the host only ever replaces it.

use std::{fs, io, path::Path};

use anyhow::Result;

use super::protocol::CACHE_VOLUME;
use crate::{disks::apfs, info, slot::cache::Policy};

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
    apfs::create(disk, policy.bytes, CACHE_VOLUME)?;
    fs::write(marker, format!("{}\n", policy.image))?;
    Ok(())
}
