//! The host's mesh key: one Ed25519 secret in a file only root may read,
//! whose public half, as an iroh EndpointId, is the host's identity. The
//! file holds the secret as 64 lowercase hex digits and a newline.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail};
use iroh::SecretKey;

use crate::mesh::config::EndpointId;

/// The EndpointId of `key`, as `[mesh.hosts]` spells it.
pub fn endpoint_id(key: &SecretKey) -> EndpointId {
    key.public()
        .to_string()
        .parse()
        .expect("iroh displays a public key as 64 lowercase hex digits")
}

fn encode(key: &SecretKey) -> String {
    let mut text: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    text.push('\n');
    text
}

fn decode(text: &str) -> Option<SecretKey> {
    let digits = text.strip_suffix('\n').unwrap_or(text);
    let id: EndpointId = digits.parse().ok()?;
    Some(SecretKey::from_bytes(id.as_bytes()))
}

/// `arsonist mesh init`: creates a new key at `path`, readable only by its
/// owner, and returns its EndpointId. An existing file, key or not, is
/// never replaced.
// [spec:ars:req:mesh.key]
pub fn init(path: &Path) -> Result<EndpointId> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    let key = SecretKey::generate();
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => bail!(
            "{} already exists; `arsonist mesh init` never replaces a mesh key",
            path.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    };
    file.write_all(encode(&key).as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(endpoint_id(&key))
}

/// Reads the key at `path`, which must be a regular file owned by `owner`
/// that no one else may read or write.
// [spec:ars:req:mesh.key]
pub(crate) fn load_owned_by(path: &Path, owner: u32) -> Result<SecretKey> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| {
            format!(
                "opening the mesh key {}; `arsonist mesh init` creates it",
                path.display()
            )
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("the mesh key {} is not a regular file", path.display());
    }
    if meta.uid() != owner || meta.mode() & 0o077 != 0 {
        bail!(
            "the mesh key {} must be readable only by root (owner {}, mode {:o})",
            path.display(),
            meta.uid(),
            meta.mode() & 0o7777
        );
    }
    let mut text = String::new();
    file.take(128)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    decode(&text).with_context(|| {
        format!(
            "{} does not hold a mesh key: 64 lowercase hex digits",
            path.display()
        )
    })
}

/// The host's key, from a root-only file.
// [spec:ars:req:mesh.key]
pub fn load(path: &Path) -> Result<SecretKey> {
    load_owned_by(path, 0)
}

#[cfg(test)]
mod tests;
