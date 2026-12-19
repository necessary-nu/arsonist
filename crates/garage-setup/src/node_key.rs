//! `garage-setup node-key`: a Garage node's key, made before the node first
//! starts.
//!
//! Garage keeps its node key in `node_key` in its metadata directory: an
//! Ed25519 secret key as libsodium writes it, 64 bytes, the 32-byte seed
//! and then the public key. The public key, in hex, is the node's ID, which
//! a peer must know to dial it. Garage makes the file at its first start
//! when it is absent. A cluster's stack binds a host secret there instead,
//! so the ID is known before the node first starts and the setup file can
//! name every node by it. A node that loses its metadata volume comes back
//! under the same ID.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

/// The length of a node key file: the seed, then the public key.
const KEY_LEN: usize = 64;

/// Makes the key file unless it exists, and answers the node ID either
/// way, with whether this run made it. No error carries the key.
// [spec:ars:req:garage.setup.node-key]
pub fn node_key(file: &Path) -> Result<(String, bool), String> {
    if std::fs::symlink_metadata(file).is_ok() {
        Ok((read(file)?, false))
    } else {
        Ok((make(file)?, true))
    }
}

/// A new key: 32 random bytes as its seed, written with its public key to
/// `file`, which must not exist yet. Answers the node ID.
fn make(file: &Path) -> Result<String, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| format!("no random bytes for the key: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes[..32].copy_from_slice(seed.as_ref());
    bytes[32..].copy_from_slice(key.verifying_key().as_bytes());
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|e| format!("making {}: {e}", file.display()))?;
    out.write_all(bytes.as_ref())
        .and_then(|()| out.sync_all())
        .map_err(|e| format!("writing {}: {e}", file.display()))?;
    Ok(hex::encode(key.verifying_key().as_bytes()))
}

/// The node ID of the key in `file`, a private file holding a node key
/// whose public half is its seed's.
fn read(file: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", file.display()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} has mode {mode:o}: a node key gives its group and others no access",
            file.display()
        ));
    }
    let bytes = Zeroizing::new(
        std::fs::read(file).map_err(|e| format!("reading {}: {e}", file.display()))?,
    );
    id_of(&bytes).map_err(|why| format!("{} is not a Garage node key: {why}", file.display()))
}

/// The node ID a node key's bytes give, or why they are no node key.
// [spec:ars:req:garage.setup.node-key]
fn id_of(bytes: &[u8]) -> Result<String, String> {
    let (Ok(seed), Ok(public)) = (
        <[u8; 32]>::try_from(bytes.get(..32).unwrap_or_default()),
        <[u8; 32]>::try_from(bytes.get(32..).unwrap_or_default()),
    ) else {
        return Err(format!("{} bytes, where a key has {KEY_LEN}", bytes.len()));
    };
    let seed = Zeroizing::new(seed);
    let key = SigningKey::from_bytes(&seed);
    if key.verifying_key().as_bytes() != &public {
        return Err("its public half is not its seed's".into());
    }
    Ok(hex::encode(public))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{holds, scratch};

    // A first run makes a private 64-byte key, the seed and its public
    // half, and answers the public half as the node ID; a second run reads
    // it back and answers the same ID, leaving the file as it was.
    // [spec:ars:req:garage.setup.node-key/test]
    #[test]
    fn a_key_is_made_once_and_read_after() -> Result<(), String> {
        struct Made {
            first: Result<(String, bool), String>,
            bytes: Vec<u8>,
            mode: u32,
            second: Result<(String, bool), String>,
            bytes_after: Vec<u8>,
        }
        fn make_twice() -> Made {
            let dir = scratch("node-key-made");
            let file = dir.join("garage-node-key");
            let first = node_key(&file);
            let bytes = std::fs::read(&file).unwrap_or_default();
            let mode = std::fs::metadata(&file).map_or(0, |m| m.permissions().mode() & 0o777);
            let second = node_key(&file);
            let bytes_after = std::fs::read(&file).unwrap_or_default();
            std::fs::remove_dir_all(&dir).ok();
            Made {
                first,
                bytes,
                mode,
                second,
                bytes_after,
            }
        }
        fn made_once(
            Made {
                first,
                bytes,
                mode,
                second,
                bytes_after,
            }: Made,
        ) -> Result<(), String> {
            let ((id, made), (again, made_again)) = (first?, second?);
            holds(made && !made_again, "only the first run made the key")?;
            holds(
                bytes.len() == KEY_LEN && bytes.get(32..).map(hex::encode) == Some(id.clone()),
                format!("{} bytes, ID {id}", bytes.len()),
            )?;
            holds(mode == 0o600, format!("mode {mode:o}"))?;
            holds(again == id, format!("the second run: {again}"))?;
            holds(bytes_after == bytes, "the second run changed the key")
        }
        made_once(make_twice())
    }

    // The ID is the public key of the seed, as libsodium's key file holds
    // it: RFC 8032's first test vector.
    // [spec:ars:req:garage.setup.node-key/test]
    #[test]
    fn the_id_is_the_seeds_public_key() -> Result<(), String> {
        const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        struct Ids {
            vector: Result<String, String>,
            flipped: Result<String, String>,
            seed_alone: Result<String, String>,
        }
        fn read_ids() -> Ids {
            let seed =
                hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                    .unwrap_or_default();
            let mut bytes = seed.clone();
            bytes.extend(hex::decode(PUBLIC).unwrap_or_default());
            let vector = id_of(&bytes);
            if let Some(last) = bytes.last_mut() {
                *last ^= 1;
            }
            Ids {
                vector,
                flipped: id_of(&bytes),
                seed_alone: id_of(&seed),
            }
        }
        fn the_vectors_public_key(
            Ids {
                vector,
                flipped,
                seed_alone,
            }: Ids,
        ) -> Result<(), String> {
            holds(vector.as_deref() == Ok(PUBLIC), format!("{vector:?}"))?;
            holds(
                flipped.is_err_and(|e| e.contains("not its seed's")),
                "a key whose public half is not its seed's",
            )?;
            holds(
                seed_alone.is_err_and(|e| e.contains("32 bytes")),
                "a seed alone",
            )
        }
        the_vectors_public_key(read_ids())
    }

    // A file that is no node key, or that others may read, is refused and
    // left alone.
    // [spec:ars:req:garage.setup.node-key/test]
    #[test]
    fn a_foreign_file_is_refused_unchanged() -> Result<(), String> {
        struct Foreign {
            not_a_key: Result<(String, bool), String>,
            readable: Result<(String, bool), String>,
            kept: bool,
        }
        fn read_foreign() -> Foreign {
            let dir = scratch("node-key-foreign");
            let file = dir.join("garage-node-key");
            std::fs::write(&file, b"not a key").ok();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).ok();
            let not_a_key = node_key(&file);
            std::fs::remove_file(&file).ok();
            node_key(&file).ok();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).ok();
            let before = std::fs::read(&file).unwrap_or_default();
            let readable = node_key(&file);
            let kept = std::fs::read(&file).is_ok_and(|after| after == before);
            std::fs::remove_dir_all(&dir).ok();
            Foreign {
                not_a_key,
                readable,
                kept,
            }
        }
        fn refused_unchanged(
            Foreign {
                not_a_key,
                readable,
                kept,
            }: Foreign,
        ) -> Result<(), String> {
            holds(
                not_a_key.is_err_and(|e| e.contains("not a Garage node key")),
                "a file that is no key",
            )?;
            holds(
                readable.is_err_and(|e| e.contains("mode 644")),
                "a key others may read",
            )?;
            holds(kept, "a refused key changed")
        }
        refused_unchanged(read_foreign())
    }
}
