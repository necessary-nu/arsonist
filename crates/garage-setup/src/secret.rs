//! The files the setup reads secrets and key IDs from: regular files, read
//! whole and trimmed, a secret's private to its owner
//! ([spec:ars:req:garage.setup.file]).

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

/// More than any key ID, secret or token Garage uses.
const MAX_LEN: u64 = 4096;

/// A secret file's contents, trimmed. No error carries them.
pub fn read_private(path: &Path) -> Result<String, String> {
    read(path, true)
}

/// A file that names something, such as a key ID, trimmed.
pub fn read_plain(path: &Path) -> Result<String, String> {
    read(path, false)
}

fn read(path: &Path, private: bool) -> Result<String, String> {
    let what = path.display();
    // Checked before the open as well as after, so that a FIFO cannot stall
    // the open itself.
    let meta = std::fs::metadata(path).map_err(|e| format!("reading {what}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("reading {what}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("reading {what}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    if private && meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{what} has mode {:o}: a secret file gives its group and others no access",
            meta.permissions().mode() & 0o777
        ));
    }
    if meta.len() > MAX_LEN {
        return Err(format!("{what} is larger than {MAX_LEN} bytes"));
    }
    let mut text = String::new();
    file.take(MAX_LEN + 1)
        .read_to_string(&mut text)
        .map_err(|_| format!("{what} is not UTF-8 text"))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{what} holds more than one word"));
    }
    Ok(text.to_string())
}
