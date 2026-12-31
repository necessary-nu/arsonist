//! The `[sandbox.bridges]` table: what on the host a sandbox may be given.

use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

// [spec:ars:req:sandbox.bridges+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostEndpoint {
    Unix { path: PathBuf },
    Tcp { port: u16 },
}

// [spec:ars:req:sandbox.bridges+1]
pub fn validate_host_endpoint(name: &str, endpoint: &HostEndpoint) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "sandbox bridge name {name:?}: use 1..=64 lowercase ASCII letters, digits, hyphens or underscores"
    );
    match endpoint {
        HostEndpoint::Unix { path } => {
            ensure!(
                path.is_absolute(),
                "sandbox bridge {name:?}: unix path {} must be absolute",
                path.display()
            );
        }
        HostEndpoint::Tcp { port } => {
            ensure!(
                *port > 0,
                "sandbox bridge {name:?}: loopback TCP port must be nonzero"
            );
        }
    }
    Ok(())
}
