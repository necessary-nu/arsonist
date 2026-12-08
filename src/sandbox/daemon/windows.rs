//! Windows named-pipe transport for `arsonist serve` and `Client`.

use std::path::Path;
#[cfg(not(unix))]
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Result, ensure};

#[cfg(not(unix))]
use super::{Client, HealthStatus, SandboxBackend};
#[cfg(not(unix))]
use crate::sandbox::{
    runtime::{ActiveRunInfo, RunIo, RunRequest},
    volumes::VolumeInfo,
};

pub const DEFAULT_PIPE: &str = r"\\.\pipe\arsonist";

pub fn validate_pipe_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    let suffix = raw
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| anyhow::anyhow!("named pipe {raw:?} must start with \\\\.\\pipe\\"))?;
    ensure!(
        !suffix.is_empty() && !suffix.contains('\\') && !suffix.contains('/'),
        "named pipe {raw:?} must name one pipe under \\\\.\\pipe\\"
    );
    Ok(())
}

pub fn validate_sid(sid: &str) -> Result<()> {
    let valid_numeric = sid.starts_with("S-1-")
        && sid.len() > 4
        && sid[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let valid_alias = sid.len() == 2 && sid.bytes().all(|b| b.is_ascii_uppercase());
    ensure!(
        valid_numeric || valid_alias,
        "invalid Windows SID or SDDL alias {sid:?}"
    );
    Ok(())
}

/// Build a protected DACL granting full control to SYSTEM and Administrators
/// plus read/write access to each explicitly configured client SID.
pub fn build_pipe_sddl(allowed_sids: &[String]) -> Result<String> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed_sids {
        validate_sid(sid)?;
        sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
    }
    Ok(sddl)
}

#[cfg(not(unix))]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    _backend: Arc<B>,
    _allowed_uids: Vec<u32>,
    _shutdown: Arc<AtomicBool>,
) -> Result<()> {
    validate_pipe_path(socket_path)?;
    bail!(
        "Windows named-pipe daemon for {} is not implemented yet",
        socket_path.display()
    )
}

#[cfg(not(unix))]
impl Client {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    pub fn health(&self) -> Result<HealthStatus> {
        validate_pipe_path(&self.socket)?;
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }

    pub fn list_runs(&self) -> Result<Vec<ActiveRunInfo>> {
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }

    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }

    pub fn delete_volume(&self, _name: &str) -> Result<bool> {
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }

    pub fn cancel_run(&self, _id: &str, _force: bool) -> Result<bool> {
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }

    pub fn run_framed_with_id(
        &self,
        _request: &RunRequest,
        _io: RunIo,
        _on_started: impl FnOnce(&str),
    ) -> Result<(String, i32)> {
        bail!(
            "Windows named-pipe client for {} is not implemented yet",
            self.socket.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_pipe_paths_validate_prefix_and_single_segment() {
        assert!(validate_pipe_path(Path::new(DEFAULT_PIPE)).is_ok());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\arsonist-dev")).is_ok());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\")).is_err());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\nested\name")).is_err());
        assert!(validate_pipe_path(Path::new("/run/arsonist/daemon.sock")).is_err());
    }

    #[test]
    fn pipe_sddl_restricts_access_and_rejects_malformed_sids() {
        assert_eq!(build_pipe_sddl(&[]).unwrap(), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let custom = build_pipe_sddl(&["S-1-5-21-100-200-300-1001".into(), "NS".into()]).unwrap();
        assert_eq!(
            custom,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)(A;;GRGW;;;NS)"
        );
        for bad in ["", "S-1-", "S-1-5-abc", "BA)(A;;GA;;;WD", "Everyone", "wd"] {
            assert!(validate_sid(bad).is_err(), "expected {bad:?} to fail");
            assert!(build_pipe_sddl(&[bad.into()]).is_err());
        }
    }
}
