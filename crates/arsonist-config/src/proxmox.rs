//! The `[proxmox]` table.

use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxmoxConfig {
    pub pbs: Option<PbsConfig>,
}

/// `[proxmox.pbs]` default repository and credential paths for PBS backups.
// [spec:ars:req:proxmox.pbs.backup]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PbsConfig {
    pub repository: String,
    pub namespace: Option<String>,
    pub fingerprint: Option<String>,
    pub token_file: Option<PathBuf>,
    pub encryption_key_file: Option<PathBuf>,
}

impl ProxmoxConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(pbs) = &self.pbs {
            ensure!(
                !pbs.repository.trim().is_empty(),
                "proxmox.pbs.repository must not be empty"
            );
            if let Some(path) = &pbs.token_file {
                ensure!(
                    path.is_absolute(),
                    "proxmox.pbs.token_file {} must be absolute",
                    path.display()
                );
            }
            if let Some(path) = &pbs.encryption_key_file {
                ensure!(
                    path.is_absolute(),
                    "proxmox.pbs.encryption_key_file {} must be absolute",
                    path.display()
                );
            }
        }
        Ok(())
    }
}
