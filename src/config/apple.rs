use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceDomain {
    #[default]
    System,
    User,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Apple {
    pub executable: PathBuf,
    #[serde(default)]
    pub service_domain: ServiceDomain,
}

impl Apple {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.executable.is_absolute(),
            "crabapple.executable must be an absolute path"
        );
        ensure!(
            self.executable.ends_with("Contents/MacOS/crabapple"),
            "crabapple.executable must name the signed app bundle executable"
        );
        Ok(())
    }
}
