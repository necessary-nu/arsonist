use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    #[default]
    Firecracker,
    Crabapple,
}

impl Backend {
    pub fn check_host(self) -> Result<()> {
        self.check_platform(std::env::consts::OS, std::env::consts::ARCH)
    }

    // [spec:ars:req:crabapple.host.platform]
    pub fn check_platform(self, os: &str, arch: &str) -> Result<()> {
        let (required_os, required_arch) = match self {
            Self::Firecracker => ("linux", "x86_64"),
            Self::Crabapple => ("macos", "aarch64"),
        };
        ensure!(
            os == required_os && arch == required_arch,
            "{self:?} requires {required_os}/{required_arch}, but this host is {os}/{arch}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.host.platform/test]
    #[test]
    fn backend_requires_its_supported_host() {
        for (backend, os, arch, supported) in [
            (Backend::Firecracker, "linux", "x86_64", true),
            (Backend::Firecracker, "macos", "aarch64", false),
            (Backend::Firecracker, "linux", "aarch64", false),
            (Backend::Crabapple, "macos", "aarch64", true),
            (Backend::Crabapple, "macos", "x86_64", false),
            (Backend::Crabapple, "linux", "aarch64", false),
        ] {
            assert_eq!(backend.check_platform(os, arch).is_ok(), supported);
        }
    }
}
