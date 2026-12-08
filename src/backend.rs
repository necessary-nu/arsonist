use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Arrowslit {
    /// Path to the standalone `arrowslit.exe` executor binary.
    pub executable: PathBuf,
    /// Dedicated HNS NAT network name managed by Arsonist on Windows.
    pub network_name: String,
}

impl Default for Arrowslit {
    fn default() -> Self {
        Arrowslit {
            executable: PathBuf::from(r"C:\Program Files\Arsonist\arrowslit.exe"),
            network_name: "arsonist".into(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    #[default]
    Firecracker,
    Crabapple,
    #[serde(rename = "windows-container")]
    WindowsContainer,
    #[serde(rename = "windows-hyperv")]
    WindowsHyperv,
}

impl Backend {
    pub fn is_windows(self) -> bool {
        matches!(self, Self::WindowsContainer | Self::WindowsHyperv)
    }

    pub fn check_host(self) -> Result<()> {
        self.check_platform(std::env::consts::OS, std::env::consts::ARCH)
    }

    // [spec:ars:req:crabapple.host.platform]
    // [spec:ars:req:arrowslit.host.platform]
    pub fn check_platform(self, os: &str, arch: &str) -> Result<()> {
        let (required_os, required_arch) = match self {
            Self::Firecracker => ("linux", "x86_64"),
            Self::Crabapple => ("macos", "aarch64"),
            Self::WindowsContainer | Self::WindowsHyperv => ("windows", "x86_64"),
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
    // [spec:ars:req:arrowslit.host.platform/test]
    #[test]
    fn backend_requires_its_supported_host() {
        for (backend, os, arch, supported) in [
            (Backend::Firecracker, "linux", "x86_64", true),
            (Backend::Firecracker, "macos", "aarch64", false),
            (Backend::Firecracker, "linux", "aarch64", false),
            (Backend::Firecracker, "windows", "x86_64", false),
            (Backend::Crabapple, "macos", "aarch64", true),
            (Backend::Crabapple, "macos", "x86_64", false),
            (Backend::Crabapple, "linux", "aarch64", false),
            (Backend::Crabapple, "windows", "x86_64", false),
            (Backend::WindowsContainer, "windows", "x86_64", true),
            (Backend::WindowsContainer, "windows", "aarch64", false),
            (Backend::WindowsContainer, "linux", "x86_64", false),
            (Backend::WindowsContainer, "macos", "aarch64", false),
            (Backend::WindowsHyperv, "windows", "x86_64", true),
            (Backend::WindowsHyperv, "windows", "aarch64", false),
            (Backend::WindowsHyperv, "linux", "x86_64", false),
            (Backend::WindowsHyperv, "macos", "aarch64", false),
        ] {
            assert_eq!(backend.check_platform(os, arch).is_ok(), supported);
        }
    }

    // [spec:ars:req:arrowslit.host.platform/test]
    #[test]
    fn backend_deserializes_explicit_names() {
        #[derive(Deserialize)]
        struct Wrapper {
            backend: Backend,
        }
        for (raw, expected) in [
            ("firecracker", Backend::Firecracker),
            ("crabapple", Backend::Crabapple),
            ("windows-container", Backend::WindowsContainer),
            ("windows-hyperv", Backend::WindowsHyperv),
        ] {
            let parsed: Wrapper = toml::from_str(&format!("backend = {raw:?}")).unwrap();
            assert_eq!(parsed.backend, expected);
        }
    }
}
