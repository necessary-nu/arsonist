use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use super::{ImageConfig, Index, valid_digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
pub enum Platform {
    #[value(name = "linux/amd64")]
    #[serde(rename = "linux/amd64")]
    LinuxAmd64,
    #[value(name = "linux/arm64")]
    #[serde(rename = "linux/arm64")]
    LinuxArm64,
    #[value(name = "darwin/arm64")]
    #[serde(rename = "darwin/arm64")]
    MacosArm64,
    #[value(name = "windows/amd64")]
    #[serde(rename = "windows/amd64")]
    WindowsAmd64,
}

impl Platform {
    pub fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::LinuxAmd64 => ("linux", "amd64"),
            Self::LinuxArm64 => ("linux", "arm64"),
            Self::MacosArm64 => ("darwin", "arm64"),
            Self::WindowsAmd64 => ("windows", "amd64"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::MacosArm64 => "darwin/arm64",
            Self::WindowsAmd64 => "windows/amd64",
        }
    }

    pub fn is_linux(self) -> bool {
        matches!(self, Self::LinuxAmd64 | Self::LinuxArm64)
    }

    pub fn is_macos(self) -> bool {
        matches!(self, Self::MacosArm64)
    }

    pub fn is_windows(self) -> bool {
        matches!(self, Self::WindowsAmd64)
    }

    pub fn check(self, image: &ImageConfig) -> Result<()> {
        let (os, architecture) = self.names();
        let matches = |actual: &str, expected: &str| {
            actual == expected || (self == Self::LinuxAmd64 && actual.is_empty())
        };
        ensure!(
            matches(&image.os, os) && matches(&image.architecture, architecture),
            "image is {}/{}, expected {os}/{architecture}",
            image.os,
            image.architecture
        );
        Ok(())
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "linux/amd64" => Ok(Self::LinuxAmd64),
            "linux/arm64" => Ok(Self::LinuxArm64),
            "darwin/arm64" => Ok(Self::MacosArm64),
            "windows/amd64" => Ok(Self::WindowsAmd64),
            _ => bail!(
                "unsupported platform {s:?}; expected linux/amd64, linux/arm64, darwin/arm64, or windows/amd64"
            ),
        }
    }
}

impl Index {
    // [spec:ars:req:images.registry+1]
    pub(super) fn select(&self, platform: Platform) -> Result<&str> {
        let (os, architecture) = platform.names();
        let entry = self
            .manifests
            .iter()
            .find(|entry| {
                entry.platform.as_ref().is_some_and(|platform| {
                    platform.os == os && platform.architecture == architecture
                })
            })
            .with_context(|| format!("image index has no {os}/{architecture} image"))?;
        ensure!(
            valid_digest(&entry.digest),
            "image index has an invalid platform manifest digest"
        );
        Ok(&entry.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:images.registry+1/test]
    #[test]
    fn indexes_select_the_requested_os_and_architecture() -> Result<()> {
        struct Selection {
            arm64: String,
            amd64: String,
            mac: String,
            expected: [String; 3],
            invalid_mac: bool,
            invalid_amd64: bool,
            invalid_arm64: bool,
        }
        fn produce() -> Selection {
            let linux_arm64 = format!("sha256:{}", "1".repeat(64));
            let linux = format!("sha256:{}", "a".repeat(64));
            let mac = format!("sha256:{}", "b".repeat(64));
            let index: Index = serde_json::from_value(serde_json::json!({"manifests": [
                {"digest": linux_arm64, "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": linux, "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": mac, "platform": {"os": "darwin", "architecture": "arm64"}},
            ]}))
            .unwrap();
            let invalid: Index = serde_json::from_value(serde_json::json!({"manifests": [
                {"digest": "latest", "platform": {"os": "darwin", "architecture": "arm64"}},
            ]}))
            .unwrap();
            Selection {
                arm64: index.select(Platform::LinuxArm64).unwrap().to_owned(),
                amd64: index.select(Platform::LinuxAmd64).unwrap().to_owned(),
                mac: index.select(Platform::MacosArm64).unwrap().to_owned(),
                expected: [linux_arm64, linux, mac],
                invalid_mac: invalid.select(Platform::MacosArm64).is_err(),
                invalid_amd64: invalid.select(Platform::LinuxAmd64).is_err(),
                invalid_arm64: invalid.select(Platform::LinuxArm64).is_err(),
            }
        }
        fn check(
            Selection {
                arm64,
                amd64,
                mac,
                expected,
                invalid_mac,
                invalid_amd64,
                invalid_arm64,
            }: Selection,
        ) -> Result<()> {
            ensure!([arm64, amd64, mac] == expected);
            ensure!(invalid_mac && invalid_amd64 && invalid_arm64);
            Ok(())
        }
        check(produce())
    }

    #[test]
    fn non_legacy_platforms_require_explicit_platform_metadata() {
        for (platform, os, architecture, expected) in [
            (Platform::MacosArm64, "darwin", "arm64", true),
            (Platform::MacosArm64, "linux", "arm64", false),
            (Platform::MacosArm64, "darwin", "amd64", false),
            (Platform::MacosArm64, "", "", false),
            (Platform::LinuxArm64, "linux", "arm64", true),
            (Platform::LinuxArm64, "linux", "amd64", false),
            (Platform::LinuxArm64, "", "", false),
        ] {
            let image = ImageConfig {
                os: os.into(),
                architecture: architecture.into(),
                ..Default::default()
            };
            assert_eq!(platform.check(&image).is_ok(), expected);
        }
        assert!(Platform::LinuxAmd64.check(&ImageConfig::default()).is_ok());
        assert_eq!(
            "linux/arm64".parse::<Platform>().unwrap(),
            Platform::LinuxArm64
        );
        assert!("linux/riscv64".parse::<Platform>().is_err());
    }
}
