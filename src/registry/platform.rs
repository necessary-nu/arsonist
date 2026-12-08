use anyhow::{Context, Result, ensure};
use clap::ValueEnum;

use super::{ImageConfig, Index, valid_digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Platform {
    #[value(name = "linux/amd64")]
    LinuxAmd64,
    #[value(name = "darwin/arm64")]
    MacosArm64,
    #[value(name = "windows/amd64")]
    WindowsAmd64,
}

impl Platform {
    pub fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::LinuxAmd64 => ("linux", "amd64"),
            Self::MacosArm64 => ("darwin", "arm64"),
            Self::WindowsAmd64 => ("windows", "amd64"),
        }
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

impl Index {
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

    #[test]
    fn indexes_select_the_requested_os_and_architecture() {
        let linux = format!("sha256:{}", "a".repeat(64));
        let mac = format!("sha256:{}", "b".repeat(64));
        let index: Index = serde_json::from_value(serde_json::json!({"manifests": [
            {"digest": "ignored", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": linux, "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": mac, "platform": {"os": "darwin", "architecture": "arm64"}},
        ]}))
        .unwrap();
        assert_eq!(index.select(Platform::LinuxAmd64).unwrap(), linux);
        assert_eq!(index.select(Platform::MacosArm64).unwrap(), mac);
        let invalid: Index = serde_json::from_value(serde_json::json!({"manifests": [
            {"digest": "latest", "platform": {"os": "darwin", "architecture": "arm64"}},
        ]}))
        .unwrap();
        assert!(invalid.select(Platform::MacosArm64).is_err());
        assert!(invalid.select(Platform::LinuxAmd64).is_err());
    }

    #[test]
    fn macos_requires_explicit_platform_metadata() {
        for (os, architecture, expected) in [
            ("darwin", "arm64", true),
            ("linux", "arm64", false),
            ("darwin", "amd64", false),
            ("", "", false),
        ] {
            let image = ImageConfig {
                os: os.into(),
                architecture: architecture.into(),
                ..Default::default()
            };
            assert_eq!(Platform::MacosArm64.check(&image).is_ok(), expected);
        }
        assert!(Platform::LinuxAmd64.check(&ImageConfig::default()).is_ok());
    }
}
