use std::path::PathBuf;

use anyhow::{Result, ensure};
use arsonist_oci::registry::Platform;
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

pub const DEFAULT_SNAPSHOT_SETTLE_SECS: u64 = 90;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WindowsKvm {
    /// Path to `qemu-system-x86_64`.
    pub qemu: PathBuf,
    /// Path to `qemu-img`.
    pub qemu_img: PathBuf,
    /// Path to the UEFI Secure Boot OVMF code firmware image (auto-discovered if omitted).
    pub ovmf_code: Option<PathBuf>,
    /// Path to the UEFI Secure Boot OVMF vars template image (auto-discovered if omitted).
    pub ovmf_vars: Option<PathBuf>,
    /// Path to `swtpm` for optional vTPM 2.0 (Windows 11 guests).
    pub swtpm: PathBuf,
    /// Path to `mkfs.ntfs` for creating NTFS cache and volume images on Linux.
    pub mkfs_ntfs: PathBuf,
    /// Optional OCI image ref of a stripped Windows Server 2025 LTSC Server Core
    /// KVM Utility VM used to host standard `windows/amd64` OCI container images
    /// with process-isolated HCS (`HvPartition: false`).
    pub uvm_image: Option<String>,
    /// Minimum seconds after boot before capturing a warm `MAP_PRIVATE` snapshot,
    /// letting Windows finish delayed-start services and zero-page scrubbing so
    /// clones do not independently CoW-dirty those pages after resume.
    pub snapshot_settle_secs: u64,
}

impl Default for WindowsKvm {
    fn default() -> Self {
        WindowsKvm {
            qemu: PathBuf::from("/usr/bin/qemu-system-x86_64"),
            qemu_img: PathBuf::from("/usr/bin/qemu-img"),
            ovmf_code: None,
            ovmf_vars: None,
            swtpm: PathBuf::from("/usr/bin/swtpm"),
            mkfs_ntfs: PathBuf::from("/usr/sbin/mkfs.ntfs"),
            uvm_image: None,
            snapshot_settle_secs: DEFAULT_SNAPSHOT_SETTLE_SECS,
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
    #[serde(rename = "windows-kvm")]
    WindowsKvm,
}

impl Backend {
    /// As the configuration names it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Crabapple => "crabapple",
            Self::WindowsContainer => "windows-container",
            Self::WindowsHyperv => "windows-hyperv",
            Self::WindowsKvm => "windows-kvm",
        }
    }

    /// True for Windows-host Arrowslit backends (`windows-container`, `windows-hyperv`).
    pub fn is_windows(self) -> bool {
        matches!(self, Self::WindowsContainer | Self::WindowsHyperv)
    }

    /// True for any backend whose guest OS is Windows (including `windows-kvm` on Linux).
    pub fn is_windows_guest(self) -> bool {
        matches!(
            self,
            Self::WindowsContainer | Self::WindowsHyperv | Self::WindowsKvm
        )
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn default_platform(self) -> Platform {
        match self {
            Self::Firecracker => Platform::LinuxAmd64,
            Self::Crabapple => Platform::MacosArm64,
            Self::WindowsContainer | Self::WindowsHyperv | Self::WindowsKvm => {
                Platform::WindowsAmd64
            }
        }
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn supports_platform(self, platform: Platform) -> bool {
        matches!(
            (self, platform),
            (Self::Firecracker, Platform::LinuxAmd64)
                | (Self::Crabapple, Platform::MacosArm64 | Platform::LinuxArm64)
                | (
                    Self::WindowsContainer | Self::WindowsHyperv | Self::WindowsKvm,
                    Platform::WindowsAmd64,
                )
        )
    }

    // [spec:ars:req:macos-linux.platform.validation]
    // [spec:ars:req:crabapple.host.platform+1]
    pub fn check_guest_platform(self, platform: Platform) -> Result<()> {
        ensure!(
            self.supports_platform(platform),
            "backend {:?} does not support guest platform {platform}",
            self.name()
        );
        Ok(())
    }

    // [spec:ars:def:macos-linux.platform.matrix]
    pub fn stacks_platform(self) -> Option<Platform> {
        match self {
            Self::Firecracker => Some(Platform::LinuxAmd64),
            Self::Crabapple => Some(Platform::LinuxArm64),
            Self::WindowsContainer | Self::WindowsHyperv | Self::WindowsKvm => None,
        }
    }

    pub fn check_host(self) -> Result<()> {
        self.check_platform(std::env::consts::OS, std::env::consts::ARCH)
    }

    // [spec:ars:req:crabapple.host.platform+1]
    // [spec:ars:req:arrowslit.host.platform]
    // [spec:ars:req:windows-kvm.host.platform]
    pub fn check_platform(self, os: &str, arch: &str) -> Result<()> {
        let (required_os, required_arch) = match self {
            Self::Firecracker | Self::WindowsKvm => ("linux", "x86_64"),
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

    // [spec:ars:req:crabapple.host.platform+1/test]
    // [spec:ars:req:arrowslit.host.platform/test]
    // [spec:ars:req:windows-kvm.host.platform/test]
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
            (Backend::WindowsKvm, "linux", "x86_64", true),
            (Backend::WindowsKvm, "linux", "aarch64", false),
            (Backend::WindowsKvm, "windows", "x86_64", false),
            (Backend::WindowsKvm, "macos", "aarch64", false),
        ] {
            assert_eq!(backend.check_platform(os, arch).is_ok(), supported);
        }
        assert!(Backend::WindowsKvm.is_windows_guest());
        assert!(!Backend::WindowsKvm.is_windows());
    }

    // [spec:ars:req:arrowslit.host.platform/test]
    // [spec:ars:req:windows-kvm.host.platform/test]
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
            ("windows-kvm", Backend::WindowsKvm),
        ] {
            let parsed: Wrapper = toml::from_str(&format!("backend = {raw:?}")).unwrap();
            assert_eq!(parsed.backend, expected);
        }
    }

    // [spec:ars:def:macos-linux.platform.matrix/test]
    // [spec:ars:req:macos-linux.platform.validation/test]
    // [spec:ars:req:crabapple.host.platform+1/test]
    #[test]
    fn backend_guest_platform_matrix() -> Result<()> {
        struct Observed {
            defaults: [Platform; 3],
            stacks: [Option<Platform>; 3],
            checks: Vec<(Backend, Platform, bool, bool)>,
        }
        fn produce() -> Observed {
            let pairs = [
                (Backend::Firecracker, Platform::LinuxAmd64, true),
                (Backend::Firecracker, Platform::LinuxArm64, false),
                (Backend::Firecracker, Platform::MacosArm64, false),
                (Backend::Crabapple, Platform::MacosArm64, true),
                (Backend::Crabapple, Platform::LinuxArm64, true),
                (Backend::Crabapple, Platform::LinuxAmd64, false),
                (Backend::Crabapple, Platform::WindowsAmd64, false),
                (Backend::WindowsContainer, Platform::WindowsAmd64, true),
                (Backend::WindowsHyperv, Platform::WindowsAmd64, true),
                (Backend::WindowsKvm, Platform::WindowsAmd64, true),
                (Backend::WindowsKvm, Platform::LinuxAmd64, false),
            ];
            Observed {
                defaults: [
                    Backend::Firecracker.default_platform(),
                    Backend::Crabapple.default_platform(),
                    Backend::WindowsKvm.default_platform(),
                ],
                stacks: [
                    Backend::Firecracker.stacks_platform(),
                    Backend::Crabapple.stacks_platform(),
                    Backend::WindowsKvm.stacks_platform(),
                ],
                checks: pairs
                    .into_iter()
                    .map(|(b, p, want)| (b, p, b.check_guest_platform(p).is_ok(), want))
                    .collect(),
            }
        }
        fn check(
            Observed {
                defaults,
                stacks,
                checks,
            }: Observed,
        ) -> Result<()> {
            ensure!(
                defaults
                    == [
                        Platform::LinuxAmd64,
                        Platform::MacosArm64,
                        Platform::WindowsAmd64
                    ],
                "{defaults:?}"
            );
            ensure!(
                stacks == [Some(Platform::LinuxAmd64), Some(Platform::LinuxArm64), None],
                "{stacks:?}"
            );
            for (b, p, got, want) in checks {
                ensure!(got == want, "{b:?} x {p}: got {got}, expected {want}");
            }
            Ok(())
        }
        check(produce())
    }
}
