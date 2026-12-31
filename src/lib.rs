//! Single-use microVMs, booted from OCI images. Linux guests boot the
//! separate `arsonist-init` as their init, sharing only the boot protocol
//! in `arsonist-boot` with this crate.

pub use arsonist_base::{cmd, error, info, log, signals, warn};
pub use arsonist_boot;
pub use arsonist_client;
pub use arsonist_config as config;
pub use arsonist_config::backend;
pub use arsonist_oci::{image_name, layers, registry, tarball};
pub use bao_ssh_agent;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod apple;
pub mod build;
#[cfg(unix)]
pub mod console;
pub mod elf;
pub mod firecracker;
pub mod host;
pub mod images;
#[cfg(unix)]
pub mod initramfs;
#[cfg(target_os = "macos")]
pub mod launchd;
#[cfg(target_os = "linux")]
pub mod mesh;
pub mod net;
pub mod protocol;
pub mod proxmox;
pub mod remote;
pub mod sandbox;
pub mod slot;
pub mod stack;
pub mod systemd;
pub mod vm;
pub mod windows;
pub mod windows_kvm;
