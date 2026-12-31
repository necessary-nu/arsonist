//! Single-use microVMs, booted from OCI images. Linux guests boot the
//! separate `arsonist-init` as their init, sharing only the boot protocol
//! in `arsonist-boot` with this crate.

pub use arsonist_base::{cmd, error, info, log, signals, warn};
pub use arsonist_boot;
pub use arsonist_client;
pub use arsonist_config as config;
pub use arsonist_config::backend;
pub use arsonist_images as images;
pub use arsonist_oci::{image_name, layers, registry, tarball};
#[cfg(unix)]
pub use arsonist_vm::{console, initramfs};
pub use arsonist_vm::{
    disks, elf, firecracker, jail, machine as vm, net, protocol, ssh_agent, tools,
};
pub use bao_ssh_agent;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod apple;
pub mod build;
pub mod host;
#[cfg(target_os = "macos")]
pub mod launchd;
#[cfg(target_os = "linux")]
pub mod mesh;
pub mod proxmox;
pub mod remote;
pub mod sandbox;
pub mod slot;
pub mod stack;
pub mod systemd;
pub mod windows;
pub mod windows_kvm;
