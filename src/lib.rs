//! Single-use microVMs, booted from OCI images. Linux guests boot the
//! separate `arsonist-init` as their init, sharing only the boot protocol
//! in `arsonist-boot` with this crate.

pub use arsonist_boot;
pub use arsonist_client;
pub use bao_ssh_agent;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod apple;
pub mod backend;
pub mod build;
pub mod cmd;
pub mod config;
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
pub mod layers;
pub mod log;
#[cfg(target_os = "linux")]
pub mod mesh;
pub mod net;
pub mod protocol;
pub mod proxmox;
pub mod registry;
pub mod remote;
pub mod sandbox;
pub mod signals;
pub mod slot;
pub mod stack;
pub mod systemd;
pub mod tarball;
pub mod vm;
pub mod windows;
pub mod windows_kvm;
