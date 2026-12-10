//! Single-use microVMs, booted from OCI images. The binary is both the
//! host's tool and every Linux guest's init.

pub use arsonist_boot;
pub use bao_ssh_agent;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod apple;
pub mod backend;
pub mod cmd;
pub mod config;
#[cfg(unix)]
pub mod console;
pub mod elf;
pub mod firecracker;
#[cfg(target_os = "linux")]
pub mod guest;
pub mod host;
pub mod images;
#[cfg(unix)]
pub mod initramfs;
#[cfg(target_os = "macos")]
pub mod launchd;
pub mod layers;
pub mod log;
pub mod net;
pub mod protocol;
pub mod registry;
pub mod sandbox;
pub mod signals;
pub mod slot;
pub mod stack;
pub mod systemd;
pub mod tarball;
pub mod vm;
pub mod windows;
pub mod windows_kvm;
