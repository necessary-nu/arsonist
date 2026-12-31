//! What booting any guest takes of its host: Firecracker's configuration
//! and jail, the initramfs, disks and volumes, host networking, and the
//! channels between a guest and its host.

#[cfg(unix)]
pub mod console;
pub mod disks;
pub mod elf;
pub mod firecracker;
#[cfg(unix)]
pub mod initramfs;
pub mod io;
pub mod jail;
pub mod machine;
pub mod net;
pub mod protocol;
pub mod run_network;
pub mod ssh_agent;
pub mod tools;
pub mod volumes;
pub mod zfs;
