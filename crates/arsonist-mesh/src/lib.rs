//! The mesh's data plane: the iroh connections between hosts, the packets
//! and announcements they carry, the TUN and kernel WireGuard devices, and
//! which of the two each pair of hosts uses. What the host's stacks give it
//! and take from it is the arsonist crate's.

#[cfg(target_os = "linux")]
pub mod announce;
#[cfg(target_os = "linux")]
pub mod carriage;
#[cfg(target_os = "linux")]
pub mod cc;
#[cfg(target_os = "linux")]
pub mod check;
pub mod config;
#[cfg(target_os = "linux")]
pub mod control;
pub mod device;
#[cfg(target_os = "linux")]
pub mod directory;
#[cfg(target_os = "linux")]
pub mod endpoint;
#[cfg(target_os = "linux")]
pub mod exchange;
#[cfg(target_os = "linux")]
pub mod hello;
#[cfg(target_os = "linux")]
pub mod key;
#[cfg(target_os = "linux")]
pub mod link;
#[cfg(target_os = "linux")]
pub mod liveness;
pub mod member;
pub mod mtu;
#[cfg(target_os = "linux")]
pub mod offload;
#[cfg(target_os = "linux")]
pub mod packet;
#[cfg(target_os = "linux")]
pub mod peers;
#[cfg(target_os = "linux")]
pub mod reverse_path;
#[cfg(target_os = "linux")]
pub mod status;
#[cfg(target_os = "linux")]
pub mod switch;
#[cfg(target_os = "linux")]
pub mod table;
#[cfg(target_os = "linux")]
pub mod transport;
#[cfg(target_os = "linux")]
pub mod tun;
#[cfg(target_os = "linux")]
pub mod wireguard;

#[cfg(target_os = "linux")]
use crate as mesh;
