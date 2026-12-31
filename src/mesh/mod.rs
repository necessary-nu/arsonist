//! The host mesh: carries stack networks between hosts over iroh.
//!
//! `arsonist mesh run` (arsonist-mesh.service) owns the host's mesh key, one
//! iroh endpoint and the TUN device `arsmesh0`. It connects only to the hosts
//! `[mesh.hosts]` lists, agrees with each which networks they both carry,
//! and forwards each IPv4 packet routed into `arsmesh0` as one QUIC datagram
//! on the connection to the host whose block holds its destination. Pairs of
//! hosts on jumbo-frame direct paths move into kernel WireGuard on `arswg0`
//! instead, with iroh as the control plane.

#[cfg(target_os = "linux")]
pub mod announce;
#[cfg(target_os = "linux")]
pub mod balance;
#[cfg(target_os = "linux")]
pub mod carriage;
#[cfg(target_os = "linux")]
pub mod cc;
#[cfg(target_os = "linux")]
pub mod check;
#[cfg(target_os = "linux")]
pub mod cli;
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
pub mod publish;
#[cfg(target_os = "linux")]
pub mod registered;
#[cfg(target_os = "linux")]
pub mod reverse_path;
#[cfg(target_os = "linux")]
pub mod run;
#[cfg(target_os = "linux")]
pub mod show;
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
