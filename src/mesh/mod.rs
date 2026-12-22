//! The host mesh: carries stack networks between hosts over iroh.
//!
//! `arsonist mesh run` (arsonist-mesh.service) owns the host's mesh key, one
//! iroh endpoint and the TUN device `arsmesh0`. It connects only to the hosts
//! `[mesh.hosts]` lists, agrees with each which networks they both carry,
//! and forwards each IPv4 packet routed into `arsmesh0` as one QUIC datagram
//! on the connection to the host whose block holds its destination. Pairs of
//! hosts on jumbo-frame direct paths move into kernel WireGuard on `arswg0`
//! instead, with iroh as the control plane.

pub mod announce;
pub mod balance;
pub mod carriage;
pub mod cc;
pub mod check;
pub mod cli;
pub mod control;
pub mod directory;
pub mod endpoint;
pub mod exchange;
pub mod hello;
pub mod key;
pub mod link;
pub mod liveness;
pub mod offload;
pub mod packet;
pub mod peers;
pub mod registered;
pub mod reverse_path;
pub mod run;
pub mod show;
pub mod status;
pub mod switch;
pub mod table;
pub mod transport;
pub mod tun;
pub mod wireguard;
