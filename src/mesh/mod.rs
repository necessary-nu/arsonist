//! The host mesh: carries stack networks between hosts over iroh.
//!
//! `arsonist mesh run` (arsonist-mesh.service) owns the host's mesh key, one
//! iroh endpoint and the TUN device `arsmesh0`. It connects only to the hosts
//! `[mesh.hosts]` lists, agrees with each which networks they both carry,
//! and forwards each IPv4 packet routed into `arsmesh0` as one QUIC datagram
//! on the connection to the host whose block holds its destination. Pairs of
//! hosts on jumbo-frame direct paths move into kernel WireGuard on `arswg0`
//! instead, with iroh as the control plane.
//!
//! `arsonist-mesh` holds that data plane. Here is what joins it to this
//! host: its configuration, the stacks' registrations it announces, and the
//! directory and balanced names it leaves for the stack firewall.

pub mod balance;
pub mod cli;
pub mod publish;
pub mod registered;
pub mod run;
pub mod show;
