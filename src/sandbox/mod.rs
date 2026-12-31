//! On-demand ephemeral microVMs: streaming stdio, scoped host-service bridges,
//! named per-tenant volumes, per-run network policies, runtime execution, and
//! local Unix-socket daemon API.

pub mod cli;
pub mod daemon;
pub mod health;
pub mod images;
pub mod request;
pub mod runtime;
pub mod trust;

pub use arsonist_vm::{io, run_network as network, volumes};
