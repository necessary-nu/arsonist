//! On-demand ephemeral microVMs: streaming stdio, scoped host-service bridges,
//! named per-tenant volumes, per-run network policies, runtime execution, and
//! local Unix-socket daemon API.

pub mod io;
pub mod network;
pub mod runtime;
pub mod volumes;
