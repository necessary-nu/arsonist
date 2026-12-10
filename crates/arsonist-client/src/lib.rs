//! The wire types of `arsonist serve`, the sandbox daemon, and a client for
//! its Unix socket and Windows named pipe, for services that run VMs
//! through the daemon without root and without linking arsonist.
//!
//! The client checks who serves the socket or pipe before it sends a
//! request: root or the daemon's account on Unix, LocalSystem or an
//! elevated administrator on Windows.

// [spec:ars:def:sandbox.client]

#[cfg(any(unix, windows))]
mod client;
mod http;
mod io;
#[cfg(windows)]
pub mod pipe;
pub mod transport;
#[cfg(unix)]
pub mod unix;
mod wire;

#[cfg(any(unix, windows))]
pub use client::Client;
pub use http::DaemonError;
pub use io::{OutputSink, RunIo, StdinInput};
pub use wire::{
    ActiveRunInfo, BridgeSpec, GuestEndpoint, HealthStatus, InlineFile, NetworkMode, RunEvent,
    RunOutcome, RunRequest, Tenant, VolumeInfo, VolumeMount, validate_run_id, validate_volume_name,
};
