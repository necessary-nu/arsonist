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
mod health;
mod http;
mod images;
mod io;
mod labels;
#[cfg(windows)]
pub mod pipe;
pub mod remote;
pub mod transport;
#[cfg(unix)]
pub mod unix;
mod wire;

#[cfg(any(unix, windows))]
pub use client::Client;
pub use health::{
    API_VERSION, API_VERSION_HEADER, BackendStatus, Capacity, HealthStatus, InitStatus,
    KernelStatus, MIN_CLIENT_API_VERSION, MIN_DAEMON_API_VERSION, Problem, UnsupportedDaemon,
};
pub use http::{DaemonError, STARTED_HEADER};
pub use images::{ImageInfo, PullRequest, PulledImage, validate_reference};
pub use io::{OutputSink, RunIo, StdinInput};
pub use labels::{Labels, MAX_LABEL_KEY, MAX_LABEL_VALUE, MAX_LABELS, validate_labels};
pub use wire::{
    ActiveRunInfo, BridgeSpec, GuestEndpoint, InlineFile, NetworkMode, NumberedEvent, RunEvent,
    RunOutcome, RunRequest, Started, Tenant, VolumeInfo, VolumeMount, validate_run_id,
    validate_volume_name,
};
