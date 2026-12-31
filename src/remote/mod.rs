//! Authenticated remote host control API (`[dec:ars:remote-control]`).

pub mod auth;
pub mod builds;
pub mod host;
pub mod https;
#[cfg(target_os = "linux")]
pub mod iroh;
pub mod mesh;
pub mod stacks;

pub use auth::{
    AuthRejection, Authenticator, HttpAuthContext, RemoteConfig, RemoteHttpsConfig,
    RemoteIrohConfig, RemotePrincipal,
};
pub use builds::BuildRegistry;
pub use host::{build_host_summary, parse_nft_rules};
pub(crate) use https::BackendRemoteHandler;
pub use https::{BoundHttpsListener, RemoteRequest, build_tls_config};
#[cfg(target_os = "linux")]
pub use iroh::BoundIrohControl;
pub use mesh::build_mesh_snapshot;
pub use stacks::{
    get_stack_detail, get_stack_diff, get_stack_releases, list_stacks, parse_journal_log_line,
    redact_stack_secrets,
};
