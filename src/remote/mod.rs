//! Authenticated remote host control API (`[dec:ars:remote-control]`).

pub mod auth;
pub mod https;

pub use auth::{
    AuthRejection, Authenticator, HttpAuthContext, RemoteConfig, RemoteHttpsConfig,
    RemoteIrohConfig, RemotePrincipal,
};
pub(crate) use https::BackendRemoteHandler;
pub use https::{BoundHttpsListener, RemoteRequest, build_tls_config};
