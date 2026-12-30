//! Authenticated remote host control API (`[dec:ars:remote-control]`).

pub mod auth;

pub use auth::{
    AuthRejection, Authenticator, HttpAuthContext, RemoteConfig, RemoteHttpsConfig,
    RemoteIrohConfig, RemotePrincipal,
};
