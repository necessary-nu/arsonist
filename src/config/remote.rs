//! The `[remote]` table: how other hosts and people reach this one, and who
//! may.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

// [spec:ars:req:remote.auth]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RemoteConfig {
    pub https: Option<RemoteHttpsConfig>,
    pub iroh: Option<RemoteIrohConfig>,
    pub bearer_tokens: Vec<String>,
    pub bearer_token_files: Vec<PathBuf>,
    pub allowed_users: Vec<String>,
    pub allowed_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RemoteHttpsConfig {
    pub bind: Option<SocketAddr>,
    pub unix_socket: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub client_ca_file: Option<PathBuf>,
    pub trusted_tailscale_proxy: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RemoteIrohConfig {
    pub enabled: bool,
    pub port: Option<u16>,
}

impl RemoteHttpsConfig {
    pub fn is_loopback_or_unix(&self) -> bool {
        self.unix_socket.is_some() || self.bind.is_some_and(|addr| addr.ip().is_loopback())
    }
}

impl RemoteConfig {
    // [spec:ars:req:remote.auth]
    pub fn validate(&self) -> Result<()> {
        for token in &self.bearer_tokens {
            ensure!(
                !token.trim().is_empty(),
                "remote.bearer_tokens: tokens must not be empty"
            );
        }
        for user in &self.allowed_users {
            ensure!(
                !user.trim().is_empty() && !user.contains(['\r', '\n']),
                "remote.allowed_users: invalid user entry {user:?}"
            );
        }
        for endpoint in &self.allowed_endpoints {
            ensure!(
                !endpoint.is_empty()
                    && endpoint
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "remote.allowed_endpoints: invalid endpoint id {endpoint:?}"
            );
        }

        if let Some(https) = &self.https {
            match (&https.bind, &https.unix_socket) {
                (Some(_), Some(_)) => {
                    bail!("remote.https: set either bind or unix_socket, not both");
                }
                (None, None) => {
                    bail!("remote.https: set bind or unix_socket");
                }
                (Some(_), None) => {
                    if !https.trusted_tailscale_proxy {
                        ensure!(
                            https.cert_file.is_some() && https.key_file.is_some(),
                            "remote.https: cert_file and key_file are required for TCP HTTPS"
                        );
                    }
                }
                (None, Some(path)) => {
                    ensure!(
                        !path.as_os_str().is_empty(),
                        "remote.https.unix_socket: must not be empty"
                    );
                }
            }
            if https.trusted_tailscale_proxy {
                ensure!(
                    https.is_loopback_or_unix(),
                    "remote.https.trusted_tailscale_proxy requires a loopback bind or unix_socket"
                );
                ensure!(
                    !self.allowed_users.is_empty(),
                    "remote.https.trusted_tailscale_proxy requires non-empty remote.allowed_users"
                );
            }
            let has_mtls = https.client_ca_file.is_some();
            let has_bearer = !self.bearer_tokens.is_empty() || !self.bearer_token_files.is_empty();
            ensure!(
                has_mtls || has_bearer || https.trusted_tailscale_proxy,
                "remote.https: configure at least one authentication method (client_ca_file, bearer_tokens, or trusted_tailscale_proxy)"
            );
        }

        if let Some(iroh) = &self.iroh
            && iroh.enabled
        {
            ensure!(
                !self.allowed_endpoints.is_empty(),
                "remote.iroh: enabled requires non-empty remote.allowed_endpoints"
            );
        }

        Ok(())
    }
}
