//! Remote control authentication and configuration for HTTPS (mTLS, bearer
//! token, trusted loopback Tailscale proxy) and `iroh` control ALPN peers.

use std::fs;
use std::hint::black_box;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemotePrincipal {
    ClientCert { subject: String },
    BearerToken,
    TailscaleUser(String),
    IrohEndpoint(String),
}

impl RemotePrincipal {
    pub fn audit_label(&self) -> String {
        match self {
            Self::ClientCert { subject } => format!("mtls:{subject}"),
            Self::BearerToken => "bearer".into(),
            Self::TailscaleUser(user) => format!("tailscale:{user}"),
            Self::IrohEndpoint(id) => format!("iroh:{id}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejection {
    Unauthorized,
    Forbidden,
}

impl AuthRejection {
    pub const fn status_code(self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
        }
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
        }
    }

    pub const fn error_message(self) -> &'static str {
        match self {
            Self::Unauthorized => "authentication required",
            Self::Forbidden => "forbidden",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpAuthContext<'a> {
    pub client_cert_verified: bool,
    pub client_cert_subject: Option<&'a str>,
    pub authorization_header: Option<&'a str>,
    pub tailscale_user_header: Option<&'a str>,
    pub bound_loopback_or_unix: bool,
}

// [spec:ars:req:remote.auth]
#[derive(Debug, Clone)]
pub struct Authenticator {
    mtls_enabled: bool,
    trusted_tailscale_proxy: bool,
    bearer_tokens: Vec<Vec<u8>>,
    allowed_users: Vec<String>,
    allowed_endpoints: Vec<String>,
}

impl Authenticator {
    // [spec:ars:req:remote.auth]
    pub fn from_config(config: &RemoteConfig) -> Result<Self> {
        config.validate()?;
        let mut bearer_tokens: Vec<Vec<u8>> = config
            .bearer_tokens
            .iter()
            .map(|t| t.trim().as_bytes().to_vec())
            .collect();
        for path in &config.bearer_token_files {
            let contents = fs::read_to_string(path)
                .with_context(|| format!("reading remote bearer token file {}", path.display()))?;
            for line in contents.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    bearer_tokens.push(trimmed.as_bytes().to_vec());
                }
            }
        }
        let mtls_enabled = config
            .https
            .as_ref()
            .is_some_and(|h| h.client_ca_file.is_some());
        let trusted_tailscale_proxy = config
            .https
            .as_ref()
            .is_some_and(|h| h.trusted_tailscale_proxy);
        if config.https.is_some()
            && !mtls_enabled
            && !trusted_tailscale_proxy
            && bearer_tokens.is_empty()
        {
            bail!("remote.https: no usable bearer tokens found in configured token files");
        }
        Ok(Self {
            mtls_enabled,
            trusted_tailscale_proxy,
            bearer_tokens,
            allowed_users: config
                .allowed_users
                .iter()
                .map(|u| u.trim().to_owned())
                .collect(),
            allowed_endpoints: config.allowed_endpoints.clone(),
        })
    }

    // [spec:ars:req:remote.auth]
    pub fn authenticate_http(
        &self,
        ctx: &HttpAuthContext<'_>,
    ) -> Result<RemotePrincipal, AuthRejection> {
        if self.mtls_enabled && ctx.client_cert_verified {
            let subject = ctx.client_cert_subject.unwrap_or("client-cert").to_owned();
            return Ok(RemotePrincipal::ClientCert { subject });
        }

        if let Some(auth_header) = ctx.authorization_header {
            let Some(token) = parse_bearer(auth_header) else {
                return Err(AuthRejection::Unauthorized);
            };
            if self.matches_bearer(token.as_bytes()) {
                return Ok(RemotePrincipal::BearerToken);
            }
            return Err(AuthRejection::Unauthorized);
        }

        if self.trusted_tailscale_proxy
            && ctx.bound_loopback_or_unix
            && let Some(user) = ctx
                .tailscale_user_header
                .map(str::trim)
                .filter(|u| !u.is_empty())
        {
            if self.allowed_users.iter().any(|allowed| allowed == user) {
                return Ok(RemotePrincipal::TailscaleUser(user.to_owned()));
            }
            return Err(AuthRejection::Forbidden);
        }

        Err(AuthRejection::Unauthorized)
    }

    // [spec:ars:req:remote.auth]
    pub fn authenticate_iroh(&self, endpoint_id: &str) -> Result<RemotePrincipal, AuthRejection> {
        let mut matched = false;
        for allowed in &self.allowed_endpoints {
            if constant_time_eq(allowed.as_bytes(), endpoint_id.as_bytes()) {
                matched = true;
            }
        }
        if matched {
            Ok(RemotePrincipal::IrohEndpoint(endpoint_id.to_owned()))
        } else {
            Err(AuthRejection::Forbidden)
        }
    }

    fn matches_bearer(&self, candidate: &[u8]) -> bool {
        let mut matched = 0u8;
        for token in &self.bearer_tokens {
            matched |= u8::from(constant_time_eq(token, candidate));
        }
        black_box(matched) == 1
    }
}

fn parse_bearer(header: &str) -> Option<&str> {
    let mut parts = header.trim().splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    let mut diff = 0u8;
    for idx in 0..max_len {
        let x = a.get(idx).copied().unwrap_or(0);
        let y = b.get(idx).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    black_box(len_diff == 0) && black_box(diff == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:remote.auth/test]
    #[test]
    fn remote_auth_enforces_mtls_bearer_tailscale_and_iroh() -> Result<(), String> {
        struct AuthFacts {
            public_proxy_rejected: bool,
            mtls_accepted: bool,
            bearer_accepted: bool,
            wrong_bearer_401: bool,
            tailscale_loopback_accepted: bool,
            tailscale_unknown_user_403: bool,
            tailscale_non_loopback_rejected: bool,
            iroh_allowed_accepted: bool,
            iroh_unknown_403: bool,
            unauthenticated_401_generic: bool,
        }
        fn produce() -> AuthFacts {
            let public_proxy = RemoteConfig {
                https: Some(RemoteHttpsConfig {
                    bind: Some("0.0.0.0:8443".parse().unwrap()),
                    trusted_tailscale_proxy: true,
                    ..Default::default()
                }),
                allowed_users: vec!["brendan@necessary.nu".into()],
                ..Default::default()
            };
            let public_proxy_rejected = public_proxy.validate().is_err();

            let cfg = RemoteConfig {
                https: Some(RemoteHttpsConfig {
                    bind: Some("127.0.0.1:8443".parse().unwrap()),
                    client_ca_file: Some(PathBuf::from("/etc/arsonist/client-ca.pem")),
                    trusted_tailscale_proxy: true,
                    ..Default::default()
                }),
                iroh: Some(RemoteIrohConfig {
                    enabled: true,
                    port: None,
                }),
                bearer_tokens: vec!["s3cr3t-token".into()],
                allowed_users: vec!["brendan@necessary.nu".into()],
                allowed_endpoints: vec!["node-alpha-01".into()],
                ..Default::default()
            };
            let auth = Authenticator::from_config(&cfg).expect("valid remote auth config");

            let mtls_accepted = auth.authenticate_http(&HttpAuthContext {
                client_cert_verified: true,
                client_cert_subject: Some("CN=ndeploy"),
                bound_loopback_or_unix: true,
                ..Default::default()
            }) == Ok(RemotePrincipal::ClientCert {
                subject: "CN=ndeploy".into(),
            });

            let bearer_accepted = auth.authenticate_http(&HttpAuthContext {
                authorization_header: Some("Bearer s3cr3t-token"),
                bound_loopback_or_unix: false,
                ..Default::default()
            }) == Ok(RemotePrincipal::BearerToken);

            let wrong_bearer_401 = auth.authenticate_http(&HttpAuthContext {
                authorization_header: Some("Bearer wrong-token"),
                ..Default::default()
            }) == Err(AuthRejection::Unauthorized);

            let tailscale_loopback_accepted = auth.authenticate_http(&HttpAuthContext {
                tailscale_user_header: Some("brendan@necessary.nu"),
                bound_loopback_or_unix: true,
                ..Default::default()
            }) == Ok(RemotePrincipal::TailscaleUser(
                "brendan@necessary.nu".into(),
            ));

            let tailscale_unknown_user_403 = auth.authenticate_http(&HttpAuthContext {
                tailscale_user_header: Some("stranger@example.com"),
                bound_loopback_or_unix: true,
                ..Default::default()
            }) == Err(AuthRejection::Forbidden);

            let tailscale_non_loopback_rejected = auth.authenticate_http(&HttpAuthContext {
                tailscale_user_header: Some("brendan@necessary.nu"),
                bound_loopback_or_unix: false,
                ..Default::default()
            }) == Err(AuthRejection::Unauthorized);

            let iroh_allowed_accepted = auth.authenticate_iroh("node-alpha-01")
                == Ok(RemotePrincipal::IrohEndpoint("node-alpha-01".into()));

            let iroh_unknown_403 =
                auth.authenticate_iroh("rogue-node") == Err(AuthRejection::Forbidden);

            let unauth = auth.authenticate_http(&HttpAuthContext::default());
            let unauthenticated_401_generic = matches!(
                unauth,
                Err(rej)
                    if rej.status_code() == 401
                        && rej.error_message() == "authentication required"
            );

            AuthFacts {
                public_proxy_rejected,
                mtls_accepted,
                bearer_accepted,
                wrong_bearer_401,
                tailscale_loopback_accepted,
                tailscale_unknown_user_403,
                tailscale_non_loopback_rejected,
                iroh_allowed_accepted,
                iroh_unknown_403,
                unauthenticated_401_generic,
            }
        }
        fn check(
            AuthFacts {
                public_proxy_rejected,
                mtls_accepted,
                bearer_accepted,
                wrong_bearer_401,
                tailscale_loopback_accepted,
                tailscale_unknown_user_403,
                tailscale_non_loopback_rejected,
                iroh_allowed_accepted,
                iroh_unknown_403,
                unauthenticated_401_generic,
            }: AuthFacts,
        ) -> Result<(), String> {
            if !public_proxy_rejected {
                return Err("trusted_tailscale_proxy on 0.0.0.0 must be rejected".into());
            }
            if !mtls_accepted || !bearer_accepted || !wrong_bearer_401 {
                return Err("mTLS or bearer token authentication failed".into());
            }
            if !tailscale_loopback_accepted
                || !tailscale_unknown_user_403
                || !tailscale_non_loopback_rejected
            {
                return Err("Tailscale proxy authentication boundary failed".into());
            }
            if !iroh_allowed_accepted || !iroh_unknown_403 || !unauthenticated_401_generic {
                return Err("iroh allowlist or unauthenticated rejection failed".into());
            }
            Ok(())
        }
        check(produce())
    }
}
