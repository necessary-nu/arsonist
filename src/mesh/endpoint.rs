//! The mesh's iroh endpoint: the host's key on one UDP port, only the
//! configured relays, trusted only through `relay_ca`, no address lookup
//! of any kind, and connections only with the hosts `[mesh.hosts]` lists.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use arsonist_base::warn;
use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, PortmapperConfig,
    QuicTransportConfig, VarInt, presets,
};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::mesh::config;

/// The protocol the mesh speaks on its connections.
pub const ALPN: &[u8] = b"arsonist/mesh/1";

/// The protocol of `arsonist mesh check`'s probes: a connection that
/// exchanges hellos and is closed, never carrying packets or replacing
/// the hosts' own connection.
pub const CHECK_ALPN: &[u8] = b"arsonist/mesh-check/1";

/// Codes the mesh closes connections with.
pub const CLOSE_NOT_A_MEMBER: u32 = 1;
pub const CLOSE_DUPLICATE: u32 = 2;
pub const CLOSE_REPLACED: u32 = 3;
pub const CLOSE_BAD_HELLO: u32 = 4;
pub const CLOSE_CHECKED: u32 = 5;

/// The relays the endpoint may use: exactly those listed, or none.
// [spec:ars:req:mesh.relays+2]
pub fn relay_mode(relays: &[config::RelayUrl]) -> Result<RelayMode> {
    if relays.is_empty() {
        return Ok(RelayMode::Disabled);
    }
    let urls = relays
        .iter()
        .map(|r| {
            r.as_str()
                .parse::<RelayUrl>()
                .with_context(|| format!("mesh.relays: {}", r.as_str()))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(RelayMode::Custom(RelayMap::from_iter(urls)))
}

/// Trust for relays' TLS: the certificates of the PEM file `pem` and no
/// other roots, public or the system's.
// [spec:ars:req:mesh.relays+2]
pub fn relay_tls(pem: &[u8], source: &Path) -> Result<CaTlsConfig> {
    let roots = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading certificates from {}", source.display()))?;
    if roots.is_empty() {
        bail!("{} holds no PEM certificate", source.display());
    }
    Ok(CaTlsConfig::custom_roots(roots))
}

/// A relay's connection as the mesh last logged it: connected, or the
/// error its last attempt to connect failed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayState {
    Connected,
    Failed(String),
}

/// What to log of the relays' connections given `now`, each relay's URL
/// and state, and what `logged` holds of them, which this brings up to
/// date: a relay that connected, and one whose attempts fail, again
/// whenever its error changes. A relay refused because its certificate
/// does not chain to `relay_ca` is named only here: the peers behind it
/// merely time out. `true` marks a warning.
// [spec:ars:req:mesh.relays+2]
pub fn relay_changes(
    logged: &mut BTreeMap<String, RelayState>,
    now: impl IntoIterator<Item = (String, RelayState)>,
) -> Vec<(bool, String)> {
    let mut lines = vec![];
    for (url, state) in now {
        if logged.get(&url) == Some(&state) {
            continue;
        }
        lines.push(match &state {
            RelayState::Connected => (false, format!("mesh: connected to the relay {url}")),
            RelayState::Failed(why) => (true, format!("mesh: the relay {url}: {why}")),
        });
        logged.insert(url, state);
    }
    lines
}

/// Admits only the listed hosts, both ways: the endpoint dials no other
/// EndpointId, and closes any other's connection once its handshake has
/// proved its key.
// [spec:ars:req:mesh.membership]
#[derive(Debug, Clone)]
pub struct Membership {
    members: Arc<Vec<EndpointId>>,
}

impl Membership {
    pub fn new(members: Vec<EndpointId>) -> Self {
        Self {
            members: Arc::new(members),
        }
    }

    pub fn admits(&self, id: &EndpointId) -> bool {
        self.members.contains(id)
    }
}

impl EndpointHooks for Membership {
    async fn before_connect<'a>(
        &'a self,
        remote: &'a EndpointAddr,
        _alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        if self.admits(&remote.id) {
            BeforeConnectOutcome::Accept
        } else {
            warn!("mesh: not dialing {}: it is not in [mesh.hosts]", remote.id);
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if self.admits(&conn.remote_id()) && [ALPN, CHECK_ALPN].contains(&conn.alpn()) {
            AfterHandshakeOutcome::accept()
        } else {
            warn!(
                "mesh: refused a connection from {}: it is not in [mesh.hosts]",
                conn.remote_id()
            );
            AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(CLOSE_NOT_A_MEMBER),
                reason: b"not a member of this mesh".to_vec(),
            }
        }
    }
}

/// Everything the endpoint is made from.
pub struct Options {
    pub key: SecretKey,
    /// The UDP addresses to bind: port `[mesh] port` on every address.
    pub bind: Vec<SocketAddr>,
    pub relays: RelayMode,
    pub relay_tls: Option<CaTlsConfig>,
    pub members: Membership,
    pub transport: QuicTransportConfig,
    /// The largest UDP payload to take from peers, from
    /// [`super::transport::max_udp_payload`].
    pub max_udp_payload: u16,
}

/// Binds the endpoint. It looks up no addresses: a peer is reached at the
/// addresses `[mesh.addresses]` gives, or through a listed relay.
// [spec:ars:req:mesh.membership]
// [spec:ars:req:mesh.relays+2]
// [spec:ars:req:network.datagrams]
pub async fn bind(options: Options) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(options.key)
        .alpns(vec![ALPN.to_vec(), CHECK_ALPN.to_vec()])
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .relay_mode(options.relays)
        .hooks(options.members)
        .transport_config(options.transport)
        .max_udp_payload_size(options.max_udp_payload)
        .clear_ip_transports();
    for addr in options.bind {
        builder = builder
            .bind_addr(addr)
            .with_context(|| format!("binding {addr}"))?;
    }
    if let Some(tls) = options.relay_tls {
        builder = builder.ca_tls_config(tls);
    }
    builder.bind().await.context("binding the mesh endpoint")
}

#[cfg(test)]
mod tests;
