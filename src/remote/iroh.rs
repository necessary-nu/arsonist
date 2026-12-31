//! Authenticated `iroh` control ALPN (`arsonist/control/v1`) listener for the
//! remote host control API on Linux.

use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use arsonist_client::{MIN_CLIENT_API_VERSION, remote::IROH_CONTROL_ALPN};
use arsonist_mesh::endpoint::{relay_mode, relay_tls};
use arsonist_mesh::key;
use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, PortmapperConfig, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

use crate::config::{Mesh, RemoteConfig};
use crate::remote::auth::Authenticator;
use crate::remote::https::{RemoteHandler, read_remote_request};
use crate::sandbox::daemon::admission::{Admission, Limits};
use crate::sandbox::daemon::routes::write_error;
use crate::{info, warn};

const CLOSE_UNAUTHORIZED: u32 = 10;
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

#[derive(Debug, Clone)]
struct ControlMembership {
    auth: Arc<Authenticator>,
}

impl EndpointHooks for ControlMembership {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let peer_id = conn.remote_id().to_string();
        if conn.alpn() == IROH_CONTROL_ALPN && self.auth.authenticate_iroh(&peer_id).is_ok() {
            AfterHandshakeOutcome::accept()
        } else {
            warn!("remote iroh: refused unauthorized control peer {peer_id}");
            AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(CLOSE_UNAUTHORIZED),
                reason: b"unauthorized remote control peer".to_vec(),
            }
        }
    }
}

/// Bound `iroh` remote control endpoint listening on `arsonist/control/v1`.
// [spec:ars:req:remote.transport.iroh]
pub struct BoundIrohControl {
    endpoint: Endpoint,
    auth: Arc<Authenticator>,
    limits: Limits,
}

impl BoundIrohControl {
    // [spec:ars:req:remote.transport.iroh]
    pub async fn bind_from_config(
        remote: &RemoteConfig,
        mesh: &Mesh,
        limits: Limits,
    ) -> Result<Self> {
        let iroh_cfg = remote
            .iroh
            .as_ref()
            .filter(|c| c.enabled)
            .context("remote.iroh is not enabled")?;
        let auth = Arc::new(Authenticator::from_config(remote)?);
        let secret = key::load(&mesh.key_file)?;
        let relays = relay_mode(&mesh.relays)?;
        let tls = match &mesh.relay_ca {
            Some(path) => {
                let pem = std::fs::read(path)
                    .with_context(|| format!("reading mesh.relay_ca {}", path.display()))?;
                Some(relay_tls(&pem, path)?)
            }
            None => None,
        };
        let port = iroh_cfg.port.unwrap_or(0);
        let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        Self::bind_with_parts(secret, bind_addr, relays, tls, auth, limits).await
    }

    pub async fn bind_with_parts(
        secret: SecretKey,
        bind_addr: SocketAddr,
        relays: RelayMode,
        relay_ca: Option<iroh::tls::CaTlsConfig>,
        auth: Arc<Authenticator>,
        limits: Limits,
    ) -> Result<Self> {
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .alpns(vec![IROH_CONTROL_ALPN.to_vec()])
            .clear_address_lookup()
            .portmapper_config(PortmapperConfig::Disabled)
            .relay_mode(relays)
            .hooks(ControlMembership { auth: auth.clone() })
            .clear_ip_transports()
            .bind_addr(bind_addr)
            .with_context(|| format!("binding remote iroh control endpoint on {bind_addr}"))?;
        if let Some(tls) = relay_ca {
            builder = builder.ca_tls_config(tls);
        }
        let endpoint = builder
            .bind()
            .await
            .context("binding remote iroh control endpoint")?;
        Ok(Self {
            endpoint,
            auth,
            limits,
        })
    }

    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    // [spec:ars:req:remote.transport.iroh]
    pub(crate) async fn serve_until<H: RemoteHandler>(
        self,
        handler: Arc<H>,
        shutdown: Arc<AtomicBool>,
    ) -> Result<()> {
        let admission = Admission::new(self.limits);
        info!("remote iroh control listening as {}", self.endpoint.id());

        let mut tasks = tokio::task::JoinSet::new();
        while !shutdown.load(Ordering::Acquire) {
            let incoming =
                match tokio::time::timeout(Duration::from_millis(50), self.endpoint.accept()).await
                {
                    Ok(Some(incoming)) => incoming,
                    Ok(None) => break,
                    Err(_) => continue,
                };
            let auth = self.auth.clone();
            let handler = handler.clone();
            let admission = admission.clone();
            let shutdown_conn = shutdown.clone();
            tasks.spawn(async move {
                let conn = match incoming.await {
                    Ok(conn) => conn,
                    Err(err) => {
                        warn!("remote iroh handshake failed: {err:#}");
                        return;
                    }
                };
                serve_connection(conn, auth, handler, admission, shutdown_conn).await;
            });
        }

        self.endpoint.close().await;
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

async fn serve_connection<H: RemoteHandler>(
    conn: Connection,
    auth: Arc<Authenticator>,
    handler: Arc<H>,
    admission: Admission,
    shutdown: Arc<AtomicBool>,
) {
    let peer_id = conn.remote_id().to_string();
    let principal = match auth.authenticate_iroh(&peer_id) {
        Ok(p) => p,
        Err(_) => {
            conn.close(
                VarInt::from_u32(CLOSE_UNAUTHORIZED),
                b"unauthorized remote control peer",
            );
            return;
        }
    };

    let mut streams = tokio::task::JoinSet::new();
    while !shutdown.load(Ordering::Acquire) {
        let (send, recv) =
            match tokio::time::timeout(Duration::from_millis(50), conn.accept_bi()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) => break,
                Err(_) => continue,
            };

        let Some(admitted) = admission.requests.try_acquire() else {
            let mut send = send;
            let mut buf = Vec::new();
            let _ = write_error(
                &mut buf,
                503,
                "Service Unavailable",
                "daemon is busy; try again",
            );
            let _ = send.write_all(&buf).await;
            let _ = send.finish();
            continue;
        };

        let principal = principal.clone();
        let handler = handler.clone();
        let admission = admission.clone();
        streams.spawn(async move {
            let mut admitted = admitted;
            handle_bi_stream(send, recv, &principal, &*handler, &admission, &mut admitted).await;
        });
    }

    while streams.join_next().await.is_some() {}
}

async fn handle_bi_stream<H: RemoteHandler>(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    principal: &crate::remote::RemotePrincipal,
    handler: &H,
    admission: &Admission,
    admitted: &mut crate::sandbox::daemon::admission::Permit,
) {
    let raw = match tokio::time::timeout(
        admission.request_timeout,
        read_bounded(&mut recv, MAX_REQUEST_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            let mut buf = Vec::new();
            let _ = write_error(&mut buf, 400, "Bad Request", &format!("{err:#}"));
            let _ = send.write_all(&buf).await;
            let _ = send.finish();
            return;
        }
        Err(_) => {
            let mut buf = Vec::new();
            let _ = write_error(
                &mut buf,
                408,
                "Request Timeout",
                "the request did not arrive before its deadline",
            );
            let _ = send.write_all(&buf).await;
            let _ = send.finish();
            return;
        }
    };

    let mut cursor = Cursor::new(raw);
    let request = match read_remote_request(&mut cursor) {
        Ok(Some(req)) => req,
        Ok(None) => {
            let _ = send.finish();
            return;
        }
        Err(err) => {
            let mut buf = Vec::new();
            let _ = write_error(&mut buf, 400, "Bad Request", &format!("{err:#}"));
            let _ = send.write_all(&buf).await;
            let _ = send.finish();
            return;
        }
    };

    let mut response = Vec::new();
    if request.path != "/v1/health" && request.api_version < MIN_CLIENT_API_VERSION {
        let _ = write_error(
            &mut response,
            426,
            "Upgrade Required",
            &format!(
                "this daemon serves clients of API {MIN_CLIENT_API_VERSION} or later, and this one speaks API {}",
                request.api_version
            ),
        );
    } else if let Err(err) = handler.handle(principal, &request, &mut response, admission, admitted)
    {
        response.clear();
        let _ = write_error(
            &mut response,
            500,
            "Internal Server Error",
            &format!("{err:#}"),
        );
    }

    let _ = send.write_all(&response).await;
    let _ = send.finish();
}

async fn read_bounded(recv: &mut iroh::endpoint::RecvStream, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Some(n) = recv.read(&mut chunk).await? {
        ensure!(
            out.len().saturating_add(n) <= limit,
            "remote iroh request exceeds size limit"
        );
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use arsonist_client::HealthStatus;

    use super::*;
    use crate::config::RemoteIrohConfig;
    use crate::remote::auth::RemotePrincipal;
    use crate::remote::https::RemoteRequest;
    use crate::sandbox::daemon::routes::write_json;

    struct HealthOnly;

    impl RemoteHandler for HealthOnly {
        fn handle(
            &self,
            _principal: &RemotePrincipal,
            request: &RemoteRequest,
            mut writer: &mut dyn std::io::Write,
            _admission: &Admission,
            _admitted: &mut crate::sandbox::daemon::admission::Permit,
        ) -> Result<()> {
            if request.path == "/v1/health" {
                let status = HealthStatus {
                    ok: true,
                    version: "0.2.0".into(),
                    api_version: arsonist_client::API_VERSION,
                    min_client_api_version: MIN_CLIENT_API_VERSION,
                    active_runs: 0,
                    ready: true,
                    problems: vec![],
                    backend: None,
                    capacity: None,
                };
                write_json(&mut writer, 200, "OK", &status)
            } else {
                write_error(&mut writer, 404, "Not Found", "unknown endpoint")
            }
        }
    }

    async fn client_endpoint(key: SecretKey) -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .secret_key(key)
            .clear_address_lookup()
            .portmapper_config(PortmapperConfig::Disabled)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap()
    }

    // [spec:ars:req:remote.transport.iroh/test]
    #[test]
    fn iroh_control_listener_authenticates_and_bounds_streams() -> Result<(), String> {
        struct IrohControlFacts {
            rogue_rejected: bool,
            allowed_health_200: bool,
            excess_stream_503: bool,
            stalled_stream_408: bool,
        }
        fn produce() -> IrohControlFacts {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async {
                let server_key = SecretKey::generate();
                let allowed_key = SecretKey::generate();
                let rogue_key = SecretKey::generate();
                let allowed_id = allowed_key.public().to_string();

                let cfg = RemoteConfig {
                    iroh: Some(RemoteIrohConfig {
                        enabled: true,
                        port: Some(0),
                    }),
                    allowed_endpoints: vec![allowed_id],
                    ..Default::default()
                };
                let auth = Arc::new(Authenticator::from_config(&cfg).unwrap());
                let limits = Limits {
                    requests: 1,
                    streams: 1,
                    request_timeout: Duration::from_millis(450),
                };

                let bound = BoundIrohControl::bind_with_parts(
                    server_key,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    RelayMode::Disabled,
                    None,
                    auth,
                    limits,
                )
                .await
                .unwrap();
                let server_addr = bound.endpoint_addr();
                let shutdown = Arc::new(AtomicBool::new(false));
                let shutdown_bg = shutdown.clone();
                let server_task = tokio::spawn(async move {
                    bound
                        .serve_until(Arc::new(HealthOnly), shutdown_bg)
                        .await
                        .unwrap();
                });

                let rogue = client_endpoint(rogue_key).await;
                let rogue_rejected =
                    match rogue.connect(server_addr.clone(), IROH_CONTROL_ALPN).await {
                        Err(_) => true,
                        Ok(conn) => {
                            conn.open_bi().await.is_err() || {
                                let (mut s, mut r) = conn.open_bi().await.unwrap();
                                let _ = s.write_all(b"GET /v1/health HTTP/1.1\r\n\r\n").await;
                                let _ = s.finish();
                                r.read_to_end(4096).await.is_err()
                            }
                        }
                    };
                rogue.close().await;

                let allowed = client_endpoint(allowed_key).await;
                let conn = allowed
                    .connect(server_addr, IROH_CONTROL_ALPN)
                    .await
                    .unwrap();

                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                send.finish().unwrap();
                let ok_bytes = recv.read_to_end(16 * 1024).await.unwrap();
                let ok_text = String::from_utf8_lossy(&ok_bytes);

                // Hold the single admission slot with an unfinished stream, then
                // open a second stream to observe 503 and wait for the first to
                // hit 408.
                let (mut hold_send, mut hold_recv) = conn.open_bi().await.unwrap();
                hold_send.write_all(b"GET /v1/health").await.unwrap();
                tokio::time::sleep(Duration::from_millis(80)).await;

                let (mut excess_send, mut excess_recv) = conn.open_bi().await.unwrap();
                excess_send
                    .write_all(b"GET /v1/health HTTP/1.1\r\n\r\n")
                    .await
                    .unwrap();
                excess_send.finish().unwrap();
                let excess_bytes = excess_recv.read_to_end(16 * 1024).await.unwrap();
                let excess_text = String::from_utf8_lossy(&excess_bytes);

                let stalled_bytes = hold_recv.read_to_end(16 * 1024).await.unwrap();
                let stalled_text = String::from_utf8_lossy(&stalled_bytes);
                drop(hold_send);

                conn.close(0u32.into(), b"done");
                allowed.close().await;
                shutdown.store(true, Ordering::Release);
                server_task.await.unwrap();

                IrohControlFacts {
                    rogue_rejected,
                    allowed_health_200: ok_text.starts_with("HTTP/1.1 200 "),
                    excess_stream_503: excess_text.starts_with("HTTP/1.1 503 "),
                    stalled_stream_408: stalled_text.starts_with("HTTP/1.1 408 "),
                }
            })
        }
        fn check(
            IrohControlFacts {
                rogue_rejected,
                allowed_health_200,
                excess_stream_503,
                stalled_stream_408,
            }: IrohControlFacts,
        ) -> Result<(), String> {
            if !rogue_rejected {
                return Err("unlisted iroh EndpointId was not rejected".into());
            }
            if !allowed_health_200 {
                return Err("allowed iroh EndpointId did not receive 200 on /v1/health".into());
            }
            if !excess_stream_503 {
                return Err("excess concurrent iroh stream did not receive 503".into());
            }
            if !stalled_stream_408 {
                return Err("stalled iroh stream did not time out with 408".into());
            }
            Ok(())
        }
        check(produce())
    }
}
