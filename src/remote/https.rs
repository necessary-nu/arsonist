//! Bounded HTTPS (rustls with aws-lc-rs) and loopback/Unix trusted-proxy
//! listener for the authenticated remote control API.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use arsonist_client::{
    API_VERSION_HEADER, HealthStatus, MIN_CLIENT_API_VERSION, remote::TAILSCALE_USER_HEADER,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use crate::remote::auth::{
    Authenticator, HttpAuthContext, RemoteConfig, RemoteHttpsConfig, RemotePrincipal,
};
use crate::sandbox::daemon::admission::{Admission, Limits, Permit, is_timeout, request_deadline};
use crate::sandbox::daemon::routes::{write_error, write_json};
use crate::sandbox::daemon::{ReadTimeout, SandboxBackend};
use crate::sandbox::trust::Scope;
use crate::{info, warn};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct RemoteRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
    pub api_version: u32,
    pub authorization: Option<String>,
    pub tailscale_user: Option<String>,
}

pub(crate) trait RemoteHandler: Send + Sync + 'static {
    fn handle(
        &self,
        principal: &RemotePrincipal,
        request: &RemoteRequest,
        writer: &mut dyn Write,
        admission: &Admission,
        admitted: &mut Permit,
    ) -> Result<()>;
}

pub(crate) struct BackendRemoteHandler<B> {
    pub(crate) config: Arc<crate::config::Config>,
    pub(crate) backend: Arc<B>,
    pub(crate) builds: Arc<crate::remote::builds::BuildRegistry>,
}

impl<B: SandboxBackend> RemoteHandler for BackendRemoteHandler<B> {
    fn handle(
        &self,
        principal: &RemotePrincipal,
        request: &RemoteRequest,
        mut writer: &mut dyn Write,
        admission: &Admission,
        admitted: &mut Permit,
    ) -> Result<()> {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/v1/health") => {
                let health: HealthStatus = self.backend.health(&Scope::All);
                write_json(&mut writer, 200, "OK", &health)
            }
            // [spec:ars:req:remote.host]
            ("GET", "/v1/host") => {
                let health = self.backend.health(&Scope::All);
                let summary = crate::remote::host::build_host_summary(&self.config, &health);
                write_json(&mut writer, 200, "OK", &summary)
            }
            // [spec:ars:req:remote.mesh]
            ("GET", "/v1/mesh") => {
                let snapshot = crate::remote::mesh::build_mesh_snapshot(&self.config);
                write_json(&mut writer, 200, "OK", &snapshot)
            }
            // [spec:ars:req:remote.stacks]
            // [spec:ars:req:remote.stacks.secrets-redaction]
            (_, path) if path == "/v1/stacks" || path.starts_with("/v1/stacks/") => {
                crate::remote::stacks::handle_stacks_request(
                    &self.config,
                    principal,
                    request,
                    writer,
                    admission,
                    admitted,
                )
            }
            // [spec:ars:req:remote.builds]
            ("POST", "/v1/builds") => {
                let parsed: arsonist_client::remote::BuildRequest =
                    match serde_json::from_slice(&request.body) {
                        Ok(req) => req,
                        Err(err) => {
                            return write_error(
                                &mut writer,
                                400,
                                "Bad Request",
                                &format!("invalid build request: {err}"),
                            );
                        }
                    };
                match self.builds.start(self.config.clone(), parsed) {
                    Ok(summary) => write_json(&mut writer, 202, "Accepted", &summary),
                    Err(err) => write_error(&mut writer, 400, "Bad Request", &format!("{err:#}")),
                }
            }
            // [spec:ars:req:remote.builds]
            ("GET", "/v1/builds") => {
                let builds = self.builds.list();
                write_json(&mut writer, 200, "OK", &builds)
            }
            // [spec:ars:req:remote.builds]
            ("GET", path) if path.starts_with("/v1/builds/") => {
                let rest = &path["/v1/builds/".len()..];
                if let Some(id) = rest.strip_suffix("/events") {
                    self.builds.stream_events(id, writer, admission, admitted)
                } else {
                    match self.builds.get(rest) {
                        Some(detail) => write_json(&mut writer, 200, "OK", &detail),
                        None => write_error(&mut writer, 404, "Not Found", "unknown build"),
                    }
                }
            }
            _ => write_error(&mut writer, 404, "Not Found", "unknown endpoint"),
        }
    }
}

/// Builds a `rustls::ServerConfig` strictly using the `aws-lc-rs` crypto
/// provider, loading server cert/key PEM files and optional client CA roots.
// [spec:ars:req:remote.transport.https]
pub fn build_tls_config(
    https: &RemoteHttpsConfig,
    require_client_cert: bool,
) -> Result<Arc<ServerConfig>> {
    let cert_file = https
        .cert_file
        .as_ref()
        .context("remote.https.cert_file is required for TLS")?;
    let key_file = https
        .key_file
        .as_ref()
        .context("remote.https.key_file is required for TLS")?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("opening {}", cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing PEM certificates from {}", cert_file.display()))?;
    ensure!(
        !certs.is_empty(),
        "{} holds no PEM certificate",
        cert_file.display()
    );
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading PEM private key from {}", key_file.display()))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("configuring TLS protocol versions")?;

    let builder = if let Some(ca_file) = &https.client_ca_file {
        let mut roots = RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_file)
            .with_context(|| format!("opening {}", ca_file.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing client CA PEM from {}", ca_file.display()))?;
        ensure!(
            !ca_certs.is_empty(),
            "{} holds no CA certificate",
            ca_file.display()
        );
        for cert in ca_certs {
            roots
                .add(cert)
                .with_context(|| format!("adding client CA from {}", ca_file.display()))?;
        }
        let verifier_builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let verifier = if require_client_cert {
            verifier_builder.build()
        } else {
            verifier_builder.allow_unauthenticated().build()
        }
        .context("building mTLS client verifier")?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let config = builder
        .with_single_cert(certs, key)
        .context("configuring remote HTTPS server certificate and key")?;
    Ok(Arc::new(config))
}

struct TimeoutTcp(TcpStream);

impl Read for TimeoutTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TimeoutTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl ReadTimeout for TimeoutTcp {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }
}

struct TlsStream(StreamOwned<ServerConnection, TimeoutTcp>);

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl ReadTimeout for TlsStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.sock.set_read_timeout(timeout)
    }
}

/// Bound remote HTTPS listener ready to serve until `shutdown` is raised.
// [spec:ars:req:remote.transport.https]
pub struct BoundHttpsListener {
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    bound_addr: SocketAddr,
    auth: Arc<Authenticator>,
    limits: Limits,
    bound_loopback: bool,
}

impl BoundHttpsListener {
    // [spec:ars:req:remote.transport.https]
    pub fn bind(config: &RemoteConfig, limits: Limits) -> Result<Self> {
        let auth = Arc::new(Authenticator::from_config(config)?);
        let https = config
            .https
            .as_ref()
            .context("no [remote.https] table configured")?;
        let bind_addr = https
            .bind
            .context("remote.https.bind is required for TCP listener")?;

        let require_client_cert = https.client_ca_file.is_some()
            && config.bearer_tokens.is_empty()
            && config.bearer_token_files.is_empty()
            && !https.trusted_tailscale_proxy;

        let tls = if https.cert_file.is_some() || https.key_file.is_some() {
            Some(build_tls_config(https, require_client_cert)?)
        } else {
            ensure!(
                https.trusted_tailscale_proxy && bind_addr.ip().is_loopback(),
                "plaintext remote listener is permitted only on loopback behind trusted_tailscale_proxy"
            );
            None
        };

        let listener = TcpListener::bind(bind_addr)
            .with_context(|| format!("binding remote HTTPS listener on {bind_addr}"))?;
        let bound_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            tls,
            bound_addr,
            auth,
            limits,
            bound_loopback: bound_addr.ip().is_loopback(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    // [spec:ars:req:remote.transport.https]
    pub(crate) fn serve_until<H: RemoteHandler>(
        self,
        handler: Arc<H>,
        shutdown: Arc<AtomicBool>,
    ) -> Result<()> {
        let admission = Admission::new(self.limits);
        info!("remote control listener bound at {}", self.bound_addr);

        let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    workers.retain(|h| !h.is_finished());
                    let Some(admitted) = admission.requests.try_acquire() else {
                        refuse_tcp(stream, self.tls.clone());
                        continue;
                    };
                    let _ = stream.set_nonblocking(false);
                    let tls = self.tls.clone();
                    let auth = self.auth.clone();
                    let handler = handler.clone();
                    let admission = admission.clone();
                    let bound_loopback = self.bound_loopback;
                    let spawned = thread::Builder::new()
                        .name("arsonist-remote-https".into())
                        .spawn(move || {
                            let mut admitted = admitted;
                            if let Err(err) = handle_tcp_connection(
                                stream,
                                tls,
                                &auth,
                                &*handler,
                                &admission,
                                &mut admitted,
                                bound_loopback,
                            ) {
                                warn!("remote HTTPS connection error: {err:#}");
                            }
                        });
                    match spawned {
                        Ok(worker) => workers.push(worker),
                        Err(err) => warn!("remote HTTPS could not spawn handler: {err}"),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    warn!("remote HTTPS accept error: {e}");
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }

        for worker in workers {
            let _ = worker.join();
        }
        Ok(())
    }
}

/// Serves the remote control API over a Unix socket (behind a trusted local
/// reverse proxy) until `shutdown` is raised.
// [spec:ars:req:remote.transport.https]
#[cfg(unix)]
pub(crate) fn serve_remote_unix_until<H: RemoteHandler>(
    config: &RemoteConfig,
    limits: Limits,
    handler: Arc<H>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let auth = Arc::new(Authenticator::from_config(config)?);
    let https = config
        .https
        .as_ref()
        .context("no [remote.https] table configured")?;
    let socket_path = https
        .unix_socket
        .as_ref()
        .context("remote.https.unix_socket is required")?;

    let listener = crate::sandbox::daemon::bind_socket(socket_path, None)?;
    let admission = Admission::new(limits);
    info!("remote control Unix listener at {}", socket_path.display());

    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                workers.retain(|h| !h.is_finished());
                let Some(admitted) = admission.requests.try_acquire() else {
                    let mut stream = stream;
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
                    let _ = write_error(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "daemon is busy; try again",
                    );
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let auth = auth.clone();
                let handler = handler.clone();
                let admission = admission.clone();
                let spawned = thread::Builder::new()
                    .name("arsonist-remote-unix".into())
                    .spawn(move || {
                        let mut admitted = admitted;
                        if let Err(err) = handle_unix_connection(
                            stream,
                            &auth,
                            &*handler,
                            &admission,
                            &mut admitted,
                        ) {
                            warn!("remote Unix connection error: {err:#}");
                        }
                    });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(err) => warn!("remote Unix could not spawn handler: {err}"),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                warn!("remote Unix accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn refuse_tcp(stream: TcpStream, tls: Option<Arc<ServerConfig>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if let Some(tls) = tls {
        if let Ok(conn) = ServerConnection::new(tls) {
            let mut tls_stream = StreamOwned::new(conn, TimeoutTcp(stream));
            while tls_stream.conn.is_handshaking() {
                if tls_stream.conn.complete_io(&mut tls_stream.sock).is_err() {
                    return;
                }
            }
            let _ = write_error(
                &mut tls_stream,
                503,
                "Service Unavailable",
                "daemon is busy; try again",
            );
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.flush();
            let _ = tls_stream.sock.0.shutdown(Shutdown::Write);
        }
    } else {
        let mut tcp = stream;
        let _ = write_error(
            &mut tcp,
            503,
            "Service Unavailable",
            "daemon is busy; try again",
        );
        let _ = tcp.shutdown(Shutdown::Write);
    }
}

fn handle_tcp_connection<H: RemoteHandler>(
    stream: TcpStream,
    tls: Option<Arc<ServerConfig>>,
    auth: &Authenticator,
    handler: &H,
    admission: &Admission,
    admitted: &mut Permit,
    bound_loopback: bool,
) -> Result<()> {
    let _ = stream.set_write_timeout(Some(admission.request_timeout));
    if let Some(tls) = tls {
        let _ = stream.set_read_timeout(Some(admission.request_timeout));
        let conn = ServerConnection::new(tls).context("creating TLS server connection")?;
        let mut tls_stream = TlsStream(StreamOwned::new(conn, TimeoutTcp(stream)));
        // Drive the handshake before inspecting peer certificates so mTLS
        // verification finishes within the request deadline.
        while tls_stream.0.conn.is_handshaking() {
            tls_stream
                .0
                .conn
                .complete_io(&mut tls_stream.0.sock)
                .context("completing remote TLS handshake")?;
        }
        let client_cert_verified = tls_stream
            .0
            .conn
            .peer_certificates()
            .is_some_and(|certs| !certs.is_empty());
        handle_stream(
            tls_stream,
            client_cert_verified,
            bound_loopback,
            auth,
            handler,
            admission,
            admitted,
        )
    } else {
        handle_stream(
            TimeoutTcp(stream),
            false,
            bound_loopback,
            auth,
            handler,
            admission,
            admitted,
        )
    }
}

#[cfg(unix)]
fn handle_unix_connection<H: RemoteHandler>(
    stream: UnixStream,
    auth: &Authenticator,
    handler: &H,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    let _ = stream.set_write_timeout(Some(admission.request_timeout));
    handle_stream(stream, false, true, auth, handler, admission, admitted)
}

fn handle_stream<S, H>(
    stream: S,
    client_cert_verified: bool,
    bound_loopback_or_unix: bool,
    auth: &Authenticator,
    handler: &H,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()>
where
    S: Read + Write + ReadTimeout,
    H: RemoteHandler,
{
    let mut reader = BufReader::new(request_deadline(stream, admission.request_timeout));
    let request = match read_remote_request(&mut reader) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(err) => {
            let (code, reason) = if is_timeout(&err) {
                (408, "Request Timeout")
            } else {
                (400, "Bad Request")
            };
            let _ = write_error(
                reader.get_mut().get_mut(),
                code,
                reason,
                &format!("{err:#}"),
            );
            return Err(err);
        }
    };
    reader.get_mut().lift()?;
    let writer = reader.get_mut().get_mut();

    let auth_ctx = HttpAuthContext {
        client_cert_verified,
        client_cert_subject: client_cert_verified.then_some("mtls-client"),
        authorization_header: request.authorization.as_deref(),
        tailscale_user_header: request.tailscale_user.as_deref(),
        bound_loopback_or_unix,
    };
    let principal = match auth.authenticate_http(&auth_ctx) {
        Ok(p) => p,
        Err(rej) => {
            write_error(writer, rej.status_code(), rej.reason(), rej.error_message())?;
            return Ok(());
        }
    };

    if request.path != "/v1/health" && request.api_version < MIN_CLIENT_API_VERSION {
        return write_error(
            writer,
            426,
            "Upgrade Required",
            &format!(
                "this daemon serves clients of API {MIN_CLIENT_API_VERSION} or later, and this one speaks API {}",
                request.api_version
            ),
        );
    }

    handler.handle(&principal, &request, writer, admission, admitted)
}

fn head_line(reader: &mut impl BufRead, left: usize) -> Result<String> {
    let mut line = Vec::new();
    reader
        .by_ref()
        .take(left as u64 + 1)
        .read_until(b'\n', &mut line)?;
    ensure!(line.len() <= left, "HTTP headers too large");
    String::from_utf8(line).context("HTTP head is not UTF-8")
}

pub(crate) fn read_remote_request(reader: &mut impl BufRead) -> Result<Option<RemoteRequest>> {
    let request_line = head_line(reader, MAX_HEADER_BYTES)?;
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let target = parts.next().context("missing HTTP target")?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut req = RemoteRequest {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        body: Vec::new(),
        api_version: 1,
        authorization: None,
        tailscale_user: None,
    };

    let mut used = request_line.len();
    let mut content_length = 0usize;
    loop {
        let line = head_line(reader, MAX_HEADER_BYTES - used)?;
        ensure!(!line.is_empty(), "unexpected EOF reading HTTP headers");
        used += line.len();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().context("invalid Content-Length header")?;
            ensure!(content_length <= MAX_BODY_BYTES, "request body too large");
        } else if name.eq_ignore_ascii_case(API_VERSION_HEADER) {
            req.api_version = value.parse().context("invalid API version header")?;
        } else if name.eq_ignore_ascii_case("authorization") {
            req.authorization = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case(TAILSCALE_USER_HEADER) {
            req.tailscale_user = Some(value.to_owned());
        }
    }
    if content_length > MAX_BODY_BYTES {
        bail!("request body too large");
    }
    req.body = vec![0u8; content_length];
    reader
        .read_exact(&mut req.body)
        .context("reading HTTP request body")?;
    Ok(Some(req))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::sync::mpsc;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection};

    use super::*;
    use crate::remote::auth::RemoteHttpsConfig;

    struct StaticHealthHandler;

    impl RemoteHandler for StaticHealthHandler {
        fn handle(
            &self,
            _principal: &RemotePrincipal,
            request: &RemoteRequest,
            mut writer: &mut dyn Write,
            _admission: &Admission,
            _admitted: &mut Permit,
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

    fn make_ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    fn tls_request(
        addr: SocketAddr,
        client_cfg: Arc<ClientConfig>,
        raw_req: &str,
    ) -> Result<String> {
        let tcp = TcpStream::connect(addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(client_cfg, name)?;
        let mut tls = StreamOwned::new(conn, tcp);
        let _ = tls.write_all(raw_req.as_bytes());
        let _ = tls.flush();
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    // [spec:ars:req:remote.transport.https/test]
    #[test]
    fn https_listener_enforces_tls_auth_and_admission() -> Result<(), String> {
        struct HttpsFacts {
            unauth_is_401: bool,
            bearer_is_200: bool,
            mtls_is_200: bool,
            trickled_is_408: bool,
            excess_is_503: bool,
            recovers_after_release: bool,
        }
        fn produce() -> HttpsFacts {
            let dir =
                std::env::temp_dir().join(format!("arsonist-remote-https-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();

            let ca = make_ca("arsonist-test-ca");
            let server_key = KeyPair::generate().unwrap();
            let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let server_cert = server_params.signed_by(&server_key, &ca).unwrap();

            let client_key = KeyPair::generate().unwrap();
            let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let client_cert = client_params.signed_by(&client_key, &ca).unwrap();

            let cert_path = dir.join("server.crt");
            let key_path = dir.join("server.key");
            let ca_path = dir.join("ca.crt");
            fs::write(&cert_path, server_cert.pem()).unwrap();
            fs::write(&key_path, server_key.serialize_pem()).unwrap();
            fs::write(&ca_path, ca.pem()).unwrap();

            let remote_cfg = RemoteConfig {
                https: Some(RemoteHttpsConfig {
                    bind: Some("127.0.0.1:0".parse().unwrap()),
                    cert_file: Some(cert_path),
                    key_file: Some(key_path),
                    client_ca_file: Some(ca_path),
                    ..Default::default()
                }),
                bearer_tokens: vec!["tok-live-1".into()],
                ..Default::default()
            };

            let limits = Limits {
                requests: 1,
                streams: 1,
                request_timeout: Duration::from_millis(600),
            };
            let listener = BoundHttpsListener::bind(&remote_cfg, limits).unwrap();
            let addr = listener.local_addr();
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_bg = shutdown.clone();
            let server = thread::spawn(move || {
                listener
                    .serve_until(Arc::new(StaticHealthHandler), shutdown_bg)
                    .unwrap();
            });

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut roots = RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();

            let no_cert_client = Arc::new(
                ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_no_client_auth(),
            );
            let mtls_client = Arc::new(
                ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_client_auth_cert(
                        vec![client_cert.der().clone()],
                        PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
                    )
                    .unwrap(),
            );

            let unauth = tls_request(
                addr,
                no_cert_client.clone(),
                "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .unwrap();
            let bearer = tls_request(
                addr,
                no_cert_client.clone(),
                "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-live-1\r\n\r\n",
            )
            .unwrap();
            let mtls = tls_request(
                addr,
                mtls_client.clone(),
                "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .unwrap();

            // Hold the single request permit with an idle TLS peer, verify a
            // second caller receives 503, then verify the idle peer times out
            // with 408 and normal traffic recovers.
            let (ready_tx, ready_rx) = mpsc::channel();
            let hold_client = no_cert_client.clone();
            let holder = thread::spawn(move || {
                let tcp = TcpStream::connect(addr).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                let conn = ClientConnection::new(hold_client, name).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                tls.write_all(b"GET /v1/health").unwrap();
                tls.flush().unwrap();
                let _ = ready_tx.send(());
                let mut out = Vec::new();
                let _ = tls.read_to_end(&mut out);
                String::from_utf8_lossy(&out).into_owned()
            });
            ready_rx.recv().unwrap();
            thread::sleep(Duration::from_millis(50));

            let excess = tls_request(
                addr,
                mtls_client.clone(),
                "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .unwrap();
            let trickled = holder.join().unwrap();

            let mut recovered = false;
            for _ in 0..20 {
                if let Ok(resp) = tls_request(
                    addr,
                    mtls_client.clone(),
                    "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
                ) && resp.starts_with("HTTP/1.1 200 ")
                {
                    recovered = true;
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }

            shutdown.store(true, Ordering::Release);
            server.join().unwrap();
            let _ = fs::remove_dir_all(&dir);

            HttpsFacts {
                unauth_is_401: unauth.starts_with("HTTP/1.1 401 "),
                bearer_is_200: bearer.starts_with("HTTP/1.1 200 "),
                mtls_is_200: mtls.starts_with("HTTP/1.1 200 "),
                trickled_is_408: trickled.starts_with("HTTP/1.1 408 "),
                excess_is_503: excess.starts_with("HTTP/1.1 503 "),
                recovers_after_release: recovered,
            }
        }
        fn check(
            HttpsFacts {
                unauth_is_401,
                bearer_is_200,
                mtls_is_200,
                trickled_is_408,
                excess_is_503,
                recovers_after_release,
            }: HttpsFacts,
        ) -> Result<(), String> {
            if !unauth_is_401 {
                return Err("unauthenticated HTTPS request did not receive 401".into());
            }
            if !bearer_is_200 || !mtls_is_200 {
                return Err(
                    "authenticated HTTPS request (bearer or mTLS) did not receive 200".into(),
                );
            }
            if !trickled_is_408 {
                return Err("stalled HTTPS request did not time out with 408".into());
            }
            if !excess_is_503 || !recovers_after_release {
                return Err("bounded admission did not return 503 or failed to recover".into());
            }
            Ok(())
        }
        check(produce())
    }
}
