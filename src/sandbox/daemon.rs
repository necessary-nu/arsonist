//! Local Unix-socket HTTP/NDJSON and framed-stdio daemon (`arsonist serve`).
//! Its routes are shared with the Windows named pipe; its wire types and
//! client live in `arsonist-client`.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{self, Read};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::Duration;

use anyhow::Result;
#[cfg(unix)]
use nix::unistd::Group;

pub use self::admission::Limits;
#[cfg(unix)]
use self::admission::{Admission, Permit};
#[cfg(unix)]
use self::routes::{handle_request, write_error};
#[cfg(unix)]
pub use self::socket::bind_socket;
#[cfg(unix)]
use crate::sandbox::trust::Access;
use crate::sandbox::{
    runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest, SandboxManager, Started},
    trust::{Peer, Scope},
    volumes::VolumeInfo,
};
#[cfg(unix)]
use crate::{info, warn};
pub use arsonist_client::transport::ReadTimeout;
#[cfg(unix)]
pub use arsonist_client::unix::{peer_uid, server_uid_trusted};
pub use arsonist_client::{Client, DaemonError, HealthStatus, ImageInfo, PulledImage, RunEvent};

/// What the daemon serves, each operation within the caller's scope.
// [spec:ars:req:sandbox.daemon.trust-domain]
pub trait SandboxBackend: Send + Sync + 'static {
    /// Start a run for `peer`, telling `on_started` of it and the
    /// generations it boots before its guest runs anything.
    fn run(
        &self,
        peer: &Peer,
        request: &RunRequest,
        io: RunIo,
        on_started: Box<dyn FnOnce(&Started) + Send>,
    ) -> Result<RunOutcome>;
    fn cancel(&self, scope: &Scope, id: &str, force: bool) -> bool;
    fn cancel_all(&self, force: bool);
    fn list_runs(&self, scope: &Scope) -> Vec<ActiveRunInfo>;
    fn list_volumes(&self, scope: &Scope) -> Result<Vec<VolumeInfo>>;
    fn delete_volume(&self, scope: &Scope, name: &str) -> Result<bool>;

    /// Pull and convert an image for `peer`.
    // [spec:ars:req:sandbox.daemon.images]
    fn pull_image(&self, peer: &Peer, reference: &str) -> Result<PulledImage> {
        let _ = (peer, reference);
        anyhow::bail!("this backend pulls no images")
    }

    /// The installed images `scope` may see.
    // [spec:ars:req:sandbox.daemon.images]
    fn list_images(&self, scope: &Scope) -> Result<Vec<ImageInfo>> {
        let _ = scope;
        Ok(Vec::new())
    }

    /// The daemon's health as `scope` may see it. A backend that cannot
    /// tell whether it could boot a run says it could not.
    // [spec:ars:req:sandbox.daemon.readiness]
    fn health(&self, scope: &Scope) -> HealthStatus {
        crate::sandbox::health::unknown(self.list_runs(scope).len())
    }
}

impl SandboxBackend for SandboxManager {
    fn run(
        &self,
        peer: &Peer,
        request: &RunRequest,
        io: RunIo,
        on_started: Box<dyn FnOnce(&Started) + Send>,
    ) -> Result<RunOutcome> {
        self.run_as(peer, request, io, on_started)
    }

    fn cancel(&self, scope: &Scope, id: &str, force: bool) -> bool {
        self.cancel_in(scope, id, force)
    }

    fn cancel_all(&self, force: bool) {
        SandboxManager::cancel_all(self, force);
    }

    fn list_runs(&self, scope: &Scope) -> Vec<ActiveRunInfo> {
        self.list_runs_in(scope)
    }

    fn list_volumes(&self, scope: &Scope) -> Result<Vec<VolumeInfo>> {
        self.volumes_in(scope).list()
    }

    fn delete_volume(&self, scope: &Scope, name: &str) -> Result<bool> {
        self.volumes_in(scope).delete(name)
    }

    fn health(&self, scope: &Scope) -> HealthStatus {
        self.health_in(scope)
    }

    fn pull_image(&self, peer: &Peer, reference: &str) -> Result<PulledImage> {
        self.pull_image_as(peer, reference)
    }

    fn list_images(&self, scope: &Scope) -> Result<Vec<ImageInfo>> {
        self.list_images_in(scope)
    }
}

// [spec:ars:req:sandbox.daemon]
pub fn uid_permitted(peer: u32, allowed: &[u32], server_uid: u32) -> bool {
    if peer == 0 {
        return true;
    }
    if allowed.is_empty() {
        peer == server_uid
    } else {
        allowed.contains(&peer)
    }
}

// [spec:ars:req:sandbox.daemon]
#[cfg(unix)]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    serve_grouped(socket_path, None, backend, access, limits, shutdown)
}

/// Serves until `shutdown` on a socket that `group`, when given, owns.
/// The group only reaches the socket; `access` still decides which peers
/// it admits.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.socket-group]
#[cfg(unix)]
pub fn serve_grouped<B: SandboxBackend>(
    socket_path: &Path,
    group: Option<&Group>,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let listener = bind_socket(socket_path, group)?;
    let admission = Admission::new(limits);
    info!("sandbox daemon listening at {}", socket_path.display());

    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                workers.retain(|h| !h.is_finished());
                let Some(admitted) = admission.requests.try_acquire() else {
                    refuse(stream);
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let backend = backend.clone();
                let access = access.clone();
                let admission = admission.clone();
                let spawned =
                    thread::Builder::new()
                        .name("arsonist-daemon".into())
                        .spawn(move || {
                            // Held until the thread ends, so the gates count threads.
                            let mut admitted = admitted;
                            if let Err(err) = handle_connection(
                                stream,
                                &*backend,
                                &access,
                                &admission,
                                &mut admitted,
                            ) {
                                warn!("daemon connection error: {err:#}");
                            }
                        });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(err) => warn!("daemon could not start a connection handler: {err}"),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                warn!("daemon accept error: {e}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    backend.cancel_all(false);
    for worker in workers {
        let _ = worker.join();
    }
    let _ = fs::remove_file(socket_path);
    Ok(())
}

pub(crate) mod admission;
mod detach;
#[cfg(all(test, unix))]
mod detach_tests;
mod events;
pub(crate) mod routes;
#[cfg(all(test, unix))]
mod secrets_tests;
#[cfg(unix)]
mod socket;
#[cfg(all(test, unix))]
mod socket_tests;
pub mod windows;
#[cfg(not(unix))]
pub use windows::serve_until;

/// Half-close writes and briefly drain unread request bytes so Linux Unix
/// sockets do not turn an early HTTP 403 into EPIPE/ECONNRESET on the client.
#[cfg(unix)]
fn linger_close(stream: &mut UnixStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut drain = [0u8; 1024];
    let mut total = 0usize;
    while total < 4096 {
        match stream.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

/// Turn a connection away on the accepting thread without blocking it. What
/// the peer has already sent is drained first, so closing does not reset the
/// connection before the peer reads the answer.
// [spec:ars:req:sandbox.daemon.admission]
#[cfg(unix)]
fn refuse(mut stream: UnixStream) {
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let mut drain = [0u8; 4096];
    for _ in 0..16 {
        match stream.read(&mut drain) {
            Ok(n) if n > 0 => {}
            _ => break,
        }
    }
    let _ = write_error(
        &mut stream,
        503,
        "Service Unavailable",
        "the daemon is handling as many requests as it admits",
    );
    let _ = stream.shutdown(Shutdown::Write);
}

/// Refuse a peer UID the socket does not admit before reading its request,
/// and serve any other peer within its scope.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.trust-domain]
#[cfg(unix)]
fn handle_connection<B: SandboxBackend>(
    mut stream: UnixStream,
    backend: &B,
    access: &Access,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    // A peer that never reads an answer must not hold its place forever.
    stream.set_write_timeout(Some(admission.request_timeout))?;
    let uid = peer_uid(&stream)?;
    let Some(peer) = access.admit_uid(uid) else {
        let res = write_error(&mut stream, 403, "Forbidden", "peer uid not permitted");
        linger_close(&mut stream);
        return res;
    };
    let reader = stream.try_clone()?;
    handle_request(reader, stream, backend, admission, admitted, || Ok(peer))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::sync::{Mutex, mpsc};

    #[cfg(unix)]
    use anyhow::bail;

    use super::*;
    use crate::sandbox::network::NetworkMode;
    #[cfg(unix)]
    use crate::sandbox::{runtime::StdinInput, volumes::VolumeStore};

    #[cfg(unix)]
    struct MockBackend {
        volumes: VolumeStore,
        cancelled: Mutex<Vec<(String, bool)>>,
        fail_before_start: AtomicBool,
    }

    #[cfg(unix)]
    impl MockBackend {
        fn new(dir: &Path) -> Self {
            Self {
                volumes: VolumeStore::new(dir),
                cancelled: Mutex::new(Vec::new()),
                fail_before_start: AtomicBool::new(false),
            }
        }
    }

    #[cfg(unix)]
    impl SandboxBackend for MockBackend {
        fn run(
            &self,
            _peer: &crate::sandbox::trust::Peer,
            request: &RunRequest,
            mut io: RunIo,
            on_started: Box<dyn FnOnce(&Started) + Send>,
        ) -> Result<RunOutcome> {
            if self.fail_before_start.load(Ordering::Acquire) {
                bail!("all 4 sandbox slots are busy");
            }
            on_started(&arsonist_client::Started {
                id: "run-1-sandbox-1".into(),
                labels: request.labels.clone(),
                ..Default::default()
            });
            if let Some(rx) = io.stdin.take() {
                let mut got = Vec::new();
                while let Ok(item) = rx.recv() {
                    match item {
                        StdinInput::Data(b) => got.extend(b),
                        StdinInput::Eof => break,
                    }
                }
                (io.on_stdout)(&got);
            } else {
                (io.on_stdout)(request.image.as_bytes());
            }
            (io.on_stderr)(b"diag");
            Ok(RunOutcome {
                exit_code: 42,
                timed_out: false,
                cancelled: false,
            })
        }

        fn cancel(&self, _scope: &Scope, id: &str, force: bool) -> bool {
            if id == "run-1-sandbox-1" {
                self.cancelled.lock().unwrap().push((id.to_owned(), force));
                true
            } else {
                false
            }
        }

        fn cancel_all(&self, force: bool) {
            self.cancelled.lock().unwrap().push(("*".into(), force));
        }

        fn list_runs(&self, _scope: &Scope) -> Vec<ActiveRunInfo> {
            vec![ActiveRunInfo {
                id: "run-1-sandbox-1".into(),
                image: "ghcr.io/example/acp:latest".into(),
                slot: "sandbox-1".into(),
                started_at_unix: 1_700_000_000,
                owner: None,
                labels: Default::default(),
                detached: false,
            }]
        }

        fn list_volumes(&self, _scope: &Scope) -> Result<Vec<VolumeInfo>> {
            self.volumes.list()
        }

        fn delete_volume(&self, _scope: &Scope, name: &str) -> Result<bool> {
            self.volumes.delete(name)
        }
    }

    #[cfg(unix)]
    const LIMITS: Limits = Limits {
        requests: 8,
        streams: 8,
        request_timeout: Duration::from_secs(5),
    };

    #[cfg(unix)]
    fn wait_for_socket(path: &Path) {
        for _ in 0..100 {
            if path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("daemon socket did not appear at {}", path.display());
    }

    pub(super) fn sample_request() -> RunRequest {
        RunRequest {
            command: Some(vec!["/bin/sh".into()]),
            network: NetworkMode::None,
            ..RunRequest::new("ghcr.io/example/acp:latest")
        }
    }

    // [spec:ars:req:sandbox.daemon/test]
    #[test]
    fn peer_uid_policy_enforces_allowed_uids() {
        assert!(uid_permitted(0, &[], 501));
        assert!(uid_permitted(501, &[], 501));
        assert!(!uid_permitted(502, &[], 501));
        assert!(uid_permitted(1000, &[1000, 1001], 0));
        assert!(!uid_permitted(1002, &[1000, 1001], 0));
        assert!(uid_permitted(0, &[1000], 501));
    }

    // [spec:ars:req:sandbox.daemon/test]
    #[cfg(unix)]
    #[test]
    fn daemon_streams_runs_cancels_and_manages_volumes() {
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-daemon-XXXXXX").unwrap();
        let sock = dir.join("daemon.sock");
        let backend = Arc::new(MockBackend::new(&dir));
        let shutdown = Arc::new(AtomicBool::new(false));

        let sock_bg = sock.clone();
        let backend_bg = backend.clone();
        let shutdown_bg = shutdown.clone();
        let server = thread::spawn(move || {
            let access = Access {
                allowed_uids: vec![],
                system_uid: nix::unistd::geteuid().as_raw(),
                ssh_agent_peers: vec![],
                build_peers: vec![],
                trust: crate::config::DaemonTrust::PerPeer,
            };
            serve_until(&sock_bg, backend_bg, access, LIMITS, shutdown_bg).unwrap();
        });
        wait_for_socket(&sock);

        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);

        let client = Client::new(sock.clone()).served_by(nix::unistd::geteuid().as_raw());
        let health = client.health().unwrap();
        assert!(health.ok && !health.ready, "the mock reports no readiness");
        assert_eq!(health.active_runs, 1);
        assert_eq!(health.api_version, arsonist_client::API_VERSION);
        let active = client.list_runs().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, "run-1-sandbox-1");

        let mut events = Vec::new();
        let outcome = client
            .run_ndjson(&sample_request(), |ev| events.push(ev))
            .unwrap();
        assert_eq!(outcome.exit_code, 42);
        assert!(matches!(&events[0], RunEvent::Started(s) if s.id == "run-1-sandbox-1"));
        assert!(events.iter().any(|e| matches!(e, RunEvent::Stdout { .. })));
        assert!(events.iter().any(|e| matches!(e, RunEvent::Stderr { .. })));

        let (tx, rx) = mpsc::channel();
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let out_c = stdout.clone();
        let err_c = stderr.clone();
        tx.send(StdinInput::Data(b"{\"jsonrpc\":\"2.0\"}\n".to_vec()))
            .unwrap();
        tx.send(StdinInput::Eof).unwrap();
        let labeled = RunRequest {
            labels: [("cicada/job".to_string(), "7".to_string())].into(),
            ..sample_request()
        };
        let mut started = None;
        let (run_id, code) = client
            .run_framed_started(
                &labeled,
                RunIo {
                    stdin: Some(rx),
                    on_stdout: Box::new(move |b| out_c.lock().unwrap().extend_from_slice(b)),
                    on_stderr: Box::new(move |b| err_c.lock().unwrap().extend_from_slice(b)),
                },
                |s| started = Some(s.clone()),
            )
            .unwrap();
        assert_eq!(run_id, "run-1-sandbox-1");
        // [spec:ars:req:sandbox.run.labels/test]
        assert_eq!(started.unwrap().labels, labeled.labels);
        assert_eq!(code, 42);
        assert_eq!(*stdout.lock().unwrap(), b"{\"jsonrpc\":\"2.0\"}\n");
        assert_eq!(*stderr.lock().unwrap(), b"diag");

        assert!(client.cancel_run("run-1-sandbox-1", true).unwrap());
        assert!(!client.cancel_run("missing", false).unwrap());

        let lease = backend
            .volumes
            .acquire_with("tenant_a", "av-0000000000001", |p| {
                fs::write(p, b"data")?;
                Ok(())
            })
            .unwrap();
        let listed = client.list_volumes().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].locked);
        assert!(client.delete_volume("tenant_a").is_err());
        drop(lease);
        assert!(client.delete_volume("tenant_a").unwrap());
        assert!(!client.delete_volume("tenant_a").unwrap());

        backend.fail_before_start.store(true, Ordering::Release);
        assert!(
            client
                .run_framed(&sample_request(), RunIo::discard())
                .is_err()
        );
        // A run refused before it starts is answered with a status, not
        // with events.
        let err = client.run_ndjson(&sample_request(), |_| {}).unwrap_err();
        let refused = err.downcast_ref::<DaemonError>().expect("an HTTP refusal");
        assert_eq!(refused.status, 503, "{err:#}");

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        assert!(!sock.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.daemon/test]
    #[cfg(unix)]
    #[test]
    fn daemon_rejects_unauthorized_peer_uid() {
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-daemon-acl-XXXXXX").unwrap();
        let sock = dir.join("daemon.sock");
        let backend = Arc::new(MockBackend::new(&dir));
        let shutdown = Arc::new(AtomicBool::new(false));
        let disallowed = vec![nix::unistd::geteuid().as_raw().wrapping_add(9999)];

        let sock_bg = sock.clone();
        let shutdown_bg = shutdown.clone();
        let server = thread::spawn(move || {
            let access = Access {
                allowed_uids: disallowed,
                system_uid: nix::unistd::geteuid().as_raw(),
                ssh_agent_peers: vec![],
                build_peers: vec![],
                trust: crate::config::DaemonTrust::PerPeer,
            };
            serve_until(&sock_bg, backend, access, LIMITS, shutdown_bg).unwrap();
        });
        wait_for_socket(&sock);

        let client = Client::new(sock.clone()).served_by(nix::unistd::geteuid().as_raw());
        let err = client.list_volumes().unwrap_err();
        assert!(
            format!("{err:#}").contains("403"),
            "unexpected error: {err:#}"
        );

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
