//! Local Unix-socket HTTP/NDJSON and framed-stdio daemon (`arsonist serve`)
//! plus client helpers used by `arsonist run` and `arsonist volume`.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::{
    fd::AsRawFd,
    unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::sync::{Arc, atomic::AtomicBool};
#[cfg(unix)]
use std::sync::{Mutex, mpsc};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::Duration;

use anyhow::Result;
#[cfg(unix)]
use anyhow::{Context, bail, ensure};
#[cfg(unix)]
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use self::admission::{Admission, Caller, Deadline, Permit, is_timeout, pump_stdin, watch_caller};
pub use self::admission::{Limits, ReadTimeout};
#[cfg(unix)]
use crate::sandbox::io::{StdioFrame, read_frame, write_frame};
#[cfg(unix)]
use crate::sandbox::runtime::StdinInput;
#[cfg(unix)]
use crate::sandbox::trust::Access;
#[cfg(unix)]
use crate::sandbox::volumes::validate_name;
use crate::sandbox::{
    runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest, SandboxManager},
    trust::Scope,
    volumes::VolumeInfo,
};
#[cfg(unix)]
use crate::{info, warn};

#[cfg(unix)]
const MAX_HEADER_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

// [spec:ars:req:sandbox.daemon]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunEvent {
    Started {
        id: String,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exited {
        code: i32,
        timed_out: bool,
        cancelled: bool,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ok: bool,
    pub version: String,
    pub active_runs: usize,
}

/// What the daemon serves, each operation within the caller's scope.
// [spec:ars:req:sandbox.daemon.trust-domain]
pub trait SandboxBackend: Send + Sync + 'static {
    fn run(
        &self,
        scope: &Scope,
        request: &RunRequest,
        io: RunIo,
        on_started: Box<dyn FnOnce(&str) + Send>,
    ) -> Result<RunOutcome>;
    fn cancel(&self, scope: &Scope, id: &str, force: bool) -> bool;
    fn cancel_all(&self, force: bool);
    fn list_runs(&self, scope: &Scope) -> Vec<ActiveRunInfo>;
    fn list_volumes(&self, scope: &Scope) -> Result<Vec<VolumeInfo>>;
    fn delete_volume(&self, scope: &Scope, name: &str) -> Result<bool>;
}

impl SandboxBackend for SandboxManager {
    fn run(
        &self,
        scope: &Scope,
        request: &RunRequest,
        io: RunIo,
        on_started: Box<dyn FnOnce(&str) + Send>,
    ) -> Result<RunOutcome> {
        self.run_ephemeral_in(scope, request, io, on_started)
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
}

// [spec:ars:req:sandbox.daemon]
#[cfg(unix)]
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `stream` is a valid Unix domain socket and `cred` has exact ucred size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        ensure!(
            rc == 0,
            "SO_PEERCRED failed: {}",
            io::Error::last_os_error()
        );
        Ok(cred.uid)
    }
    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        // SAFETY: `stream` is a valid Unix domain socket; getpeereid writes peer credentials.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        ensure!(rc == 0, "getpeereid failed: {}", io::Error::last_os_error());
        Ok(euid)
    }
}

/// Whether the CLI may send a request to a socket that `server` serves:
/// root, or `daemon_uid`, the account the daemon runs as.
// [spec:ars:req:sandbox.daemon.server-identity]
pub fn server_uid_trusted(server: u32, daemon_uid: u32) -> bool {
    server == 0 || server == daemon_uid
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
pub fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating socket dir {}", parent.display()))?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding daemon socket {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod 0660 {}", path.display()))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.admission]
#[cfg(unix)]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let listener = bind_socket(socket_path)?;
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

mod admission;
pub mod windows;
#[cfg(not(unix))]
pub use windows::serve_until;

#[cfg(unix)]
struct HttpRequest {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

#[cfg(unix)]
type RequestReader = BufReader<Deadline<UnixStream>>;

#[cfg(unix)]
fn read_http_request(reader: &mut RequestReader) -> Result<Option<HttpRequest>> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }
    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let target = parts.next().context("missing HTTP target")?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };

    let mut header_bytes = request_line.len();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        ensure!(read > 0, "unexpected EOF reading HTTP headers");
        header_bytes += read;
        ensure!(header_bytes <= MAX_HEADER_BYTES, "HTTP headers too large");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v
                .trim()
                .parse::<usize>()
                .context("invalid Content-Length header")?;
            ensure!(content_length <= MAX_BODY_BYTES, "request body too large");
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .context("reading HTTP request body")?;
    }
    Ok(Some(HttpRequest {
        method,
        path,
        query,
        body,
    }))
}

#[cfg(unix)]
fn write_json_response(
    stream: &mut UnixStream,
    status: u16,
    reason: &str,
    body: &impl Serialize,
) -> Result<()> {
    let mut payload = serde_json::to_vec(body)?;
    payload.push(b'\n');
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    )?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

#[cfg(unix)]
fn write_error(stream: &mut UnixStream, status: u16, reason: &str, message: &str) -> Result<()> {
    write_json_response(
        stream,
        status,
        reason,
        &serde_json::json!({ "error": message }),
    )
}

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

#[cfg(unix)]
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

// [spec:ars:req:sandbox.daemon.admission]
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
    let Some(scope) = access.admit_uid(uid) else {
        let res = write_error(&mut stream, 403, "Forbidden", "peer uid not permitted");
        linger_close(&mut stream);
        return res;
    };

    let mut reader = BufReader::new(Deadline::new(
        stream.try_clone()?,
        admission.request_timeout,
    ));
    let req = match read_http_request(&mut reader) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(err) => {
            let (code, reason) = if is_timeout(&err) {
                (408, "Request Timeout")
            } else {
                (400, "Bad Request")
            };
            let _ = write_error(&mut stream, code, reason, &format!("{err:#}"));
            return Err(err);
        }
    };
    reader.get_mut().lift()?;

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => {
            let status = HealthStatus {
                ok: true,
                version: env!("CARGO_PKG_VERSION").into(),
                active_runs: backend.list_runs(&scope).len(),
            };
            write_json_response(&mut stream, 200, "OK", &status)
        }
        ("GET", "/v1/runs") => {
            write_json_response(&mut stream, 200, "OK", &backend.list_runs(&scope))
        }
        ("GET", "/v1/volumes") => match backend.list_volumes(&scope) {
            Ok(list) => write_json_response(&mut stream, 200, "OK", &list),
            Err(e) => write_error(&mut stream, 500, "Internal Server Error", &format!("{e:#}")),
        },
        ("DELETE", path) if path.starts_with("/v1/volumes/") => {
            let name = &path["/v1/volumes/".len()..];
            if let Err(e) = validate_name(name) {
                return write_error(&mut stream, 400, "Bad Request", &format!("{e:#}"));
            }
            match backend.delete_volume(&scope, name) {
                Ok(true) => write_json_response(
                    &mut stream,
                    200,
                    "OK",
                    &serde_json::json!({"deleted": true}),
                ),
                Ok(false) => write_error(&mut stream, 404, "Not Found", "volume not found"),
                Err(e) => {
                    let msg = format!("{e:#}");
                    let (code, reason) = if msg.contains("in use") {
                        (409, "Conflict")
                    } else {
                        (500, "Internal Server Error")
                    };
                    write_error(&mut stream, code, reason, &msg)
                }
            }
        }
        ("POST", path) if path.starts_with("/v1/runs/") && path.ends_with("/cancel") => {
            let id = &path["/v1/runs/".len()..path.len() - "/cancel".len()];
            let force = matches!(query_param(&req.query, "force"), Some("1" | "true"));
            if backend.cancel(&scope, id, force) {
                write_json_response(
                    &mut stream,
                    200,
                    "OK",
                    &serde_json::json!({ "cancelled": true }),
                )
            } else {
                write_error(&mut stream, 404, "Not Found", "run not found")
            }
        }
        ("POST", "/v1/runs") => {
            let run_req: RunRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    return write_error(
                        &mut stream,
                        400,
                        "Bad Request",
                        &format!("invalid run request JSON: {e}"),
                    );
                }
            };
            if !admitted.exchange(&admission.streams) {
                let res = write_error(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "the daemon is streaming as many runs as it admits",
                );
                linger_close(&mut stream);
                return res;
            }
            stream.set_write_timeout(None)?;
            let framed = query_param(&req.query, "stream") == Some("framed");
            watch_caller(backend, &scope, |caller| {
                if framed {
                    handle_framed_run(reader, stream, backend, &scope, &run_req, caller)
                } else {
                    handle_ndjson_run(stream, backend, &scope, &run_req, caller)
                }
            })
        }
        _ => write_error(&mut stream, 404, "Not Found", "unknown endpoint"),
    }
}

#[cfg(unix)]
fn write_ndjson_event(writer: &Mutex<UnixStream>, event: &RunEvent, caller: &Caller) {
    if let Ok(mut line) = serde_json::to_vec(event) {
        line.push(b'\n');
        let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
        if guard.write_all(&line).and_then(|()| guard.flush()).is_err() {
            caller.gone();
        }
    }
}

#[cfg(unix)]
fn handle_ndjson_run<B: SandboxBackend>(
    mut stream: UnixStream,
    backend: &B,
    scope: &Scope,
    request: &RunRequest,
    caller: Caller,
) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;

    let sink = Arc::new(Mutex::new(stream));
    let event_writer = || {
        let (sink, caller) = (sink.clone(), caller.clone());
        move |event: RunEvent| write_ndjson_event(&sink, &event, &caller)
    };
    let (stdout, stderr, started) = (event_writer(), event_writer(), event_writer());
    let started_caller = caller.clone();

    let io = RunIo {
        stdin: None,
        on_stdout: Box::new(move |bytes| {
            stdout(RunEvent::Stdout {
                data: STANDARD.encode(bytes),
            })
        }),
        on_stderr: Box::new(move |bytes| {
            stderr(RunEvent::Stderr {
                data: STANDARD.encode(bytes),
            })
        }),
    };

    let result = backend.run(
        scope,
        request,
        io,
        Box::new(move |id| {
            started_caller.started(id);
            started(RunEvent::Started { id: id.to_owned() });
        }),
    );

    let last = match result {
        Ok(outcome) => RunEvent::Exited {
            code: outcome.exit_code,
            timed_out: outcome.timed_out,
            cancelled: outcome.cancelled,
        },
        Err(err) => RunEvent::Error {
            message: format!("{err:#}"),
        },
    };
    write_ndjson_event(&sink, &last, &caller);
    Ok(())
}

#[cfg(unix)]
fn handle_framed_run<B: SandboxBackend>(
    reader: RequestReader,
    stream: UnixStream,
    backend: &B,
    scope: &Scope,
    request: &RunRequest,
    caller: Caller,
) -> Result<()> {
    let upgraded = Arc::new(AtomicBool::new(false));
    let writer = Arc::new(Mutex::new(stream));
    let (stdin_tx, stdin_rx) = mpsc::sync_channel::<StdinInput>(16);

    let upgraded_cb = upgraded.clone();
    let writer_cb = writer.clone();
    let caller_cb = caller.clone();
    let reader_holder = Arc::new(Mutex::new(Some(reader)));
    let reader_cb = reader_holder.clone();
    let stdin_thread: Arc<Mutex<Option<thread::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let stdin_thread_cb = stdin_thread.clone();

    let output = |frame: fn(Vec<u8>) -> StdioFrame| {
        let (writer, caller) = (writer.clone(), caller.clone());
        Box::new(move |bytes: &[u8]| {
            let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
            if write_frame(&mut *w, &frame(bytes.to_vec())).is_err() {
                caller.gone();
            }
        })
    };
    let io = RunIo {
        stdin: Some(stdin_rx),
        on_stdout: output(StdioFrame::Stdout),
        on_stderr: output(StdioFrame::Stderr),
    };

    let result = backend.run(
        scope,
        request,
        io,
        Box::new(move |id| {
            caller_cb.started(id);
            {
                let mut w = writer_cb.lock().unwrap_or_else(|e| e.into_inner());
                let head = write!(
                    *w,
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\nX-Arsonist-Run-Id: {id}\r\n\r\n"
                );
                if head.and_then(|()| w.flush()).is_err() {
                    caller_cb.gone();
                }
            }
            upgraded_cb.store(true, Ordering::Release);
            if let Some(r) = reader_cb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let handle = thread::spawn(move || {
                    pump_stdin(r, |input| stdin_tx.send(input).is_ok(), &caller_cb);
                });
                *stdin_thread_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
            }
        }),
    );

    if upgraded.load(Ordering::Acquire) {
        let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(outcome) => {
                let _ = write_frame(&mut *w, &StdioFrame::Exit(outcome.exit_code));
            }
            Err(err) => {
                let msg = format!("arsonist error: {err:#}\n");
                let _ = write_frame(&mut *w, &StdioFrame::Stderr(msg.into_bytes()));
                let _ = write_frame(&mut *w, &StdioFrame::Exit(1));
            }
        }
        let _ = w.shutdown(Shutdown::Both);
        drop(w);
        if let Some(handle) = stdin_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        Ok(())
    } else {
        // Run failed before upgrade (validation error, busy slots, or locked volume).
        drop(
            reader_holder
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        let err = result.expect_err("unupgraded run must have returned an error");
        let msg = format!("{err:#}");
        let (code, reason) = if msg.contains("busy") {
            (503, "Service Unavailable")
        } else if msg.contains("in use") {
            (409, "Conflict")
        } else {
            (400, "Bad Request")
        };
        let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
        write_error(&mut w, code, reason, &msg)
    }
}

/// Client for the local `arsonist serve` Unix-socket daemon.
// [spec:ars:req:sandbox.daemon]
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
    /// The account besides root that may serve the socket. The systemd
    /// unit and the launchd daemon run `arsonist serve` as root, and no
    /// setting names another, so it is root unless a test serves.
    #[cfg(unix)]
    daemon_uid: u32,
    /// How long the daemon has to take a request and answer it.
    #[cfg(windows)]
    answer_within: std::time::Duration,
}

#[cfg(unix)]
struct HttpResponseHead {
    status: u16,
    run_id: Option<String>,
}

#[cfg(unix)]
fn read_response_head(reader: &mut BufReader<UnixStream>) -> Result<HttpResponseHead> {
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    ensure!(n > 0, "daemon closed connection without HTTP response");
    let status = line
        .split_whitespace()
        .nth(1)
        .context("malformed HTTP status line")?
        .parse::<u16>()
        .context("invalid HTTP status code")?;
    let mut run_id = None;
    loop {
        let mut hdr = String::new();
        let read = reader.read_line(&mut hdr)?;
        ensure!(read > 0, "unexpected EOF reading HTTP response headers");
        let trimmed = hdr.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-arsonist-run-id")
        {
            run_id = Some(v.trim().to_owned());
        }
    }
    Ok(HttpResponseHead { status, run_id })
}

#[cfg(unix)]
impl Client {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            daemon_uid: 0,
        }
    }

    /// Trust a daemon running as `uid` too, as one a test starts does.
    #[cfg(test)]
    pub(crate) fn served_by(self, uid: u32) -> Self {
        Self {
            daemon_uid: uid,
            ..self
        }
    }

    /// Connect, and go on only when root or the daemon's account serves the
    /// socket: whoever could bind its path while the daemon was down would
    /// otherwise be sent the request.
    // [spec:ars:req:sandbox.daemon.server-identity]
    fn connect(&self) -> Result<UnixStream> {
        let stream = UnixStream::connect(&self.socket)
            .with_context(|| format!("connecting to daemon at {}", self.socket.display()))?;
        let server = peer_uid(&stream)
            .with_context(|| format!("identifying the server of {}", self.socket.display()))?;
        ensure!(
            server_uid_trusted(server, self.daemon_uid),
            "refusing to send to {}: uid {server} serves it, not root{}",
            self.socket.display(),
            if self.daemon_uid == 0 {
                String::new()
            } else {
                format!(" or uid {}", self.daemon_uid)
            }
        );
        Ok(stream)
    }

    fn send_json_request(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, String)> {
        let mut stream = self.connect()?;
        let payload = body.unwrap_or(&[]);
        let write_res = (|| -> io::Result<()> {
            write!(
                stream,
                "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )?;
            if !payload.is_empty() {
                stream.write_all(payload)?;
            }
            stream.flush()
        })();
        let mut reader = BufReader::new(stream);
        let head = match read_response_head(&mut reader) {
            Ok(head) => head,
            Err(read_err) => match write_res {
                Err(write_err) => return Err(write_err.into()),
                Ok(()) => return Err(read_err),
            },
        };
        let mut resp = String::new();
        reader.read_to_string(&mut resp)?;
        Ok((head.status, resp))
    }

    pub fn health(&self) -> Result<HealthStatus> {
        let (status, body) = self.send_json_request("GET", "/v1/health", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing health status from daemon")
    }

    pub fn list_runs(&self) -> Result<Vec<ActiveRunInfo>> {
        let (status, body) = self.send_json_request("GET", "/v1/runs", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing active runs from daemon")
    }

    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        let (status, body) = self.send_json_request("GET", "/v1/volumes", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing volume list from daemon")
    }

    pub fn delete_volume(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        let (status, body) =
            self.send_json_request("DELETE", &format!("/v1/volumes/{name}"), None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn cancel_run(&self, id: &str, force: bool) -> Result<bool> {
        let target = if force {
            format!("/v1/runs/{id}/cancel?force=1")
        } else {
            format!("/v1/runs/{id}/cancel")
        };
        let (status, body) = self.send_json_request("POST", &target, None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn run_ndjson(
        &self,
        request: &RunRequest,
        mut on_event: impl FnMut(RunEvent),
    ) -> Result<RunOutcome> {
        let payload = serde_json::to_vec(request)?;
        let mut stream = self.connect()?;
        write!(
            stream,
            "POST /v1/runs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )?;
        stream.write_all(&payload)?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let head = read_response_head(&mut reader)?;
        if head.status != 200 {
            let mut body = String::new();
            reader.read_to_string(&mut body)?;
            bail!("daemon returned HTTP {}: {}", head.status, body.trim());
        }
        let mut outcome = None;
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let event: RunEvent =
                serde_json::from_str(&line).context("parsing NDJSON event from daemon")?;
            match &event {
                RunEvent::Exited {
                    code,
                    timed_out,
                    cancelled,
                } => {
                    outcome = Some(RunOutcome {
                        exit_code: *code,
                        timed_out: *timed_out,
                        cancelled: *cancelled,
                    });
                }
                RunEvent::Error { message } => {
                    let msg = message.clone();
                    on_event(event);
                    bail!("{msg}");
                }
                _ => {}
            }
            on_event(event);
        }
        outcome.context("daemon closed NDJSON stream before exit event")
    }

    pub fn run_framed(&self, request: &RunRequest, io: RunIo) -> Result<(String, i32)> {
        self.run_framed_with_id(request, io, |_| {})
    }

    pub fn run_framed_with_id(
        &self,
        request: &RunRequest,
        mut io: RunIo,
        on_id: impl FnOnce(&str),
    ) -> Result<(String, i32)> {
        let payload = serde_json::to_vec(request)?;
        let mut stream = self.connect()?;
        let write_res = (|| -> io::Result<()> {
            write!(
                stream,
                "POST /v1/runs?stream=framed HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: Upgrade\r\nUpgrade: arsonist-stdio\r\n\r\n",
                payload.len()
            )?;
            stream.write_all(&payload)?;
            stream.flush()
        })();

        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);
        let head = match read_response_head(&mut reader) {
            Ok(head) => head,
            Err(read_err) => match write_res {
                Err(write_err) => return Err(write_err.into()),
                Ok(()) => return Err(read_err),
            },
        };
        if head.status != 101 {
            let mut body = String::new();
            reader.read_to_string(&mut body)?;
            bail!("daemon returned HTTP {}: {}", head.status, body.trim());
        }
        let run_id = head.run_id.unwrap_or_default();
        on_id(&run_id);

        let stdin_rx = io.stdin.take();
        let writer_thread = thread::spawn(move || {
            if let Some(rx) = stdin_rx {
                while let Ok(input) = rx.recv() {
                    let frame = match input {
                        StdinInput::Data(b) => StdioFrame::Stdin(b),
                        StdinInput::Eof => StdioFrame::StdinEof,
                    };
                    let is_eof = matches!(frame, StdioFrame::StdinEof);
                    if write_frame(&mut writer, &frame).is_err() || is_eof {
                        return;
                    }
                }
            }
            let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
        });

        let mut exit_code = None;
        while let Some(frame) = read_frame(&mut reader)? {
            match frame {
                StdioFrame::Stdout(bytes) => (io.on_stdout)(&bytes),
                StdioFrame::Stderr(bytes) => (io.on_stderr)(&bytes),
                StdioFrame::Exit(code) => {
                    exit_code = Some(code);
                    break;
                }
                StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
            }
        }
        let _ = writer_thread.join();
        Ok((
            run_id,
            exit_code.context("daemon closed stdio before exit")?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::network::NetworkMode;
    #[cfg(unix)]
    use crate::sandbox::volumes::VolumeStore;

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
            _scope: &Scope,
            request: &RunRequest,
            mut io: RunIo,
            on_started: Box<dyn FnOnce(&str) + Send>,
        ) -> Result<RunOutcome> {
            if self.fail_before_start.load(Ordering::Acquire) {
                bail!("all 4 sandbox slots are busy");
            }
            on_started("run-1-sandbox-1");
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
            image: "ghcr.io/example/acp:latest".into(),
            command: Some(vec!["/bin/sh".into()]),
            env: Default::default(),
            files: vec![],
            volumes: vec![],
            bridges: vec![],
            network: NetworkMode::None,
            stdio: true,
            vcpus: None,
            memory_mib: None,
            timeout_secs: None,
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

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[test]
    fn the_cli_trusts_root_and_the_daemons_account() {
        assert!(server_uid_trusted(0, 0));
        assert!(!server_uid_trusted(1000, 0));
        assert!(server_uid_trusted(0, 501));
        assert!(server_uid_trusted(501, 501));
        assert!(!server_uid_trusted(502, 501));
    }

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[cfg(unix)]
    #[test]
    fn the_cli_sends_nothing_to_other_accounts() {
        let me = nix::unistd::geteuid().as_raw();
        if me == 0 {
            eprintln!("skipped: root serves any socket root binds");
            return;
        }
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-squat-XXXXXX").unwrap();
        let sock = dir.join("daemon.sock");
        let squatter = UnixListener::bind(&sock).unwrap();
        // What each of two clients sends before it ends its request or
        // hangs up.
        let heard = thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..2 {
                let (mut conn, _) = squatter.accept().unwrap();
                let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
                while !got.ends_with(b"\r\n\r\n") {
                    match conn.read(&mut buf).unwrap() {
                        0 => break,
                        n => got.extend_from_slice(&buf[..n]),
                    }
                }
                heard.push(got);
            }
            heard
        });
        let err = Client::new(sock.clone()).health().unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("uid {me} serves it, not root")),
            "{err:#}"
        );
        // The same socket hears a client that expects this account.
        assert!(Client::new(sock).served_by(me).health().is_err());
        let heard = heard.join().unwrap();
        assert!(heard[0].is_empty(), "the squatter was sent {:?}", heard[0]);
        assert!(heard[1].starts_with(b"GET /v1/health "));
        fs::remove_dir_all(dir).unwrap();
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
                trust: crate::config::DaemonTrust::PerPeer,
            };
            serve_until(&sock_bg, backend_bg, access, LIMITS, shutdown_bg).unwrap();
        });
        wait_for_socket(&sock);

        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);

        let client = Client::new(sock.clone()).served_by(nix::unistd::geteuid().as_raw());
        let health = client.health().unwrap();
        assert!(health.ok);
        assert_eq!(health.active_runs, 1);
        let active = client.list_runs().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, "run-1-sandbox-1");

        let mut events = Vec::new();
        let outcome = client
            .run_ndjson(&sample_request(), |ev| events.push(ev))
            .unwrap();
        assert_eq!(outcome.exit_code, 42);
        assert!(matches!(&events[0], RunEvent::Started { id } if id == "run-1-sandbox-1"));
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
        let (run_id, code) = client
            .run_framed(
                &sample_request(),
                RunIo {
                    stdin: Some(rx),
                    on_stdout: Box::new(move |b| out_c.lock().unwrap().extend_from_slice(b)),
                    on_stderr: Box::new(move |b| err_c.lock().unwrap().extend_from_slice(b)),
                },
            )
            .unwrap();
        assert_eq!(run_id, "run-1-sandbox-1");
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
