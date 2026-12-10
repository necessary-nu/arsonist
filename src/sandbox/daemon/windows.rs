//! Windows named-pipe transport for `arsonist serve` and `Client`, protected
//! by an explicit SDDL DACL restricting access to SYSTEM, Administrators, and
//! configured client SIDs.

// The server half only serves on Windows, but builds everywhere so its tests
// run on every host.
#![cfg_attr(not(windows), allow(dead_code))]

use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
#[cfg(not(unix))]
use std::{path::PathBuf, sync::atomic::AtomicBool};

#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde_json::json;

#[cfg(not(unix))]
use super::{Client, Limits};
use super::{
    HealthStatus, ReadTimeout, RunEvent, SandboxBackend,
    admission::{Admission, Caller, Deadline, Permit, is_timeout, pump_stdin, watch_caller},
};
#[cfg(any(not(unix), test))]
use crate::sandbox::io::read_frame;
#[cfg(not(unix))]
use crate::sandbox::trust::Access;
use crate::sandbox::trust::Scope;
use crate::sandbox::{
    io::{StdioFrame, write_frame},
    runtime::{RunIo, RunRequest, StdinInput},
    volumes::validate_name,
};
#[cfg(not(unix))]
use crate::sandbox::{runtime::ActiveRunInfo, volumes::VolumeInfo};

pub const DEFAULT_PIPE: &str = r"\\.\pipe\arsonist";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

// [spec:ars:req:arrowslit.sandbox.daemon]
pub fn validate_pipe_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    let suffix = raw
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| anyhow::anyhow!("named pipe {raw:?} must start with \\\\.\\pipe\\"))?;
    ensure!(
        !suffix.is_empty() && !suffix.contains('\\') && !suffix.contains('/'),
        "named pipe {raw:?} must name one pipe under \\\\.\\pipe\\"
    );
    Ok(())
}

pub fn validate_sid(sid: &str) -> Result<()> {
    let valid_numeric = sid.starts_with("S-1-")
        && sid.len() > 4
        && sid[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let valid_alias = sid.len() == 2 && sid.bytes().all(|b| b.is_ascii_uppercase());
    ensure!(
        valid_numeric || valid_alias,
        "invalid Windows SID or SDDL alias {sid:?}"
    );
    Ok(())
}

/// Build a protected DACL granting full control to SYSTEM and Administrators
/// plus read/write access to each explicitly configured client SID. That is
/// 0x12019b, FILE_GENERIC_READ and FILE_GENERIC_WRITE without
/// FILE_CREATE_PIPE_INSTANCE, which would let a client serve the pipe too.
// [spec:ars:req:arrowslit.sandbox.daemon]
// [spec:ars:req:sandbox.daemon.pipe-identity]
pub fn build_pipe_sddl(allowed_sids: &[String]) -> Result<String> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed_sids {
        validate_sid(sid)?;
        sddl.push_str(&format!("(A;;0x12019b;;;{sid})"));
    }
    Ok(sddl)
}

/// Ends reads pending on a connection, so a run's stdin pump can be joined.
pub(crate) trait Hangup {
    fn hang_up(&self);
}

#[cfg(windows)]
impl Hangup for arrowslit::pipe::OverlappedPipe {
    fn hang_up(&self) {
        self.cancel_io();
    }
}

/// Bounds how long a write waits for the peer to read.
pub(crate) trait WriteTimeout {
    fn set_write_timeout(&mut self, timeout: Option<Duration>);
}

#[cfg(windows)]
impl WriteTimeout for arrowslit::pipe::OverlappedPipe {
    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        arrowslit::pipe::OverlappedPipe::set_write_timeout(self, timeout);
    }
}

struct PipeRequest {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

fn read_pipe_request<R: BufRead>(br: &mut R) -> Result<Option<PipeRequest>> {
    let mut req_line = String::new();
    if br.read_line(&mut req_line)? == 0 {
        return Ok(None);
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let target = parts.next().context("missing HTTP target")?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut content_len = 0usize;
    let mut header_bytes = req_line.len();
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line)?;
        ensure!(n > 0, "unexpected EOF reading headers");
        header_bytes += n;
        ensure!(header_bytes <= MAX_HEADER_BYTES, "HTTP headers too large");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().context("invalid Content-Length")?;
            ensure!(content_len <= MAX_BODY_BYTES, "request body too large");
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        br.read_exact(&mut body)?;
    }
    Ok(Some(PipeRequest {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        body,
    }))
}

/// Serve one HTTP/1.1 request over a duplex byte stream (used by Windows named
/// pipes and portable tests). `admitted` is the connection's place among the
/// daemon's requests; a run exchanges it for one among its streams.
/// `identify` names the caller's scope once its request is in.
// [spec:ars:req:arrowslit.sandbox.daemon]
// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.trust-domain]
pub(crate) fn handle_stream_request<B, R, W>(
    reader: R,
    mut writer: W,
    backend: &B,
    admission: &Admission,
    admitted: &mut Permit,
    identify: impl FnOnce() -> Result<Scope>,
) -> Result<()>
where
    B: SandboxBackend,
    R: Read + ReadTimeout + Send + 'static,
    W: Write + WriteTimeout + Hangup + Send + 'static,
{
    // A peer that does not read its answer gives up its place when the
    // answer outgrows the pipe's buffer and the deadline passes.
    writer.set_write_timeout(Some(admission.request_timeout));
    let mut br = BufReader::new(Deadline::new(reader, admission.request_timeout));
    let req = match read_pipe_request(&mut br) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(err) => {
            let (code, reason) = if is_timeout(&err) {
                (408, "Request Timeout")
            } else {
                (400, "Bad Request")
            };
            let _ = write_err(&mut writer, code, reason, &format!("{err:#}"));
            return Err(err);
        }
    };
    br.get_mut().lift()?;
    // A pipe client can only be impersonated once it has written to the pipe.
    let scope = match identify() {
        Ok(scope) => scope,
        Err(err) => {
            let _ = write_err(
                &mut writer,
                403,
                "Forbidden",
                "the pipe client is unidentified",
            );
            return Err(err);
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => {
            let status = HealthStatus {
                ok: true,
                version: env!("CARGO_PKG_VERSION").into(),
                active_runs: backend.list_runs(&scope).len(),
            };
            write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&status)?.into_bytes(),
            )
        }
        ("GET", "/v1/runs") => {
            let runs = backend.list_runs(&scope);
            write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&runs)?.into_bytes(),
            )
        }
        ("GET", "/v1/volumes") => match backend.list_volumes(&scope) {
            Ok(vols) => write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&vols)?.into_bytes(),
            ),
            Err(err) => write_err(
                &mut writer,
                500,
                "Internal Server Error",
                &format!("{err:#}"),
            ),
        },
        ("DELETE", p) if p.starts_with("/v1/volumes/") => {
            let name = &p["/v1/volumes/".len()..];
            if let Err(err) = validate_name(name) {
                return write_err(&mut writer, 400, "Bad Request", &format!("{err:#}"));
            }
            match backend.delete_volume(&scope, name) {
                Ok(true) => write_http(&mut writer, 200, "OK", br#"{"deleted":true}"#),
                Ok(false) => write_err(&mut writer, 404, "Not Found", "volume not found"),
                Err(err) => write_err(&mut writer, 409, "Conflict", &format!("{err:#}")),
            }
        }
        ("POST", p) if p.starts_with("/v1/runs/") && p.ends_with("/cancel") => {
            let id = &p["/v1/runs/".len()..p.len() - "/cancel".len()];
            let force = req
                .query
                .split('&')
                .any(|kv| kv == "force=1" || kv == "force=true");
            if backend.cancel(&scope, id, force) {
                write_http(&mut writer, 200, "OK", br#"{"cancelled":true}"#)
            } else {
                write_err(&mut writer, 404, "Not Found", "run not active")
            }
        }
        ("POST", "/v1/runs") => {
            let request: RunRequest = match serde_json::from_slice(&req.body) {
                Ok(req) => req,
                Err(err) => return write_err(&mut writer, 400, "Bad Request", &format!("{err:#}")),
            };
            if !admitted.exchange(&admission.streams) {
                return write_err(
                    &mut writer,
                    503,
                    "Service Unavailable",
                    "the daemon is streaming as many runs as it admits",
                );
            }
            let framed = req.query.split('&').any(|kv| kv == "stream=framed");
            if framed {
                // A stream's output waits for its caller to read: backpressure.
                writer.set_write_timeout(None);
                watch_caller(backend, &scope, |caller| {
                    handle_framed_pipe(br, writer, backend, &scope, &request, caller)
                })
            } else {
                handle_ndjson_pipe(&mut writer, backend, &scope, &request)
            }
        }
        _ => write_err(&mut writer, 404, "Not Found", "unknown endpoint"),
    }
}

fn handle_ndjson_pipe<B: SandboxBackend, W: Write>(
    writer: &mut W,
    backend: &B,
    scope: &Scope,
    request: &RunRequest,
) -> Result<()> {
    let mut events: Vec<RunEvent> = Vec::new();
    let outcome = backend.run(scope, request, RunIo::discard(), Box::new(|_| {}));
    write!(
        writer,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n"
    )?;
    match outcome {
        Ok(out) => {
            events.push(RunEvent::Exited {
                code: out.exit_code,
                timed_out: out.timed_out,
                cancelled: out.cancelled,
            });
        }
        Err(err) => {
            events.push(RunEvent::Error {
                message: format!("{err:#}"),
            });
        }
    }
    for ev in events {
        writeln!(writer, "{}", serde_json::to_string(&ev)?)?;
    }
    writer.flush().map_err(Into::into)
}

struct StreamState<W> {
    writer: W,
    headers_sent: bool,
}

impl<W: Write> StreamState<W> {
    fn send_headers(&mut self, run_id: &str) -> std::io::Result<()> {
        if self.headers_sent {
            return Ok(());
        }
        self.headers_sent = true;
        write!(
            self.writer,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\nX-Arsonist-Run-Id: {run_id}\r\n\r\n"
        )?;
        self.writer.flush()
    }

    fn send_frame(&mut self, frame: &StdioFrame) -> Result<()> {
        self.send_headers("")?;
        Ok(write_frame(&mut self.writer, frame)?)
    }
}

fn handle_framed_pipe<B, R, W>(
    reader: R,
    writer: W,
    backend: &B,
    scope: &Scope,
    request: &RunRequest,
    caller: Caller,
) -> Result<()>
where
    B: SandboxBackend,
    R: BufRead + Send + 'static,
    W: Write + Hangup + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<StdinInput>();
    let pump_caller = caller.clone();
    let pump = thread::spawn(move || {
        pump_stdin(reader, |input| tx.send(input).is_ok(), &pump_caller);
    });

    let state = Arc::new(Mutex::new(StreamState {
        writer,
        headers_sent: false,
    }));
    let output = |frame: fn(Vec<u8>) -> StdioFrame| {
        let state = state.clone();
        let caller = caller.clone();
        Box::new(move |b: &[u8]| {
            let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
            if g.send_frame(&frame(b.to_vec())).is_err() {
                caller.gone();
            }
        })
    };
    let on_stdout = output(StdioFrame::Stdout);
    let on_stderr = output(StdioFrame::Stderr);
    let (s_start, started_caller) = (state.clone(), caller.clone());
    let outcome = backend.run(
        scope,
        request,
        RunIo {
            stdin: Some(rx),
            on_stdout,
            on_stderr,
        },
        Box::new(move |id| {
            started_caller.started(id);
            let mut g = s_start.lock().unwrap_or_else(|e| e.into_inner());
            if g.send_headers(id).is_err() {
                started_caller.gone();
            }
        }),
    );

    let result = {
        let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
        match outcome {
            Ok(outcome) => g.send_frame(&StdioFrame::Exit(outcome.exit_code)),
            Err(err) if !g.headers_sent => {
                // Refused before it started: answer as HTTP, not frames.
                g.headers_sent = true;
                let msg = format!("{err:#}");
                let (code, reason) = if msg.contains("busy") {
                    (503, "Service Unavailable")
                } else if msg.contains("in use") {
                    (409, "Conflict")
                } else {
                    (400, "Bad Request")
                };
                write_err(&mut g.writer, code, reason, &msg)
            }
            Err(err) => {
                let msg = format!("arsonist error: {err:#}\n");
                let _ = g.send_frame(&StdioFrame::Stderr(msg.into_bytes()));
                g.send_frame(&StdioFrame::Exit(1))
            }
        }
    };
    // The pump may sit in a read the caller will never answer, and a read
    // issued just after a hang-up waits again, so keep hanging up until it
    // has ended.
    while !pump.is_finished() {
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .writer
            .hang_up();
        thread::sleep(Duration::from_millis(10));
    }
    let _ = pump.join();
    result
}

fn write_http<W: Write>(writer: &mut W, status: u16, reason: &str, body: &[u8]) -> Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

fn write_err<W: Write>(writer: &mut W, status: u16, reason: &str, message: &str) -> Result<()> {
    let body = json!({ "error": message }).to_string();
    write_http(writer, status, reason, body.as_bytes())
}

/// Send a request. A daemon that refuses a connection may answer and close
/// before taking all of it; its answer is still there to read.
#[cfg(windows)]
fn send_request<W: Write>(pipe: &mut W, head: &str, body: &[u8]) -> Result<()> {
    let sent = pipe
        .write_all(head.as_bytes())
        .and_then(|()| pipe.write_all(body))
        .and_then(|()| pipe.flush());
    match sent {
        // ERROR_BROKEN_PIPE and ERROR_NO_DATA: the daemon closed its end.
        Err(err) if !matches!(err.raw_os_error(), Some(109 | 232)) => Err(err.into()),
        _ => Ok(()),
    }
}

/// A response's status, run id and Content-Length.
#[cfg(windows)]
fn read_head<R: BufRead>(br: &mut R) -> Result<(u16, Option<String>, Option<usize>)> {
    let mut line = String::new();
    ensure!(br.read_line(&mut line)? > 0, "empty HTTP response");
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    let mut run_id = None;
    let mut content_len: Option<usize> = None;
    loop {
        let mut hdr = String::new();
        ensure!(br.read_line(&mut hdr)? > 0, "unexpected EOF in headers");
        let trimmed = hdr.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("x-arsonist-run-id") {
                run_id = Some(v.trim().to_owned());
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                let len: usize = v
                    .trim()
                    .parse()
                    .context("invalid response Content-Length")?;
                ensure!(len <= MAX_BODY_BYTES, "response body too large");
                content_len = Some(len);
            }
        }
    }
    Ok((status, run_id, content_len))
}

#[cfg(windows)]
fn read_body<R: BufRead>(br: &mut R, content_len: Option<usize>) -> Result<Vec<u8>> {
    if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        if len > 0 {
            br.read_exact(&mut buf)?;
        }
        return Ok(buf);
    }
    let mut buf = Vec::new();
    match br.read_to_end(&mut buf) {
        Ok(_) => {}
        Err(err) if matches!(err.raw_os_error(), Some(109 | 233)) => {}
        Err(err) => return Err(err.into()),
    }
    Ok(buf)
}

// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.trust-domain]
// [spec:ars:req:sandbox.daemon.pipe-identity]
#[cfg(windows)]
fn serve_pipe_loop<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    use std::sync::atomic::Ordering;

    validate_pipe_path(socket_path)?;
    let sddl = build_pipe_sddl(&access.allowed_sids)?;
    let admission = Admission::new(limits);
    let mut listener = arrowslit::pipe::PipeListener::bind(socket_path, &sddl)?;
    crate::info!("sandbox daemon listening at {}", socket_path.display());

    while !shutdown.load(Ordering::Acquire) {
        // Short waits, so that a shutdown needs no client to be noticed.
        let Some(conn) = listener.accept(Some(Duration::from_millis(200)))? else {
            continue;
        };
        let pipe = conn.into_pipe();
        let Some(admitted) = admission.requests.try_acquire() else {
            refuse(pipe);
            continue;
        };
        let backend = backend.clone();
        let admission = admission.clone();
        let access = access.clone();
        let spawned = thread::Builder::new()
            .name("arsonist-daemon".into())
            .spawn(move || {
                let mut admitted = admitted;
                let writer = pipe.clone();
                let identify = || {
                    access.admit_pipe_client(|| {
                        let client = pipe
                            .client_identity()
                            .context("identifying the pipe client")?;
                        Ok((client.sid, client.system))
                    })
                };
                let _ = handle_stream_request(
                    pipe.clone(),
                    writer,
                    &*backend,
                    &admission,
                    &mut admitted,
                    identify,
                );
                pipe.cancel_io();
                // Held until the thread ends, so the gates count threads.
                // Closing leaves the answer for the peer without waiting for
                // it to be read.
                drop((pipe, admitted));
            });
        if let Err(err) = spawned {
            crate::warn!("daemon could not start a connection handler: {err}");
        }
    }
    backend.cancel_all(false);
    Ok(())
}

/// Turn a connection away on the accepting thread. The answer fits the new
/// instance's empty buffer, so writing it does not wait for the client (the
/// timeout makes sure), and closing leaves it there for the client to read.
// [spec:ars:req:sandbox.daemon.admission]
#[cfg(windows)]
fn refuse(mut pipe: arrowslit::pipe::OverlappedPipe) {
    pipe.set_write_timeout(Some(Duration::from_millis(100)));
    let _ = write_err(
        &mut pipe,
        503,
        "Service Unavailable",
        "the daemon is handling as many requests as it admits",
    );
}

// [spec:ars:req:arrowslit.sandbox.daemon]
#[cfg(not(unix))]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    #[cfg(windows)]
    {
        serve_pipe_loop(socket_path, backend, access, limits, shutdown)
    }
    #[cfg(not(windows))]
    {
        let _ = (socket_path, backend, access, limits, shutdown);
        bail!("Windows named-pipe daemon requires Windows")
    }
}

/// How long the CLI gives the daemon to take a request and answer it, or
/// to start a run.
#[cfg(windows)]
const ANSWER_WITHIN: Duration = Duration::from_secs(60);

#[cfg(windows)]
impl Client {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            answer_within: ANSWER_WITHIN,
        }
    }

    /// Connect at identification level, so that whoever serves the pipe
    /// cannot act as this caller, and bound how long a write waits for it.
    /// Whoever took the pipe's name while the daemon was down would be sent
    /// the request, so the pipe must be served by LocalSystem, as the
    /// service runs, or by an elevated administrator.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    // [spec:ars:req:sandbox.daemon.server-identity]
    fn connect(&self) -> Result<arrowslit::pipe::OverlappedPipe> {
        validate_pipe_path(&self.socket)?;
        let mut pipe = arrowslit::pipe::open_pipe(&self.socket, 5_000)?;
        let server = pipe
            .server_identity()
            .with_context(|| format!("identifying the server of {}", self.socket.display()))?;
        if !server.system() {
            let runs_as = server
                .process
                .map_or_else(|| "an account this user may not read".into(), |p| p.sid);
            bail!(
                "refusing to send to {}: its server, process {} running as {runs_as} on a pipe owned by {}, is not LocalSystem or an elevated administrator",
                self.socket.display(),
                server.pid,
                server.owner
            );
        }
        pipe.set_write_timeout(Some(self.answer_within));
        Ok(pipe)
    }

    /// Read the daemon's answer, giving up once `answer_within` has passed.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    fn answer(
        &self,
        pipe: arrowslit::pipe::OverlappedPipe,
    ) -> BufReader<Deadline<arrowslit::pipe::OverlappedPipe>> {
        BufReader::new(Deadline::answer(pipe, self.answer_within))
    }

    fn send_json(&self, method: &str, target: &str, body: Option<&[u8]>) -> Result<(u16, String)> {
        let mut pipe = self.connect()?;
        let payload = body.unwrap_or(&[]);
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        send_request(&mut pipe, &head, payload)?;
        let mut br = self.answer(pipe);
        let (status, _, content_len) = read_head(&mut br)?;
        let resp = read_body(&mut br, content_len)?;
        Ok((status, String::from_utf8_lossy(&resp).into_owned()))
    }

    pub fn health(&self) -> Result<HealthStatus> {
        let (status, body) = self.send_json("GET", "/v1/health", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing health response")
    }

    pub fn list_runs(&self) -> Result<Vec<ActiveRunInfo>> {
        let (status, body) = self.send_json("GET", "/v1/runs", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing runs response")
    }

    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        let (status, body) = self.send_json("GET", "/v1/volumes", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing volumes response")
    }

    pub fn delete_volume(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        let (status, body) = self.send_json("DELETE", &format!("/v1/volumes/{name}"), None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn cancel_run(&self, id: &str, force: bool) -> Result<bool> {
        let q = if force { "?force=1" } else { "" };
        let (status, body) = self.send_json("POST", &format!("/v1/runs/{id}/cancel{q}"), None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn run_framed_with_id(
        &self,
        request: &RunRequest,
        mut io: RunIo,
        on_started: impl FnOnce(&str),
    ) -> Result<(String, i32)> {
        let mut pipe = self.connect()?;
        let payload = serde_json::to_vec(request)?;
        let head = format!(
            "POST /v1/runs?stream=framed HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\n\r\n",
            payload.len()
        );
        send_request(&mut pipe, &head, &payload)?;
        let mut pipe_w = pipe.try_clone()?;
        // The run takes its stdin when it is ready to.
        pipe_w.set_write_timeout(None);
        let stdin_rx = io.stdin.take();
        std::thread::spawn(move || {
            if let Some(rx) = stdin_rx {
                while let Ok(item) = rx.recv() {
                    match item {
                        StdinInput::Data(b) => {
                            if write_frame(&mut pipe_w, &StdioFrame::Stdin(b)).is_err() {
                                break;
                            }
                        }
                        StdinInput::Eof => {
                            let _ = write_frame(&mut pipe_w, &StdioFrame::StdinEof);
                            return;
                        }
                    }
                }
            }
            let _ = write_frame(&mut pipe_w, &StdioFrame::StdinEof);
        });

        let mut br = self.answer(pipe);
        let (status, run_id, content_len) = read_head(&mut br)?;
        if status != 101 {
            let body = read_body(&mut br, content_len)?;
            bail!(
                "daemon returned HTTP {status}: {}",
                String::from_utf8_lossy(&body).trim()
            );
        }
        // A started run's output may pause for as long as the run does.
        br.get_mut().lift()?;
        let run_id = run_id.unwrap_or_default();
        on_started(&run_id);
        let mut exit_code = None;
        while let Some(frame) = read_frame(&mut br)? {
            match frame {
                StdioFrame::Stdout(b) => (io.on_stdout)(&b),
                StdioFrame::Stderr(b) => (io.on_stderr)(&b),
                StdioFrame::Exit(code) => {
                    exit_code = Some(code);
                    break;
                }
                _ => {}
            }
        }
        Ok((run_id, exit_code.context("daemon closed pipe before exit")?))
    }
}

#[cfg(test)]
mod tests;
