//! The daemon's routes, served alike on the Unix socket and the Windows
//! named pipe: one HTTP/1.1 request a connection, answered with JSON, a
//! run's NDJSON events, or an upgrade to stdio frames.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    sync::{Arc, Mutex, MutexGuard, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};
#[cfg(unix)]
use std::{net::Shutdown, os::unix::net::UnixStream};

use anyhow::{Context, Result, ensure};
use arsonist_client::{
    API_VERSION_HEADER, MIN_CLIENT_API_VERSION, PullRequest, RunEvent, STARTED_HEADER, Started,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;

use super::{
    ReadTimeout, SandboxBackend,
    admission::{
        Admission, Caller, Permit, is_timeout, pump_stdin, request_deadline, watch_caller,
    },
};
use crate::sandbox::{
    images::Refused,
    io::{StdioFrame, write_frame},
    runtime::{RunIo, RunRequest, StdinInput},
    trust::{Peer, Scope},
    volumes::validate_name,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Ends reads pending on a connection, so a run's stdin pump can be joined.
pub(crate) trait Hangup {
    fn hang_up(&self);
}

/// Bounds how long a write waits for the peer to read.
pub(crate) trait WriteTimeout {
    fn set_write_timeout(&mut self, timeout: Option<Duration>);
}

#[cfg(unix)]
impl Hangup for UnixStream {
    fn hang_up(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

#[cfg(unix)]
impl WriteTimeout for UnixStream {
    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        let _ = UnixStream::set_write_timeout(self, timeout);
    }
}

#[cfg(windows)]
impl Hangup for arsonist_client::pipe::OverlappedPipe {
    fn hang_up(&self) {
        self.cancel_io();
    }
}

#[cfg(windows)]
impl WriteTimeout for arsonist_client::pipe::OverlappedPipe {
    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        arsonist_client::pipe::OverlappedPipe::set_write_timeout(self, timeout);
    }
}

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) body: Vec<u8>,
    /// What the client's API version header says; 1 without one.
    pub(crate) api_version: u32,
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

/// Read one request, whose head may not outgrow [`MAX_HEADER_BYTES`]
/// however its lines end, nor its body [`MAX_BODY_BYTES`].
// [spec:ars:req:sandbox.daemon.admission]
pub(crate) fn read_request(reader: &mut impl BufRead) -> Result<Option<Request>> {
    let request_line = head_line(reader, MAX_HEADER_BYTES)?;
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?.to_owned();
    let target = parts.next().context("missing HTTP target")?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut request = Request {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        body: Vec::new(),
        api_version: 1,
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
            request.api_version = value.parse().context("invalid API version header")?;
        }
    }
    request.body = vec![0u8; content_length];
    reader
        .read_exact(&mut request.body)
        .context("reading HTTP request body")?;
    Ok(Some(request))
}

pub(crate) fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

pub(crate) fn write_json(
    writer: &mut impl Write,
    status: u16,
    reason: &str,
    body: &impl Serialize,
) -> Result<()> {
    let mut payload = serde_json::to_vec(body)?;
    payload.push(b'\n');
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    )?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub(crate) fn write_error(
    writer: &mut impl Write,
    status: u16,
    reason: &str,
    message: &str,
) -> Result<()> {
    write_json(
        writer,
        status,
        reason,
        &serde_json::json!({ "error": message }),
    )
}

/// Whether a request comes from a client older than the daemon serves.
/// Health is answered whatever the client's age, so that it can learn why.
// [spec:ars:req:sandbox.daemon.api-version]
fn client_too_old(request: &Request, oldest: u32) -> bool {
    request.path != "/v1/health" && request.api_version < oldest
}

/// Serve one request over a duplex byte stream. `admitted` is the
/// connection's place among the daemon's requests; a run exchanges it for
/// one among its streams. `identify` names the caller once its
/// request is in.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:arrowslit.sandbox.daemon]
// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.trust-domain]
pub(crate) fn handle_request<B, R, W>(
    reader: R,
    mut writer: W,
    backend: &B,
    admission: &Admission,
    admitted: &mut Permit,
    identify: impl FnOnce() -> Result<Peer>,
) -> Result<()>
where
    B: SandboxBackend,
    R: Read + ReadTimeout + Send + 'static,
    W: Write + WriteTimeout + Hangup + Send + 'static,
{
    // A peer that does not read its answer gives up its place once the
    // answer outgrows the connection's buffer and the deadline passes.
    writer.set_write_timeout(Some(admission.request_timeout));
    let mut reader = BufReader::new(request_deadline(reader, admission.request_timeout));
    let request = match read_request(&mut reader) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(err) => {
            let (code, reason) = if is_timeout(&err) {
                (408, "Request Timeout")
            } else {
                (400, "Bad Request")
            };
            let _ = write_error(&mut writer, code, reason, &format!("{err:#}"));
            return Err(err);
        }
    };
    reader.get_mut().lift()?;
    // A pipe client can only be impersonated once it has written to the pipe.
    let peer = match identify() {
        Ok(peer) => peer,
        Err(err) => {
            let _ = write_error(&mut writer, 403, "Forbidden", "the client is unidentified");
            return Err(err);
        }
    };
    if client_too_old(&request, MIN_CLIENT_API_VERSION) {
        return write_error(
            &mut writer,
            426,
            "Upgrade Required",
            &format!(
                "this daemon serves clients of API {MIN_CLIENT_API_VERSION} or later, and this one speaks API {}",
                request.api_version
            ),
        );
    }
    if (request.method.as_str(), request.path.as_str()) == ("POST", "/v1/images/pull") {
        return pull_image(writer, backend, admission, admitted, &peer, &request);
    }
    if (request.method.as_str(), request.path.as_str()) == ("POST", "/v1/runs") {
        return start_run(
            reader, writer, backend, admission, admitted, &peer, &request,
        );
    }
    answer(&mut writer, backend, &peer.scope, &request)
}

/// Answer a request that is not a run.
fn answer<B: SandboxBackend>(
    writer: &mut impl Write,
    backend: &B,
    scope: &Scope,
    request: &Request,
) -> Result<()> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/v1/health") => write_json(writer, 200, "OK", &backend.health(scope)),
        ("GET", "/v1/runs") => write_json(writer, 200, "OK", &backend.list_runs(scope)),
        // [spec:ars:req:sandbox.daemon.images]
        ("GET", "/v1/images") => match backend.list_images(scope) {
            Ok(list) => write_json(writer, 200, "OK", &list),
            Err(e) => write_error(writer, 500, "Internal Server Error", &format!("{e:#}")),
        },
        ("GET", "/v1/volumes") => match backend.list_volumes(scope) {
            Ok(list) => write_json(writer, 200, "OK", &list),
            Err(e) => write_error(writer, 500, "Internal Server Error", &format!("{e:#}")),
        },
        ("DELETE", path) if path.starts_with("/v1/volumes/") => {
            let name = &path["/v1/volumes/".len()..];
            if let Err(e) = validate_name(name) {
                return write_error(writer, 400, "Bad Request", &format!("{e:#}"));
            }
            match backend.delete_volume(scope, name) {
                Ok(true) => write_json(writer, 200, "OK", &serde_json::json!({"deleted": true})),
                Ok(false) => write_error(writer, 404, "Not Found", "volume not found"),
                Err(e) => {
                    let msg = format!("{e:#}");
                    let (code, reason) = if msg.contains("in use") {
                        (409, "Conflict")
                    } else {
                        (500, "Internal Server Error")
                    };
                    write_error(writer, code, reason, &msg)
                }
            }
        }
        ("POST", path) if path.starts_with("/v1/runs/") && path.ends_with("/cancel") => {
            let id = &path["/v1/runs/".len()..path.len() - "/cancel".len()];
            let force = matches!(query_param(&request.query, "force"), Some("1" | "true"));
            if backend.cancel(scope, id, force) {
                write_json(writer, 200, "OK", &serde_json::json!({ "cancelled": true }))
            } else {
                write_error(writer, 404, "Not Found", "run not found")
            }
        }
        _ => write_error(writer, 404, "Not Found", "unknown endpoint"),
    }
}

/// Pull an image for `peer`. A pull may take minutes, so it holds one of
/// the stream places rather than a request place, as a run does.
// [spec:ars:req:sandbox.daemon.images]
fn pull_image<B: SandboxBackend>(
    mut writer: impl Write,
    backend: &B,
    admission: &Admission,
    admitted: &mut Permit,
    peer: &Peer,
    request: &Request,
) -> Result<()> {
    let pull: PullRequest = match serde_json::from_slice(&request.body) {
        Ok(pull) => pull,
        Err(e) => {
            let message = format!("invalid pull request JSON: {}", json_error(&e));
            return write_error(&mut writer, 400, "Bad Request", &message);
        }
    };
    if let Err(e) = crate::images::canonical_reference(&pull.reference) {
        return write_error(&mut writer, 400, "Bad Request", &format!("{e:#}"));
    }
    if !admitted.exchange(&admission.streams) {
        let busy = "the daemon is streaming as many runs and pulls as it admits";
        return write_error(&mut writer, 503, "Service Unavailable", busy);
    }
    match backend.pull_image(peer, &pull.reference) {
        Ok(pulled) => write_json(&mut writer, 200, "OK", &pulled),
        Err(e) if e.downcast_ref::<Refused>().is_some() => {
            write_error(&mut writer, 403, "Forbidden", &format!("{e:#}"))
        }
        Err(e) => write_error(&mut writer, 502, "Bad Gateway", &format!("{e:#}")),
    }
}

/// Start a run and stream it: NDJSON events, or with `?stream=framed`
/// stdio frames once the run has started.
fn start_run<B, R, W>(
    reader: BufReader<R>,
    mut writer: W,
    backend: &B,
    admission: &Admission,
    admitted: &mut Permit,
    peer: &Peer,
    request: &Request,
) -> Result<()>
where
    B: SandboxBackend,
    R: Read + Send + 'static,
    W: Write + WriteTimeout + Hangup + Send + 'static,
{
    let run: RunRequest = match serde_json::from_slice(&request.body) {
        Ok(run) => run,
        Err(e) => {
            let message = format!("invalid run request JSON: {}", json_error(&e));
            return write_error(&mut writer, 400, "Bad Request", &message);
        }
    };
    if !admitted.exchange(&admission.streams) {
        return write_error(
            &mut writer,
            503,
            "Service Unavailable",
            "the daemon is streaming as many runs as it admits",
        );
    }
    // A stream's output waits for its caller to read: backpressure.
    writer.set_write_timeout(None);
    if query_param(&request.query, "stream") == Some("framed") {
        watch_caller(backend, &peer.scope, |caller| {
            framed_run(reader, writer, backend, peer, &run, caller)
        })
    } else {
        drop(reader);
        watch_caller(backend, &peer.scope, |caller| {
            ndjson_run(writer, backend, peer, &run, caller)
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What is wrong with a run request's JSON, without the values serde
/// quotes for a value of the wrong type, which could be a secret.
// [spec:ars:req:sandbox.run.secrets-at-rest]
fn json_error(err: &serde_json::Error) -> String {
    let message = err.to_string();
    let names_only = ["unknown field", "missing field", "duplicate field"];
    if names_only.iter().any(|kind| message.starts_with(kind)) {
        return message;
    }
    let kind = match err.classify() {
        serde_json::error::Category::Io => "unreadable",
        serde_json::error::Category::Syntax => "malformed",
        serde_json::error::Category::Data => "a value of the wrong type or range",
        serde_json::error::Category::Eof => "cut short",
    };
    format!("{kind} at line {} column {}", err.line(), err.column())
}

/// Answer a run that failed before it started as HTTP, not as a stream.
fn refuse_run(writer: &mut impl Write, err: &anyhow::Error) -> Result<()> {
    let msg = format!("{err:#}");
    let (code, reason) = if err.downcast_ref::<Refused>().is_some() {
        (403, "Forbidden")
    } else if msg.contains("busy") {
        (503, "Service Unavailable")
    } else if msg.contains("in use") {
        (409, "Conflict")
    } else {
        (400, "Bad Request")
    };
    write_error(writer, code, reason, &msg)
}

/// A run's NDJSON events. The `200` head goes with the first of them, the
/// `started` event, so a run refused before it starts gets an HTTP status.
struct Events<W> {
    writer: W,
    answered: bool,
}

impl<W: Write> Events<W> {
    fn send(&mut self, event: &RunEvent) -> io::Result<()> {
        if !self.answered {
            self.answered = true;
            write!(
                self.writer,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n"
            )?;
        }
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        self.writer.write_all(&line)?;
        self.writer.flush()
    }
}

// [spec:ars:req:sandbox.daemon]
fn ndjson_run<B, W>(
    writer: W,
    backend: &B,
    peer: &Peer,
    request: &RunRequest,
    caller: Caller,
) -> Result<()>
where
    B: SandboxBackend,
    W: Write + Send + 'static,
{
    let events = Arc::new(Mutex::new(Events {
        writer,
        answered: false,
    }));
    let sender = || {
        let (events, caller) = (events.clone(), caller.clone());
        move |event: RunEvent| {
            if lock(&events).send(&event).is_err() {
                caller.gone();
            }
        }
    };
    let (stdout, stderr, started) = (sender(), sender(), sender());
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
    let started_caller = caller.clone();
    let result = backend.run(
        peer,
        request,
        io,
        Box::new(move |run: &Started| {
            started_caller.started(&run.id);
            started(RunEvent::Started(run.clone()));
        }),
    );

    let mut events = lock(&events);
    let last = match result {
        Err(err) if !events.answered => return refuse_run(&mut events.writer, &err),
        Ok(outcome) => RunEvent::Exited {
            code: outcome.exit_code,
            timed_out: outcome.timed_out,
            cancelled: outcome.cancelled,
        },
        Err(err) => RunEvent::Error {
            message: format!("{err:#}"),
        },
    };
    if events.send(&last).is_err() {
        caller.gone();
    }
    Ok(())
}

/// A run's stdio frames, sent once the `101` upgrade naming the run is.
struct Frames<W> {
    writer: W,
    upgraded: bool,
}

impl<W: Write> Frames<W> {
    /// The `101` names the run, and carries what its `started` event
    /// would as JSON, which escapes every control character a label could
    /// hold.
    // [spec:ars:req:sandbox.run.labels]
    fn upgrade(&mut self, started: &Started) -> io::Result<()> {
        if self.upgraded {
            return Ok(());
        }
        self.upgraded = true;
        let json = serde_json::to_string(started)?;
        write!(
            self.writer,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\nX-Arsonist-Run-Id: {}\r\n{STARTED_HEADER}: {json}\r\n\r\n",
            started.id
        )?;
        self.writer.flush()
    }

    fn send(&mut self, frame: &StdioFrame) -> io::Result<()> {
        self.upgrade(&Started::default())?;
        write_frame(&mut self.writer, frame)
    }
}

// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.stdio]
fn framed_run<B, R, W>(
    reader: R,
    writer: W,
    backend: &B,
    peer: &Peer,
    request: &RunRequest,
    caller: Caller,
) -> Result<()>
where
    B: SandboxBackend,
    R: Read + Send + 'static,
    W: Write + Hangup + Send + 'static,
{
    let frames = Arc::new(Mutex::new(Frames {
        writer,
        upgraded: false,
    }));
    let (stdin_tx, stdin_rx) = mpsc::sync_channel::<StdinInput>(16);
    let pump: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::default();
    let output = |frame: fn(Vec<u8>) -> StdioFrame| {
        let (frames, caller) = (frames.clone(), caller.clone());
        Box::new(move |bytes: &[u8]| {
            if lock(&frames).send(&frame(bytes.to_vec())).is_err() {
                caller.gone();
            }
        })
    };
    let io = RunIo {
        stdin: Some(stdin_rx),
        on_stdout: output(StdioFrame::Stdout),
        on_stderr: output(StdioFrame::Stderr),
    };
    let on_started = {
        let (frames, caller, pump) = (frames.clone(), caller.clone(), pump.clone());
        move |started: &Started| {
            caller.started(&started.id);
            if lock(&frames).upgrade(started).is_err() {
                caller.gone();
            }
            let handle = thread::spawn(move || {
                pump_stdin(reader, |input| stdin_tx.send(input).is_ok(), &caller);
            });
            *lock(&pump) = Some(handle);
        }
    };
    let result = backend.run(peer, request, io, Box::new(on_started));

    let answered = {
        let mut frames = lock(&frames);
        match result {
            Err(err) if !frames.upgraded => refuse_run(&mut frames.writer, &err),
            Ok(outcome) => Ok(frames.send(&StdioFrame::Exit(outcome.exit_code))?),
            Err(err) => {
                let msg = format!("arsonist error: {err:#}\n");
                let _ = frames.send(&StdioFrame::Stderr(msg.into_bytes()));
                Ok(frames.send(&StdioFrame::Exit(1))?)
            }
        }
    };
    // The pump may sit in a read the caller will never answer, and a read
    // issued just after a hang-up waits again, so keep hanging up until it
    // has ended.
    if let Some(pump) = lock(&pump).take() {
        while !pump.is_finished() {
            lock(&frames).writer.hang_up();
            thread::sleep(Duration::from_millis(10));
        }
        let _ = pump.join();
    }
    answered
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn request(text: &str) -> Result<Option<Request>> {
        read_request(&mut BufReader::new(Cursor::new(text.as_bytes().to_vec())))
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[test]
    fn request_heads_stay_bounded() {
        let ok = request("GET /v1/runs?x=1 HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap()
            .unwrap();
        assert_eq!((ok.path.as_str(), ok.query.as_str()), ("/v1/runs", "x=1"));
        assert_eq!((ok.body.as_slice(), ok.api_version), (&b"{}"[..], 1));
        assert!(request("").unwrap().is_none());
        let long_line = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_HEADER_BYTES));
        assert!(request(&long_line).is_err(), "one endless line");
        let many = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "X: y\r\n".repeat(MAX_HEADER_BYTES / 6)
        );
        assert!(request(&many).is_err(), "many short lines");
        let big = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(request(&big).is_err());
    }

    // [spec:ars:req:sandbox.daemon.api-version/test]
    #[test]
    fn old_clients_learn_only_the_health() {
        let versioned = request("GET /v1/runs HTTP/1.1\r\nX-Arsonist-Api-Version: 2\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(versioned.api_version, 2);
        assert!(!client_too_old(&versioned, 2));
        assert!(client_too_old(&versioned, 3));
        let health = request("GET /v1/health HTTP/1.1\r\n\r\n").unwrap().unwrap();
        assert!(!client_too_old(&health, 3), "health answers any client");
        assert!(request("GET / HTTP/1.1\r\nX-Arsonist-Api-Version: two\r\n\r\n").is_err());
    }
}
