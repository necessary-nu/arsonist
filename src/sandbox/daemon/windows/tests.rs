#[cfg(windows)]
use std::{io::BufRead, sync::mpsc};
use std::{
    io::{Cursor, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use anyhow::Result;

use super::*;
#[cfg(windows)]
use crate::sandbox::daemon::{Client, serve_until};
use crate::sandbox::daemon::{
    Limits, ReadTimeout, SandboxBackend,
    admission::Admission,
    routes::{Hangup, WriteTimeout, handle_request},
    tests::sample_request,
};
use crate::sandbox::io::{StdioFrame, read_frame, write_frame};
use crate::sandbox::runtime::{RunIo, RunRequest, StdinInput};
#[cfg(windows)]
use crate::sandbox::trust::Access;
use crate::sandbox::trust::{Peer, Scope};
use crate::sandbox::{
    runtime::{ActiveRunInfo, RunOutcome},
    volumes::VolumeInfo,
};

struct StubBackend;

impl SandboxBackend for StubBackend {
    fn run(
        &self,
        _peer: &crate::sandbox::trust::Peer,
        _request: &RunRequest,
        mut io: RunIo,
        on_started: Box<dyn FnOnce(&arsonist_client::Started) + Send>,
    ) -> Result<RunOutcome> {
        on_started(&arsonist_client::Started {
            id: "run-win-1".into(),
            ..Default::default()
        });
        if let Some(rx) = io.stdin.take()
            && let Ok(StdinInput::Data(b)) = rx.recv()
        {
            (io.on_stdout)(&b);
        }
        Ok(RunOutcome {
            exit_code: 7,
            timed_out: false,
            cancelled: false,
        })
    }
    fn cancel(&self, scope: &Scope, id: &str, _force: bool) -> bool {
        id == "run-win-1" && scope.reaches(None)
    }
    fn cancel_all(&self, _force: bool) {}
    fn list_runs(&self, scope: &Scope) -> Vec<ActiveRunInfo> {
        let run = ActiveRunInfo {
            id: "run-win-1".into(),
            image: "mcr.microsoft.com/windows/servercore:ltsc2025".into(),
            slot: "sandbox-1".into(),
            started_at_unix: 1,
            owner: None,
            labels: Default::default(),
            detached: false,
        };
        scope.reaches(None).then_some(run).into_iter().collect()
    }
    fn list_volumes(&self, _scope: &Scope) -> Result<Vec<VolumeInfo>> {
        Ok(vec![])
    }
    fn delete_volume(&self, _scope: &Scope, _name: &str) -> Result<bool> {
        Ok(false)
    }
}

// [spec:ars:req:arrowslit.sandbox.daemon/test]
#[test]
fn named_pipe_paths_validate_prefix_and_single_segment() {
    assert!(validate_pipe_path(Path::new(DEFAULT_PIPE)).is_ok());
    assert!(validate_pipe_path(Path::new(r"\\.\pipe\arsonist-dev")).is_ok());
    assert!(validate_pipe_path(Path::new(r"\\.\pipe\")).is_err());
    assert!(validate_pipe_path(Path::new(r"\\.\pipe\nested\name")).is_err());
    assert!(validate_pipe_path(Path::new("/run/arsonist/daemon.sock")).is_err());
}

// [spec:ars:req:arrowslit.sandbox.daemon/test]
#[test]
fn pipe_sddl_restricts_access_and_rejects_malformed_sids() {
    assert_eq!(build_pipe_sddl(&[]).unwrap(), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    let custom = build_pipe_sddl(&["S-1-5-21-100-200-300-1001".into(), "NS".into()]).unwrap();
    assert_eq!(
        custom,
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;S-1-5-21-100-200-300-1001)(A;;0x12019b;;;NS)"
    );
    for bad in ["", "S-1-", "S-1-5-abc", "BA)(A;;GA;;;WD", "Everyone", "wd"] {
        assert!(validate_sid(bad).is_err(), "expected {bad:?} to fail");
        assert!(build_pipe_sddl(&[bad.into()]).is_err());
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Hangup for SharedBuf {
    fn hang_up(&self) {}
}

impl WriteTimeout for SharedBuf {
    fn set_write_timeout(&mut self, _: Option<Duration>) {}
}

/// A peer sending one byte every 20 ms: every read succeeds well within
/// any per-read timeout.
struct Trickle(Cursor<Vec<u8>>);

impl Read for Trickle {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        thread::sleep(Duration::from_millis(20));
        let end = buf.len().min(1);
        self.0.read(&mut buf[..end])
    }
}

impl ReadTimeout for Trickle {
    fn set_read_timeout(&mut self, _: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }
}

fn admission(streams: usize, request_timeout: Duration) -> Admission {
    Admission::new(Limits {
        requests: 4,
        streams,
        request_timeout,
    })
}

fn serve<R: Read + ReadTimeout + Send + 'static>(
    admission: &Admission,
    request: R,
) -> (Result<()>, SharedBuf) {
    let out = SharedBuf::default();
    let mut admitted = admission.requests.try_acquire().unwrap();
    let res = handle_request(
        request,
        out.clone(),
        &StubBackend,
        admission,
        &mut admitted,
        || Ok(Peer::in_process()),
    );
    (res, out)
}

// [spec:ars:req:arrowslit.sandbox.daemon/test]
#[test]
fn pipe_http_handler_serves_health_and_framed_runs() {
    let admission = admission(4, Duration::from_secs(5));
    let resp_buf = SharedBuf::default();
    let mut admitted = admission.requests.try_acquire().unwrap();
    handle_request(
        Cursor::new(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        resp_buf.clone(),
        &StubBackend,
        &admission,
        &mut admitted,
        || Ok(Peer::in_process()),
    )
    .unwrap();
    drop(admitted);
    let text = String::from_utf8(resp_buf.0.lock().unwrap().clone()).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("\"active_runs\":1"));

    let body = serde_json::to_vec(&sample_request()).unwrap();
    let mut framed_req = format!(
        "POST /v1/runs?stream=framed HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    framed_req.extend_from_slice(&body);
    write_frame(&mut framed_req, &StdioFrame::Stdin(b"ping".to_vec())).unwrap();
    write_frame(&mut framed_req, &StdioFrame::StdinEof).unwrap();

    let framed_buf = SharedBuf::default();
    let mut admitted = admission.requests.try_acquire().unwrap();
    handle_request(
        Cursor::new(framed_req),
        framed_buf.clone(),
        &StubBackend,
        &admission,
        &mut admitted,
        || Ok(Peer::in_process()),
    )
    .unwrap();
    drop(admitted);
    assert_eq!(admission.streams.held(), 0);
    assert_eq!(admission.requests.held(), 0);
    let framed_resp = framed_buf.0.lock().unwrap().clone();
    let split = framed_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    let head = std::str::from_utf8(&framed_resp[..split]).unwrap();
    assert!(head.contains("101 Switching Protocols"));
    assert!(head.contains("X-Arsonist-Run-Id: run-win-1"));
    let mut cursor = &framed_resp[split..];
    assert_eq!(
        read_frame(&mut cursor).unwrap(),
        Some(StdioFrame::Stdout(b"ping".to_vec()))
    );
    assert_eq!(read_frame(&mut cursor).unwrap(), Some(StdioFrame::Exit(7)));
}

fn run_request(framed: bool) -> Vec<u8> {
    let body = serde_json::to_vec(&sample_request()).unwrap();
    let target = if framed {
        "/v1/runs?stream=framed"
    } else {
        "/v1/runs"
    };
    let mut bytes = format!(
        "POST {target} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(&body);
    bytes
}

// [spec:ars:req:sandbox.daemon.admission/test]
#[test]
fn pipe_handler_gives_slow_requests_a_deadline() {
    let admission = admission(4, Duration::from_millis(200));
    let mut slow = b"GET /v1/health".to_vec();
    slow.extend(std::iter::repeat_n(b'x', 1000));
    let started = std::time::Instant::now();
    let (res, out) = serve(&admission, Trickle(Cursor::new(slow)));
    assert!(res.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a trickling peer held the handler for {:?}",
        started.elapsed()
    );
    assert!(out.text().starts_with("HTTP/1.1 408 "), "{}", out.text());
    assert_eq!(admission.requests.held(), 0);
}

// [spec:ars:req:sandbox.daemon.admission/test]
#[test]
fn pipe_handler_bounds_streams_and_frees_them() {
    let admission = admission(1, Duration::from_secs(5));
    let busy = admission.streams.try_acquire().unwrap();
    let (res, out) = serve(&admission, Cursor::new(run_request(true)));
    res.unwrap();
    assert!(out.text().starts_with("HTTP/1.1 503 "), "{}", out.text());
    assert_eq!(admission.requests.held(), 0);

    drop(busy);
    let mut framed = run_request(true);
    write_frame(&mut framed, &StdioFrame::StdinEof).unwrap();
    let (res, out) = serve(&admission, Cursor::new(framed));
    res.unwrap();
    assert!(out.text().starts_with("HTTP/1.1 101 "), "{}", out.text());
    assert_eq!(admission.streams.held(), 0);

    let (res, out) = serve(&admission, Cursor::new(run_request(false)));
    res.unwrap();
    assert!(out.text().contains("\"exited\""), "{}", out.text());
    assert_eq!(
        (admission.requests.held(), admission.streams.held()),
        (0, 0)
    );
}

// [spec:ars:req:sandbox.daemon.trust-domain/test]
#[test]
fn pipe_handler_binds_requests_to_the_client() {
    let admission = admission(4, Duration::from_secs(5));
    let sid = "S-1-5-21-100-200-300-1001".to_owned();
    let peer = Scope::Tenant(crate::sandbox::trust::Tenant::try_from(sid).unwrap());
    let ask = |request: &[u8], scope: Result<Scope>| {
        let peer = scope.map(|scope| Peer {
            scope,
            ssh_agent: false,
            build: false,
        });
        let out = SharedBuf::default();
        let mut admitted = admission.requests.try_acquire().unwrap();
        let res = handle_request(
            Cursor::new(request.to_vec()),
            out.clone(),
            &StubBackend,
            &admission,
            &mut admitted,
            move || peer,
        );
        (res, out.text())
    };
    let runs = b"GET /v1/runs HTTP/1.1\r\n\r\n";
    assert!(ask(runs, Ok(Scope::All)).1.contains("run-win-1"));
    let (_, own) = ask(runs, Ok(peer.clone()));
    assert!(own.trim_end().ends_with("[]"), "{own}");
    let (_, cancel) = ask(b"POST /v1/runs/run-win-1/cancel HTTP/1.1\r\n\r\n", Ok(peer));
    assert!(cancel.starts_with("HTTP/1.1 404 "), "{cancel}");
    let (res, anonymous) = ask(runs, Err(anyhow::anyhow!("anonymous client")));
    assert!(res.is_err());
    assert!(anonymous.starts_with("HTTP/1.1 403 "), "{anonymous}");
}

/// `arsonist serve` on a pipe of its own, admitting this process.
#[cfg(windows)]
struct Daemon {
    pipe: std::path::PathBuf,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl Daemon {
    fn start(limits: Limits) -> Self {
        Self::start_with(limits, StubBackend)
    }

    fn start_with(limits: Limits, backend: impl SandboxBackend) -> Self {
        let pipe = unique_pipe();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let (pipe, shutdown) = (pipe.clone(), shutdown.clone());
            let access = Access {
                allowed_sids: vec![],
                trust: crate::config::DaemonTrust::PerPeer,
            };
            thread::spawn(move || {
                serve_until(&pipe, Arc::new(backend), access, limits, shutdown).unwrap()
            })
        };
        let daemon = Self {
            pipe,
            shutdown,
            server: Some(server),
        };
        eventually("the daemon answering", || daemon.client().health().ok());
        daemon
    }

    fn client(&self) -> Client {
        Client::new(self.pipe.clone())
    }

    fn connect(&self) -> arsonist_client::pipe::OverlappedPipe {
        arsonist_client::pipe::open_pipe(&self.pipe, 5_000).unwrap()
    }
}

#[cfg(windows)]
impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

#[cfg(windows)]
fn unique_pipe() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::path::PathBuf::from(format!(
        r"\\.\pipe\arsonist-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[cfg(windows)]
fn eventually<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..250 {
        if let Some(found) = f() {
            return found;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("{what} did not happen");
}

// [spec:ars:req:sandbox.run.detach/test]
#[cfg(windows)]
#[test]
fn pipe_clients_reattach_to_detached_runs() {
    let daemon = Daemon::start(Limits {
        requests: 4,
        streams: 2,
        request_timeout: Duration::from_secs(5),
    });
    let mut raw = daemon.connect();
    let body = r#"{"image":"img","command":["cmd.exe"],"detach":true}"#;
    write!(
        raw,
        "POST /v1/runs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut status = String::new();
    std::io::BufReader::new(raw.try_clone().unwrap())
        .read_line(&mut status)
        .unwrap();
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    drop(raw);
    let mut events = Vec::new();
    let outcome = daemon
        .client()
        .attach("run-win-1", 0, |e| events.push(e))
        .unwrap();
    assert_eq!(outcome.exit_code, 7);
    assert_eq!(events.first().and_then(|e| e.n), Some(0));
    assert!(matches!(
        &events[0].event,
        arsonist_client::RunEvent::Started(s) if s.id == "run-win-1"
    ));
}

// [spec:ars:req:arrowslit.sandbox.daemon/test]
#[cfg(windows)]
#[test]
fn pipe_daemon_answers_requests_and_streams_runs() {
    let daemon = Daemon::start(Limits {
        requests: 4,
        streams: 1,
        request_timeout: Duration::from_secs(5),
    });
    assert_eq!(daemon.client().list_runs().unwrap()[0].id, "run-win-1");
    let (stdin, stdin_rx) = mpsc::channel();
    stdin.send(StdinInput::Data(b"ping".to_vec())).unwrap();
    stdin.send(StdinInput::Eof).unwrap();
    let out = SharedBuf::default();
    let io = RunIo {
        stdin: Some(stdin_rx),
        on_stdout: Box::new({
            let mut out = out.clone();
            move |b: &[u8]| out.write_all(b).unwrap()
        }),
        ..RunIo::discard()
    };
    let (id, code) = daemon
        .client()
        .run_framed_with_id(&sample_request(), io, |_| {})
        .unwrap();
    assert_eq!(
        (id.as_str(), code, out.text().as_str()),
        ("run-win-1", 7, "ping")
    );
}

// [spec:ars:req:sandbox.daemon.admission/test]
#[cfg(windows)]
#[test]
fn pipe_peers_that_never_read_free_their_places() {
    let daemon = Daemon::start(Limits {
        requests: 1,
        streams: 1,
        request_timeout: Duration::from_millis(300),
    });
    let mut stalled = daemon.connect();
    stalled.write_all(b"GET /v1/hea").unwrap();
    eventually(
        "admitting while the stalled peer has not read its answer",
        || daemon.client().health().ok(),
    );
    let mut answer = String::new();
    stalled.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
}

// [spec:ars:req:sandbox.daemon.admission/test]
#[cfg(windows)]
#[test]
fn pipe_daemon_refuses_excess_connections_until_places_free() {
    let daemon = Daemon::start(Limits {
        requests: 1,
        streams: 1,
        request_timeout: Duration::from_secs(30),
    });
    let idle = daemon.connect();
    eventually("refusing a second connection", || {
        let err = daemon.client().health().err()?;
        format!("{err:#}").contains("HTTP 503").then_some(())
    });
    let err = daemon
        .client()
        .run_framed_with_id(&sample_request(), RunIo::discard(), |_| {})
        .unwrap_err();
    assert!(format!("{err:#}").contains("HTTP 503"), "{err:#}");
    drop(idle);
    eventually("admitting once the idle peer left", || {
        daemon.client().health().ok()
    });
}

// [spec:ars:req:sandbox.daemon.pipe-identity/test]
#[cfg(windows)]
#[test]
fn pipe_daemon_refuses_a_name_already_taken() {
    let pipe = unique_pipe();
    let _squatter = arsonist_client::pipe::PipeListener::bind(&pipe, "D:P(A;;GA;;;BA)").unwrap();
    let access = Access {
        allowed_sids: vec![],
        trust: crate::config::DaemonTrust::PerPeer,
    };
    let limits = Limits {
        requests: 1,
        streams: 1,
        request_timeout: Duration::from_secs(5),
    };
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let err = serve_until(&pipe, Arc::new(StubBackend), access, limits, shutdown).unwrap_err();
    assert!(format!("{err:#}").contains("already exists"), "{err:#}");
}

// [spec:ars:req:sandbox.daemon.pipe-identity/test]
#[cfg(windows)]
#[test]
fn pipe_daemon_stops_without_waiting_for_a_client() {
    let daemon = Daemon::start(Limits {
        requests: 1,
        streams: 1,
        request_timeout: Duration::from_secs(5),
    });
    let stopping = std::time::Instant::now();
    drop(daemon);
    assert!(
        stopping.elapsed() < Duration::from_secs(2),
        "stopping took {:?}",
        stopping.elapsed()
    );
}

// [spec:ars:req:sandbox.daemon.pipe-identity/test]
#[cfg(windows)]
#[test]
fn pipe_client_gives_up_on_silent_servers() {
    let pipe = unique_pipe();
    let mut silent = arsonist_client::pipe::PipeListener::bind(&pipe, "D:P(A;;GA;;;BA)").unwrap();
    let client = Client::new(pipe).answer_within(Duration::from_millis(300));
    let asking = thread::spawn(move || {
        let started = std::time::Instant::now();
        (client.health(), started.elapsed())
    });
    let _held = silent
        .accept(Some(Duration::from_secs(5)))
        .unwrap()
        .unwrap();
    let (answer, waited) = asking.join().unwrap();
    let err = answer.unwrap_err();
    assert!(format!("{err:#}").contains("did not answer"), "{err:#}");
    assert!(
        waited < Duration::from_secs(3),
        "the client waited {waited:?}"
    );
}

/// This process's user SID, read from a pipe it serves itself.
#[cfg(windows)]
fn own_sid() -> String {
    let pipe = unique_pipe();
    let _listener =
        arsonist_client::pipe::PipeListener::bind(&pipe, "D:P(A;;GA;;;BA)(A;;GA;;;OW)").unwrap();
    let client = arsonist_client::pipe::open_pipe(&pipe, 1_000).unwrap();
    client.server_identity().unwrap().process.unwrap().sid
}

// [spec:ars:req:sandbox.daemon.server-identity/test]
#[cfg(windows)]
#[test]
fn pipe_client_sends_nothing_to_other_servers() {
    let pipe = unique_pipe();
    // Owned by this process's user, as the pipe of anyone who is not an
    // elevated administrator would be.
    let sddl = format!("O:{}D:P(A;;GA;;;BA)(A;;GA;;;OW)", own_sid());
    let mut squatter = arsonist_client::pipe::PipeListener::bind(&pipe, &sddl).unwrap();
    // Listening before the client comes, so that what it sends is kept.
    assert!(
        squatter
            .accept(Some(Duration::from_millis(1)))
            .unwrap()
            .is_none()
    );
    let err = Client::new(pipe.clone()).health().unwrap_err();
    assert!(format!("{err:#}").contains("refusing to send"), "{err:#}");
    let mut conn = squatter
        .accept(Some(Duration::from_secs(5)))
        .unwrap()
        .expect("the client connected");
    let mut got = Vec::new();
    conn.file_mut().read_to_end(&mut got).unwrap();
    assert!(got.is_empty(), "the server was sent {got:?}");
}

/// Runs until the daemon cancels every run, then takes a moment to drain.
#[cfg(windows)]
#[derive(Clone, Default)]
struct Draining(Arc<(Mutex<bool>, std::sync::Condvar, Mutex<bool>)>);

#[cfg(windows)]
impl SandboxBackend for Draining {
    fn run(
        &self,
        _peer: &Peer,
        _request: &RunRequest,
        _io: RunIo,
        on_started: Box<dyn FnOnce(&arsonist_client::Started) + Send>,
    ) -> Result<RunOutcome> {
        on_started(&arsonist_client::Started {
            id: "run-draining".into(),
            ..Default::default()
        });
        let (cancelled, woken, drained) = &*self.0;
        let mut guard = cancelled.lock().unwrap();
        while !*guard {
            guard = woken.wait(guard).unwrap();
        }
        drop(guard);
        thread::sleep(Duration::from_millis(500));
        *drained.lock().unwrap() = true;
        Ok(RunOutcome {
            exit_code: 0,
            timed_out: false,
            cancelled: true,
        })
    }
    fn cancel(&self, _scope: &Scope, _id: &str, _force: bool) -> bool {
        false
    }
    fn cancel_all(&self, _force: bool) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
    fn list_runs(&self, _scope: &Scope) -> Vec<ActiveRunInfo> {
        vec![]
    }
    fn list_volumes(&self, _scope: &Scope) -> Result<Vec<VolumeInfo>> {
        Ok(vec![])
    }
    fn delete_volume(&self, _scope: &Scope, _name: &str) -> Result<bool> {
        Ok(false)
    }
}

// [spec:ars:req:arrowslit.host.service/test]
#[cfg(windows)]
#[test]
fn pipe_daemon_stops_once_its_runs_have_drained() {
    let backend = Draining::default();
    let daemon = Daemon::start_with(
        Limits {
            requests: 2,
            streams: 1,
            request_timeout: Duration::from_secs(5),
        },
        backend.clone(),
    );
    let (started, running) = mpsc::channel();
    let client = daemon.client();
    let run = thread::spawn(move || {
        client.run_framed_with_id(&sample_request(), RunIo::discard(), move |_| {
            let _ = started.send(());
        })
    });
    running.recv_timeout(Duration::from_secs(10)).unwrap();
    drop(daemon);
    assert!(
        *backend.0.2.lock().unwrap(),
        "the daemon stopped before its run had drained"
    );
    assert_eq!(run.join().unwrap().unwrap().1, 0);
}
