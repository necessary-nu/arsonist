//! A detached run outlives its client, and its owner re-attaches to it.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use anyhow::Result;
use arsonist_client::{Client, NumberedEvent, RunEvent, RunRequest, Started};

use super::{Limits, SandboxBackend, serve_until};
use crate::{
    config::DaemonTrust,
    sandbox::{
        runtime::{ActiveRunInfo, RunIo, RunOutcome},
        trust::{Access, Peer, Scope},
        volumes::VolumeInfo,
    },
};

/// Starts a run, writes `early`, then waits to be told to write `late`
/// and exit 3; records cancellations.
#[derive(Default)]
struct Waiting {
    go: Mutex<Option<mpsc::Receiver<()>>>,
    cancelled: Mutex<Vec<String>>,
}

impl SandboxBackend for Waiting {
    fn run(
        &self,
        _peer: &Peer,
        request: &RunRequest,
        mut io: RunIo,
        on_started: Box<dyn FnOnce(&Started) + Send>,
    ) -> Result<RunOutcome> {
        on_started(&Started {
            id: "run-7-sandbox-1".into(),
            labels: request.labels.clone(),
            ..Started::default()
        });
        (io.on_stdout)(b"early");
        if let Some(go) = self.go.lock().unwrap().take() {
            let _ = go.recv_timeout(Duration::from_secs(10));
        }
        (io.on_stdout)(b"late");
        Ok(RunOutcome {
            exit_code: 3,
            timed_out: false,
            cancelled: false,
        })
    }
    fn cancel(&self, _: &Scope, id: &str, _: bool) -> bool {
        self.cancelled.lock().unwrap().push(id.to_owned());
        true
    }
    fn cancel_all(&self, _: bool) {}
    fn list_runs(&self, _: &Scope) -> Vec<ActiveRunInfo> {
        vec![]
    }
    fn list_volumes(&self, _: &Scope) -> Result<Vec<VolumeInfo>> {
        Ok(vec![])
    }
    fn delete_volume(&self, _: &Scope, _: &str) -> Result<bool> {
        Ok(false)
    }
}

fn line(reader: &mut impl BufRead) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line
}

struct Daemon {
    dir: std::path::PathBuf,
    sock: std::path::PathBuf,
    backend: Arc<Waiting>,
    go: mpsc::Sender<()>,
    shutdown: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}

impl Daemon {
    fn start() -> Self {
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-detach-XXXXXX").unwrap();
        let sock = dir.join("daemon.sock");
        let (go, wait) = mpsc::channel();
        let backend = Arc::new(Waiting {
            go: Mutex::new(Some(wait)),
            ..Waiting::default()
        });
        let access = Access {
            allowed_uids: vec![],
            system_uid: nix::unistd::geteuid().as_raw(),
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let limits = Limits {
            requests: 4,
            streams: 4,
            request_timeout: Duration::from_secs(5),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let server = {
            let (sock, backend, shutdown) = (sock.clone(), backend.clone(), shutdown.clone());
            thread::spawn(move || serve_until(&sock, backend, access, limits, shutdown).unwrap())
        };
        while !sock.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        Self {
            dir,
            sock,
            backend,
            go,
            shutdown,
            server: Some(server),
        }
    }

    /// Start a run as `body` asks, read its head and first two events,
    /// and hang up.
    fn start_and_leave(&self, body: &str) -> Vec<NumberedEvent> {
        let mut raw = UnixStream::connect(&self.sock).unwrap();
        write!(
            raw,
            "POST /v1/runs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut reader = BufReader::new(raw.try_clone().unwrap());
        assert!(line(&mut reader).starts_with("HTTP/1.1 200 "));
        while line(&mut reader) != "\r\n" {}
        (0..2)
            .map(|_| serde_json::from_str(&line(&mut reader)).unwrap())
            .collect()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// [spec:ars:req:sandbox.run.detach/test]
#[test]
fn detached_runs_outlive_their_client() {
    let daemon = Daemon::start();
    let body = r#"{"image":"img","detach":true,"labels":{"job":"9"}}"#;
    let first = daemon.start_and_leave(body);
    assert_eq!((first[0].n, first[1].n), (Some(0), Some(1)));
    thread::sleep(Duration::from_millis(100));
    daemon.go.send(()).unwrap();

    let client = Client::new(&daemon.sock).served_by(nix::unistd::geteuid().as_raw());
    let mut events = Vec::new();
    let outcome = client
        .attach("run-7-sandbox-1", 2, |event| events.push(event))
        .unwrap();
    assert_eq!(outcome.exit_code, 3);
    let numbers: Vec<_> = events.iter().map(|e| e.n).collect();
    assert_eq!(numbers, [Some(2), Some(3)]);
    assert_eq!(
        events[0].event,
        RunEvent::Stdout {
            data: "bGF0ZQ==".into()
        }
    );
    assert!(
        daemon.backend.cancelled.lock().unwrap().is_empty(),
        "a detached run is not cancelled when its client goes"
    );
    // Its events stay to be read again from the start.
    let mut again = Vec::new();
    client
        .attach("run-7-sandbox-1", 0, |e| again.push(e))
        .unwrap();
    assert_eq!(again.len(), 4);
    assert!(matches!(&again[0].event, RunEvent::Started(s) if s.labels["job"] == "9"));
    let missing = client.attach("run-8-sandbox-1", 0, |_| {}).unwrap_err();
    assert!(format!("{missing:#}").contains("HTTP 404"), "{missing:#}");

    // A detached run cannot take stdio frames.
    let mut framed = UnixStream::connect(&daemon.sock).unwrap();
    write!(
        framed,
        "POST /v1/runs?stream=framed HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    assert!(line(&mut BufReader::new(framed)).starts_with("HTTP/1.1 400 "));
}

// [spec:ars:req:sandbox.run.detach/test]
#[test]
fn runs_not_detached_end_with_their_client() {
    let daemon = Daemon::start();
    daemon.start_and_leave(r#"{"image":"img"}"#);
    thread::sleep(Duration::from_millis(100));
    daemon.go.send(()).unwrap();
    for _ in 0..250 {
        if !daemon.backend.cancelled.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        *daemon.backend.cancelled.lock().unwrap(),
        ["run-7-sandbox-1"]
    );
    let client = Client::new(&daemon.sock).served_by(nix::unistd::geteuid().as_raw());
    let gone = client.attach("run-7-sandbox-1", 0, |_| {}).unwrap_err();
    assert!(
        format!("{gone:#}").contains("HTTP 404"),
        "no events are kept: {gone:#}"
    );
}
