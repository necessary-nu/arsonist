//! How many handlers `arsonist serve` runs at once, how long a peer has to
//! send its request, and what ends a run whose caller has gone.

use std::{
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use super::SandboxBackend;
use crate::{
    config,
    sandbox::trust::Scope,
    sandbox::{
        io::{StdioFrame, read_frame},
        runtime::StdinInput,
    },
};

/// Bounds on the daemon's handlers.
// [spec:ars:req:sandbox.daemon.admission]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections being read, refused or answered.
    pub requests: usize,
    /// Runs streaming NDJSON events or framed stdio.
    pub streams: usize,
    /// How long a peer has to send its request line, headers and body.
    pub request_timeout: Duration,
}

impl Limits {
    pub fn from_config(sandbox: &config::Sandbox) -> Self {
        Self {
            requests: sandbox.max_requests as usize,
            streams: sandbox
                .max_streams
                .unwrap_or(sandbox.max_concurrent.saturating_mul(2)) as usize,
            request_timeout: Duration::from_secs(sandbox.request_timeout_secs),
        }
    }
}

// [spec:ars:req:sandbox.daemon.admission]
#[derive(Clone)]
pub(crate) struct Admission {
    pub(crate) requests: Gate,
    pub(crate) streams: Gate,
    pub(crate) request_timeout: Duration,
}

impl Admission {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            requests: Gate::new(limits.requests),
            streams: Gate::new(limits.streams),
            request_timeout: limits.request_timeout,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Gate {
    limit: usize,
    held: Arc<AtomicUsize>,
}

impl Gate {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            held: Arc::default(),
        }
    }

    // [spec:ars:req:sandbox.daemon.admission]
    pub(crate) fn try_acquire(&self) -> Option<Permit> {
        let mut held = self.held.load(Ordering::Acquire);
        loop {
            if held >= self.limit {
                return None;
            }
            match self.held.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Permit(self.held.clone())),
                Err(now) => held = now,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }
}

/// A handler's place behind a gate, given back when dropped, however the
/// handler ends.
// [spec:ars:req:sandbox.daemon.admission]
pub(crate) struct Permit(Arc<AtomicUsize>);

impl Permit {
    /// Take a place behind `gate` in exchange for this one, or keep this one
    /// and return false when `gate` is full.
    pub(crate) fn exchange(&mut self, gate: &Gate) -> bool {
        match gate.try_acquire() {
            Some(permit) => {
                *self = permit;
                true
            }
            None => false,
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub trait ReadTimeout {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

#[cfg(unix)]
impl ReadTimeout for std::os::unix::net::UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, timeout)
    }
}

#[cfg(windows)]
impl ReadTimeout for arrowslit::pipe::OverlappedPipe {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        arrowslit::pipe::OverlappedPipe::set_read_timeout(self, timeout);
        Ok(())
    }
}

/// Reads that fail once a deadline passes. Each read waits only for what is
/// left of it, so a peer trickling one byte at a time cannot stretch it.
// [spec:ars:req:sandbox.daemon.admission]
pub(crate) struct Deadline<R> {
    inner: R,
    until: Option<Instant>,
    late: &'static str,
}

impl<R: ReadTimeout> Deadline<R> {
    pub(crate) fn new(inner: R, within: Duration) -> Self {
        Self {
            inner,
            until: Some(Instant::now() + within),
            late: "the request did not arrive before its deadline",
        }
    }

    /// A deadline on the daemon's answer, for its client.
    #[cfg(windows)]
    pub(crate) fn answer(inner: R, within: Duration) -> Self {
        Self {
            late: "the daemon did not answer before its deadline",
            ..Self::new(inner, within)
        }
    }

    /// Lift the deadline once the request is in: a run's stdin may idle.
    pub(crate) fn lift(&mut self) -> io::Result<()> {
        self.until = None;
        self.inner.set_read_timeout(None)
    }
}

impl<R: Read + ReadTimeout> Read for Deadline<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(until) = self.until else {
            return self.inner.read(buf);
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(too_slow(self.late));
        }
        self.inner.set_read_timeout(Some(left))?;
        match self.inner.read(buf) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Err(too_slow(self.late))
            }
            read => read,
        }
    }
}

fn too_slow(late: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, late)
}

pub(crate) fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
    })
}

#[derive(Clone)]
pub(crate) struct Caller(mpsc::Sender<Watch>);

enum Watch {
    Started(String),
    Gone,
    Finished,
}

impl Caller {
    pub(crate) fn started(&self, id: &str) {
        let _ = self.0.send(Watch::Started(id.to_owned()));
    }

    /// The caller's connection failed or closed early: nobody is left to
    /// read the run's output or its exit code.
    pub(crate) fn gone(&self) {
        let _ = self.0.send(Watch::Gone);
    }
}

struct Finish(mpsc::Sender<Watch>);

impl Drop for Finish {
    fn drop(&mut self) {
        let _ = self.0.send(Watch::Finished);
    }
}

/// Stream a run with a watcher that cancels it once its caller has gone, so
/// a closed stream gives back its place after the run's drain grace rather
/// than when the run would have ended on its own.
// [spec:ars:req:sandbox.daemon.admission]
pub(crate) fn watch_caller<B: SandboxBackend, T>(
    backend: &B,
    caller_scope: &Scope,
    stream: impl FnOnce(Caller) -> T,
) -> T {
    let (tx, rx) = mpsc::channel();
    thread::scope(move |scope| {
        scope.spawn(move || {
            let mut id = None;
            let mut gone = false;
            for watch in rx {
                match watch {
                    Watch::Started(started) => id = Some(started),
                    Watch::Gone => gone = true,
                    Watch::Finished => return,
                }
                if gone && let Some(id) = id.take() {
                    backend.cancel(caller_scope, &id, false);
                }
            }
        });
        // Sent on unwinding too, or the scope would wait on the watcher.
        let _finish = Finish(tx.clone());
        stream(Caller(tx))
    })
}

/// Feed a run's stdin from the caller's frames until stdin ends. A
/// connection that ends before its `StdinEof` frame means the caller has gone.
// [spec:ars:req:sandbox.daemon.admission]
pub(crate) fn pump_stdin(
    mut reader: impl Read,
    mut send: impl FnMut(StdinInput) -> bool,
    caller: &Caller,
) {
    loop {
        match read_frame(&mut reader) {
            Ok(Some(StdioFrame::Stdin(data))) => {
                if !send(StdinInput::Data(data)) {
                    return;
                }
            }
            Ok(Some(StdioFrame::StdinEof)) => {
                send(StdinInput::Eof);
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                caller.gone();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    #[cfg(unix)]
    use std::{
        fs,
        io::{BufReader, Write},
        os::unix::net::UnixStream,
        path::PathBuf,
        sync::atomic::AtomicBool,
    };

    use super::*;
    #[cfg(unix)]
    use crate::sandbox::{
        daemon::{Client, read_response_head, serve_until},
        network::NetworkMode,
    };
    use crate::sandbox::{
        runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest},
        volumes::VolumeInfo,
    };

    /// Echoes stdin to stdout, exits 42 and records cancellations.
    #[derive(Default)]
    struct Recorder {
        cancelled: Mutex<Vec<(String, bool)>>,
    }

    impl SandboxBackend for Recorder {
        fn run(
            &self,
            _scope: &Scope,
            _: &RunRequest,
            mut io: RunIo,
            on_started: Box<dyn FnOnce(&str) + Send>,
        ) -> anyhow::Result<RunOutcome> {
            on_started("run-1");
            if let Some(stdin) = io.stdin.take() {
                while let Ok(StdinInput::Data(data)) = stdin.recv() {
                    (io.on_stdout)(&data);
                }
            }
            Ok(RunOutcome {
                exit_code: 42,
                timed_out: false,
                cancelled: false,
            })
        }
        fn cancel(&self, _scope: &Scope, id: &str, force: bool) -> bool {
            self.cancelled.lock().unwrap().push((id.to_owned(), force));
            true
        }
        fn cancel_all(&self, _: bool) {}
        fn list_runs(&self, _scope: &Scope) -> Vec<ActiveRunInfo> {
            vec![]
        }
        fn list_volumes(&self, _scope: &Scope) -> anyhow::Result<Vec<VolumeInfo>> {
            Ok(vec![])
        }
        fn delete_volume(&self, _scope: &Scope, _: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
    }

    /// Admits only this process's UID, which is the daemon's own.
    #[cfg(unix)]
    fn own_access() -> crate::sandbox::trust::Access {
        crate::sandbox::trust::Access {
            allowed_uids: vec![],
            system_uid: nix::unistd::geteuid().as_raw(),
            trust: config::DaemonTrust::PerPeer,
        }
    }

    #[cfg(unix)]
    fn run_request() -> RunRequest {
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

    #[cfg(unix)]
    fn limits(requests: usize, streams: usize) -> Limits {
        Limits {
            requests,
            streams,
            request_timeout: Duration::from_secs(5),
        }
    }

    #[cfg(unix)]
    struct Daemon {
        dir: PathBuf,
        sock: PathBuf,
        backend: Arc<Recorder>,
        shutdown: Arc<AtomicBool>,
        server: Option<thread::JoinHandle<()>>,
    }

    #[cfg(unix)]
    impl Daemon {
        fn start(limits: Limits) -> Self {
            let dir = nix::unistd::mkdtemp("/tmp/arsonist-daemon-limits-XXXXXX").unwrap();
            let sock = dir.join("daemon.sock");
            let backend = Arc::<Recorder>::default();
            let shutdown = Arc::new(AtomicBool::new(false));
            let server = {
                let (sock, backend, shutdown) = (sock.clone(), backend.clone(), shutdown.clone());
                thread::spawn(move || {
                    serve_until(&sock, backend, own_access(), limits, shutdown).unwrap()
                })
            };
            eventually("the daemon listening", || sock.exists().then_some(()));
            Self {
                dir,
                sock,
                backend,
                shutdown,
                server: Some(server),
            }
        }

        fn client(&self) -> Client {
            Client::new(self.sock.clone()).served_by(nix::unistd::geteuid().as_raw())
        }
    }

    #[cfg(unix)]
    impl Drop for Daemon {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(server) = self.server.take() {
                let _ = server.join();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    fn eventually<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        for _ in 0..250 {
            if let Some(found) = f() {
                return found;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("{what} did not happen");
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[test]
    fn gates_bound_places_and_give_them_back() {
        let admission = Admission::new(Limits {
            requests: 2,
            streams: 1,
            request_timeout: Duration::from_secs(1),
        });
        let a = admission.requests.try_acquire().unwrap();
        let mut b = admission.requests.try_acquire().unwrap();
        assert!(admission.requests.try_acquire().is_none());

        assert!(b.exchange(&admission.streams));
        assert_eq!(
            (admission.requests.held(), admission.streams.held()),
            (1, 1)
        );
        let mut c = admission.requests.try_acquire().unwrap();
        assert!(!c.exchange(&admission.streams), "the only stream is taken");
        assert_eq!(
            admission.requests.held(),
            2,
            "a refused exchange keeps its place"
        );

        drop((a, b, c));
        assert_eq!(
            (admission.requests.held(), admission.streams.held()),
            (0, 0)
        );
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[test]
    fn abandoned_runs_drain_once_started() {
        let backend = Recorder::default();
        watch_caller(&backend, &Scope::All, |caller| {
            caller.gone();
            caller.started("run-1");
            caller.gone();
        });
        watch_caller(&backend, &Scope::All, |caller| {
            caller.started("run-2");
            caller.gone();
        });
        watch_caller(&backend, &Scope::All, |caller| caller.started("run-3"));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            watch_caller(&backend, &Scope::All, |caller| {
                caller.started("run-4");
                panic!("handler failed");
            })
        }));
        assert!(result.is_err());
        assert_eq!(
            *backend.cancelled.lock().unwrap(),
            [("run-1".to_owned(), false), ("run-2".to_owned(), false)]
        );
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[test]
    fn limits_follow_the_sandbox_config() {
        let parse = |text: &str| {
            let text = format!(
                "[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\n{text}"
            );
            config::Config::parse(&text, std::path::Path::new("c.toml"), 8)
        };
        let config = parse("max_concurrent = 3\n").unwrap();
        assert_eq!(
            Limits::from_config(config.sandbox.as_ref().unwrap()),
            Limits {
                requests: 32,
                streams: 6,
                request_timeout: Duration::from_secs(10),
            }
        );
        let config =
            parse("max_requests = 4\nmax_streams = 2\nrequest_timeout_secs = 3\n").unwrap();
        assert_eq!(
            Limits::from_config(config.sandbox.as_ref().unwrap()),
            Limits {
                requests: 4,
                streams: 2,
                request_timeout: Duration::from_secs(3),
            }
        );
        for zero in ["max_requests", "max_streams", "request_timeout_secs"] {
            assert!(parse(&format!("{zero} = 0\n")).is_err(), "{zero} = 0");
        }
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[cfg(unix)]
    #[test]
    fn daemon_refuses_excess_connections_and_frees_their_places() {
        let daemon = Daemon::start(limits(1, 1));
        let idle = UnixStream::connect(&daemon.sock).unwrap();
        eventually("refusing a second connection", || {
            let err = daemon.client().health().err()?;
            format!("{err:#}").contains("HTTP 503").then_some(())
        });
        drop(idle);
        eventually("admitting once the idle peer left", || {
            daemon.client().health().ok()
        });
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[cfg(unix)]
    #[test]
    fn daemon_gives_trickled_requests_a_deadline() {
        let daemon = Daemon::start(Limits {
            request_timeout: Duration::from_millis(300),
            ..limits(1, 1)
        });
        let mut slow = UnixStream::connect(&daemon.sock).unwrap();
        slow.write_all(b"GET /v1/health").unwrap();
        let mut trickle = slow.try_clone().unwrap();
        let started = std::time::Instant::now();
        let trickler = thread::spawn(move || {
            for _ in 0..100 {
                if trickle.write_all(b"x").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut answer = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n @ 1..) = slow.read(&mut buf) {
            answer.extend_from_slice(&buf[..n]);
        }
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "a trickling peer held its place for {:?}",
            started.elapsed()
        );
        drop(slow);
        trickler.join().unwrap();
        eventually("admitting after the deadline", || {
            daemon.client().health().ok()
        });
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[cfg(unix)]
    #[test]
    fn daemon_bounds_streams_and_frees_closed_ones() {
        let daemon = Daemon::start(limits(1, 1));
        let (stdin, stdin_rx) = mpsc::channel();
        let (id_tx, id_rx) = mpsc::channel();
        let client = daemon.client();
        let first = thread::spawn(move || {
            let io = RunIo {
                stdin: Some(stdin_rx),
                ..RunIo::discard()
            };
            client.run_framed_with_id(&run_request(), io, move |id| {
                id_tx.send(id.to_owned()).unwrap();
            })
        });
        assert_eq!(id_rx.recv_timeout(Duration::from_secs(5)).unwrap(), "run-1");

        // The stream gave back its request place, so short requests go on.
        assert!(daemon.client().health().unwrap().ok);
        let err = daemon
            .client()
            .run_framed(&run_request(), RunIo::discard())
            .unwrap_err();
        assert!(format!("{err:#}").contains("HTTP 503"), "{err:#}");

        stdin.send(StdinInput::Eof).unwrap();
        let (_, code) = first.join().unwrap().unwrap();
        assert_eq!(code, 42);
        let (_, code) = eventually("streaming again once the first run closed", || {
            daemon
                .client()
                .run_framed(&run_request(), RunIo::discard())
                .ok()
        });
        assert_eq!(code, 42);
    }

    // [spec:ars:req:sandbox.daemon.admission/test]
    #[cfg(unix)]
    #[test]
    fn daemon_cancels_runs_whose_callers_hang_up() {
        let daemon = Daemon::start(limits(2, 2));
        let mut raw = UnixStream::connect(&daemon.sock).unwrap();
        let body = serde_json::to_vec(&run_request()).unwrap();
        write!(
            raw,
            "POST /v1/runs?stream=framed HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        raw.write_all(&body).unwrap();
        let mut reader = BufReader::new(raw.try_clone().unwrap());
        assert_eq!(read_response_head(&mut reader).unwrap().status, 101);
        drop(reader);
        drop(raw);

        eventually("cancelling the abandoned run", || {
            let cancelled = daemon.backend.cancelled.lock().unwrap();
            cancelled
                .contains(&("run-1".to_owned(), false))
                .then_some(())
        });
    }
}
