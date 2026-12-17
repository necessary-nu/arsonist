//! A client for `arsonist serve`. It checks who serves the socket or pipe
//! before it sends anything, and gives the daemon a bounded time to answer.

#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, mpsc::Receiver},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;

use crate::{
    ActiveRunInfo, HealthStatus, ImageInfo, NumberedEvent, PullRequest, PulledImage, RunEvent,
    RunIo, RunOutcome, RunRequest, Started, StdinInput, UnsupportedDaemon, VolumeInfo,
    http::{self, DaemonError, Head, MAX_EVENT_BYTES},
    transport::Deadline,
    validate_labels, validate_reference, validate_run_id, validate_volume_name,
};
use arsonist_boot::{StdioFrame, read_frame, write_frame};

/// How long the daemon has to take a request and answer it, or to start a
/// run.
const ANSWER_WITHIN: Duration = Duration::from_secs(60);
const LATE: &str = "the daemon did not answer before its deadline";
/// How long a pull may take: converting a large image takes minutes.
const PULL_WITHIN: Duration = Duration::from_secs(3600);

#[cfg(unix)]
type Conn = UnixStream;
#[cfg(windows)]
type Conn = crate::pipe::OverlappedPipe;
type Answer = BufReader<Deadline<Conn>>;

/// Client for the local `arsonist serve` daemon, over its Unix socket or
/// Windows named pipe.
// [spec:ars:def:sandbox.client]
// [spec:ars:req:sandbox.daemon]
#[derive(Debug, Clone)]
pub struct Client {
    endpoint: PathBuf,
    /// The account besides root that may serve the socket. The systemd
    /// unit and the launchd daemon run `arsonist serve` as root, and no
    /// setting names another.
    #[cfg(unix)]
    daemon_uid: u32,
    answer_within: Duration,
    /// Set once the daemon's API version is one this client supports;
    /// shared by clones.
    supported: Arc<OnceLock<()>>,
}

impl Client {
    /// A client of the daemon at `endpoint`: a Unix socket's path, or a
    /// named pipe's `\\.\pipe\<name>` on Windows.
    pub fn new(endpoint: impl Into<PathBuf>) -> Self {
        Self {
            endpoint: endpoint.into(),
            #[cfg(unix)]
            daemon_uid: 0,
            answer_within: ANSWER_WITHIN,
            supported: Arc::default(),
        }
    }

    /// Trust a daemon running as `uid` as well as one running as root, as
    /// a test's daemon does.
    #[cfg(unix)]
    pub fn served_by(self, uid: u32) -> Self {
        Self {
            daemon_uid: uid,
            ..self
        }
    }

    /// Give the daemon `within` to answer a request or start a run, in
    /// place of a minute.
    pub fn answer_within(self, within: Duration) -> Self {
        Self {
            answer_within: within,
            ..self
        }
    }

    pub fn endpoint(&self) -> &Path {
        &self.endpoint
    }

    /// Connect, and go on only when root or the daemon's account serves the
    /// socket: whoever could bind its path while the daemon was down would
    /// otherwise be sent the request.
    // [spec:ars:req:sandbox.daemon.server-identity]
    #[cfg(unix)]
    fn connect(&self) -> Result<Conn> {
        let stream = UnixStream::connect(&self.endpoint)
            .with_context(|| format!("connecting to daemon at {}", self.endpoint.display()))?;
        let server = crate::unix::peer_uid(&stream)
            .with_context(|| format!("identifying the server of {}", self.endpoint.display()))?;
        if !crate::unix::server_uid_trusted(server, self.daemon_uid) {
            let also = match self.daemon_uid {
                0 => String::new(),
                uid => format!(" or uid {uid}"),
            };
            bail!(
                "refusing to send to {}: uid {server} serves it, not root{also}",
                self.endpoint.display()
            );
        }
        crate::transport::unless_shut(stream.set_write_timeout(Some(self.answer_within)))?;
        Ok(stream)
    }

    /// Connect at identification level, so that whoever serves the pipe
    /// cannot act as this caller, and bound how long a write waits for it.
    /// Whoever took the pipe's name while the daemon was down would be sent
    /// the request, so the pipe must be served by LocalSystem, as the
    /// service runs, or by an elevated administrator.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    // [spec:ars:req:sandbox.daemon.server-identity]
    #[cfg(windows)]
    fn connect(&self) -> Result<Conn> {
        crate::transport::validate_pipe_path(&self.endpoint)?;
        let mut pipe = crate::pipe::open_pipe(&self.endpoint, 5_000)?;
        let server = pipe
            .server_identity()
            .with_context(|| format!("identifying the server of {}", self.endpoint.display()))?;
        if !server.system() {
            let runs_as = server
                .process
                .map_or_else(|| "an account this user may not read".into(), |p| p.sid);
            bail!(
                "refusing to send to {}: its server, process {} running as {runs_as} on a pipe owned by {}, is not LocalSystem or an elevated administrator",
                self.endpoint.display(),
                server.pid,
                server.owner
            );
        }
        pipe.set_write_timeout(Some(self.answer_within));
        Ok(pipe)
    }

    /// Send a request and read the head of its answer before the deadline.
    /// Returns a second handle on the connection, for a run's stdin.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    fn ask(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        upgrade: bool,
    ) -> Result<(Head, Answer, Conn)> {
        self.ask_within(method, target, body, upgrade, self.answer_within)
    }

    fn ask_within(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        upgrade: bool,
        within: Duration,
    ) -> Result<(Head, Answer, Conn)> {
        let mut conn = self.connect()?;
        let sent = http::write_request(&mut conn, method, target, body, upgrade);
        let writer = conn.try_clone()?;
        let mut answer = BufReader::new(Deadline::new(conn, within, LATE));
        match http::read_head(&mut answer) {
            Ok(head) => Ok((head, answer, writer)),
            // A daemon that refuses a connection may answer and close
            // before taking all of the request; its answer says why.
            Err(read_err) => match sent {
                Err(write_err) => Err(anyhow::Error::from(write_err)
                    .context(format!("sending {method} {target} to the daemon"))),
                Ok(()) => Err(read_err),
            },
        }
    }

    /// Ask for the daemon's health unless an earlier answer showed its API
    /// is one this client supports: no other request goes to a daemon
    /// this client may not understand.
    // [spec:ars:req:sandbox.daemon.api-version]
    fn require_supported(&self) -> Result<()> {
        if self.supported.get().is_none() {
            self.health()?;
        }
        Ok(())
    }

    fn call(&self, method: &str, target: &str) -> Result<(u16, Vec<u8>)> {
        self.require_supported()?;
        let (head, mut answer, _) = self.ask(method, target, &[], false)?;
        let body = http::read_body(&mut answer, &head)?;
        Ok((head.status, body))
    }

    fn get<T: DeserializeOwned>(&self, target: &str, what: &str) -> Result<T> {
        let (status, body) = self.call("GET", target)?;
        parse(status, &body, what)
    }

    /// The daemon's API version, readiness and capacity. An error of type
    /// [`UnsupportedDaemon`] holds the health of a daemon whose API this
    /// client does not support, which is sent nothing else.
    // [spec:ars:req:sandbox.daemon.api-version]
    pub fn health(&self) -> Result<HealthStatus> {
        let (head, mut answer, _) = self.ask("GET", "/v1/health", &[], false)?;
        let body = http::read_body(&mut answer, &head)?;
        let health: HealthStatus = parse(head.status, &body, "health status")?;
        if !health.supported() {
            return Err(UnsupportedDaemon { health }.into());
        }
        let _ = self.supported.set(());
        Ok(health)
    }

    /// The active runs the caller may see.
    pub fn list_runs(&self) -> Result<Vec<ActiveRunInfo>> {
        self.get("/v1/runs", "active runs")
    }

    /// Pull and convert `reference` with the host's registry credentials,
    /// waiting up to an hour for the conversion.
    // [spec:ars:req:sandbox.daemon.images]
    pub fn pull_image(&self, reference: &str) -> Result<PulledImage> {
        validate_reference(reference)?;
        let body = serde_json::to_vec(&PullRequest {
            reference: reference.to_owned(),
        })?;
        self.require_supported()?;
        let within = self.answer_within.max(PULL_WITHIN);
        let (head, mut answer, _) =
            self.ask_within("POST", "/v1/images/pull", &body, false, within)?;
        let body = http::read_body(&mut answer, &head)?;
        parse(head.status, &body, "pulled image")
    }

    // [spec:ars:req:sandbox.daemon.images]
    pub fn list_images(&self) -> Result<Vec<ImageInfo>> {
        self.get("/v1/images", "installed images")
    }

    /// The volumes of the caller's own trust domain; a system principal's
    /// are the shared ones.
    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        self.get("/v1/volumes", "volume list")
    }

    /// Delete a volume no run holds: false when there is no such volume.
    pub fn delete_volume(&self, name: &str) -> Result<bool> {
        validate_volume_name(name)?;
        found(self.call("DELETE", &format!("/v1/volumes/{name}"))?)
    }

    /// Cancel a run with a graceful drain, or power it off at once with
    /// `force`: false when the caller has no such run.
    pub fn cancel_run(&self, id: &str, force: bool) -> Result<bool> {
        validate_run_id(id)?;
        let query = if force { "?force=1" } else { "" };
        found(self.call("POST", &format!("/v1/runs/{id}/cancel{query}"))?)
    }

    /// Run with its events streamed as NDJSON, each handed to `on_event`.
    pub fn run_ndjson(
        &self,
        request: &RunRequest,
        mut on_event: impl FnMut(RunEvent),
    ) -> Result<RunOutcome> {
        self.run_events(request, |numbered| on_event(numbered.event))
    }

    /// Run with its events streamed as NDJSON, each handed to `on_event`
    /// with its number. A run with `detach` set goes on if this connection
    /// ends: [`Client::attach`] from the number after the last one handled
    /// picks it up again.
    // [spec:ars:req:sandbox.run.detach]
    pub fn run_events(
        &self,
        request: &RunRequest,
        on_event: impl FnMut(NumberedEvent),
    ) -> Result<RunOutcome> {
        validate_labels(&request.labels)?;
        let payload = serde_json::to_vec(request)?;
        self.require_supported()?;
        let (head, answer, _) = self.ask("POST", "/v1/runs", &payload, false)?;
        follow_events(head, answer, on_event)
    }

    /// Re-attach to a detached run the caller started, from event number
    /// `from`, handing each event to `on_event` until the run ends.
    // [spec:ars:req:sandbox.run.detach]
    pub fn attach(
        &self,
        id: &str,
        from: u64,
        on_event: impl FnMut(NumberedEvent),
    ) -> Result<RunOutcome> {
        validate_run_id(id)?;
        self.require_supported()?;
        let target = format!("/v1/runs/{id}/events?from={from}");
        let (head, answer, _) = self.ask("GET", &target, &[], false)?;
        follow_events(head, answer, on_event)
    }

    pub fn run_framed(&self, request: &RunRequest, io: RunIo) -> Result<(String, i32)> {
        self.run_framed_with_id(request, io, |_| {})
    }

    /// Run with stdin, stdout and stderr carried in frames, handing the
    /// run's ID to `on_id` once it has started. Returns the ID and the
    /// guest process's exit code.
    pub fn run_framed_with_id(
        &self,
        request: &RunRequest,
        io: RunIo,
        on_id: impl FnOnce(&str),
    ) -> Result<(String, i32)> {
        self.run_framed_started(request, io, |started| on_id(&started.id))
    }

    /// Run with stdio carried in frames, handing what the daemon says of
    /// the run to `on_started` once it has started. Returns the run's ID and
    /// the guest process's exit code.
    pub fn run_framed_started(
        &self,
        request: &RunRequest,
        mut io: RunIo,
        on_started: impl FnOnce(&Started),
    ) -> Result<(String, i32)> {
        validate_labels(&request.labels)?;
        let payload = serde_json::to_vec(request)?;
        self.require_supported()?;
        let (head, mut answer, mut writer) =
            self.ask("POST", "/v1/runs?stream=framed", &payload, true)?;
        if head.status != 101 {
            return Err(refusal(&head, &mut answer));
        }
        // A started run's output may pause for as long as the run does,
        // and it takes its stdin when it is ready to.
        answer.get_mut().lift()?;
        unbound_writes(&mut writer)?;
        let started = match &head.started {
            Some(json) => serde_json::from_str(json).context("parsing the started run")?,
            None => Started {
                id: head.run_id.clone().unwrap_or_default(),
                ..Started::default()
            },
        };
        on_started(&started);
        let run_id = started.id;

        let stdin = io.stdin.take();
        thread::spawn(move || pump_stdin(stdin, &mut writer));
        while let Some(frame) = read_frame(&mut answer)? {
            match frame {
                StdioFrame::Stdout(bytes) => (io.on_stdout)(&bytes),
                StdioFrame::Stderr(bytes) => (io.on_stderr)(&bytes),
                StdioFrame::Exit(code) => return Ok((run_id, code)),
                StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
            }
        }
        bail!("daemon closed stdio before exit")
    }
}

fn parse<T: DeserializeOwned>(status: u16, body: &[u8], what: &str) -> Result<T> {
    if status != 200 {
        return Err(DaemonError::from_body(status, body).into());
    }
    serde_json::from_slice(body).with_context(|| format!("parsing {what} from the daemon"))
}

/// Hand each NDJSON event of an answer to `on_event` until the run's last.
fn follow_events(
    head: Head,
    mut answer: Answer,
    mut on_event: impl FnMut(NumberedEvent),
) -> Result<RunOutcome> {
    if head.status != 200 {
        return Err(refusal(&head, &mut answer));
    }
    answer.get_mut().lift()?;
    loop {
        let line = http::read_line(&mut answer, MAX_EVENT_BYTES)?;
        if line.is_empty() {
            bail!("daemon closed NDJSON stream before exit event");
        }
        if line.trim().is_empty() {
            continue;
        }
        let numbered: NumberedEvent =
            serde_json::from_str(&line).context("parsing NDJSON event from daemon")?;
        match numbered.event {
            RunEvent::Exited {
                code,
                timed_out,
                cancelled,
            } => {
                on_event(numbered);
                return Ok(RunOutcome {
                    exit_code: code,
                    timed_out,
                    cancelled,
                });
            }
            RunEvent::Error { ref message } => {
                let message = message.clone();
                on_event(numbered);
                bail!("{message}");
            }
            _ => on_event(numbered),
        }
    }
}

/// True for 200, false for 404, and the daemon's error otherwise.
fn found((status, body): (u16, Vec<u8>)) -> Result<bool> {
    match status {
        200 => Ok(true),
        404 => Ok(false),
        _ => Err(DaemonError::from_body(status, &body).into()),
    }
}

fn refusal(head: &Head, answer: &mut Answer) -> anyhow::Error {
    match http::read_body(answer, head) {
        Ok(body) => DaemonError::from_body(head.status, &body).into(),
        Err(err) => err.context(format!("reading the daemon's HTTP {} answer", head.status)),
    }
}

#[cfg(unix)]
fn unbound_writes(conn: &mut Conn) -> Result<()> {
    Ok(crate::transport::unless_shut(conn.set_write_timeout(None))?)
}

#[cfg(windows)]
fn unbound_writes(conn: &mut Conn) -> Result<()> {
    conn.set_write_timeout(None);
    Ok(())
}

/// Send the caller's stdin as frames until it ends, then `StdinEof`.
fn pump_stdin(stdin: Option<Receiver<StdinInput>>, writer: &mut impl Write) {
    if let Some(rx) = stdin {
        while let Ok(input) = rx.recv() {
            let frame = match input {
                StdinInput::Data(bytes) => StdioFrame::Stdin(bytes),
                StdinInput::Eof => StdioFrame::StdinEof,
            };
            let eof = frame == StdioFrame::StdinEof;
            if write_frame(writer, &frame).is_err() || eof {
                return;
            }
        }
    }
    let _ = write_frame(writer, &StdioFrame::StdinEof);
}
