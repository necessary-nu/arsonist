//! A run's NDJSON events, numbered, as its client streams them and, for a
//! detached run, as its owner re-attaches to them.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use arsonist_client::{NumberedEvent, RunEvent, Started, validate_run_id};
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{
    SandboxBackend,
    admission::{Admission, Caller, Permit},
    detach::{Detached, EventLog},
    routes::{Request, WriteTimeout, lock, query_param, refuse_run, write_error},
};
use crate::sandbox::{
    runtime::{RunIo, RunRequest},
    trust::{Peer, Scope},
};

/// How long a re-attached stream idles before it sends a blank line, which
/// finds out whether its client is still there.
const KEEPALIVE: Duration = Duration::from_secs(15);

const NDJSON_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n";

fn write_event(writer: &mut impl Write, event: &NumberedEvent) -> io::Result<()> {
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()
}

/// A run's NDJSON events. The `200` head goes with the first of them, the
/// `started` event, so a run refused before it starts gets an HTTP status.
/// A detached run's events go to its log too, and on to its client only
/// while the client takes them.
struct Events<W> {
    writer: W,
    answered: bool,
    next: u64,
    log: Option<Arc<EventLog>>,
    client_gone: bool,
}

impl<W: Write> Events<W> {
    /// Number and send `event`: false when the caller has gone, and a run
    /// that is not detached should end.
    // [spec:ars:req:sandbox.run.detach]
    fn send(&mut self, event: RunEvent) -> bool {
        let n = match &self.log {
            Some(log) => log.push(event.clone()),
            None => {
                self.next += 1;
                self.next - 1
            }
        };
        if self.client_gone {
            return self.log.is_some();
        }
        let sent = (|| {
            if !self.answered {
                self.answered = true;
                self.writer.write_all(NDJSON_HEAD.as_bytes())?;
            }
            write_event(&mut self.writer, &NumberedEvent { n: Some(n), event })
        })();
        if sent.is_err() {
            self.client_gone = true;
            return self.log.is_some();
        }
        true
    }
}

/// Run and stream its events. A run with `detached` set keeps them there
/// for its owner to re-attach to, and goes on when its caller goes; any
/// other run is drained once its caller has gone.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.run.detach]
pub(super) fn ndjson_run<B, W>(
    writer: W,
    backend: &B,
    peer: &Peer,
    request: &RunRequest,
    caller: Caller,
    detached: Option<&Detached>,
) -> Result<()>
where
    B: SandboxBackend,
    W: Write + Send + 'static,
{
    let events = Arc::new(Mutex::new(Events {
        writer,
        answered: false,
        next: 0,
        log: None,
        client_gone: false,
    }));
    let sender = || {
        let (events, caller) = (events.clone(), caller.clone());
        move |event: RunEvent| {
            if !lock(&events).send(event) {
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
    let on_started = {
        let (events, caller) = (events.clone(), caller.clone());
        let (detached, owner) = (detached.cloned(), peer.scope.tenant().cloned());
        move |run: &Started| {
            caller.started(&run.id);
            if let Some(detached) = detached {
                let log = EventLog::new(owner);
                detached.insert(&run.id, log.clone());
                lock(&events).log = Some(log);
            }
            started(RunEvent::Started(run.clone()));
        }
    };
    let result = backend.run(peer, request, io, Box::new(on_started));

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
    if !events.send(last) {
        caller.gone();
    }
    Ok(())
}

/// `GET /v1/runs/<id>/events?from=<n>`: stream a detached run's events from
/// number `n`, those kept and then those to come, until its last. The run
/// goes on whatever becomes of this stream.
// [spec:ars:req:sandbox.run.detach]
pub(super) fn attach(
    mut writer: impl Write + WriteTimeout,
    admission: &Admission,
    admitted: &mut Permit,
    scope: &Scope,
    request: &Request,
    id: &str,
) -> Result<()> {
    if validate_run_id(id).is_err() {
        return write_error(&mut writer, 404, "Not Found", "no such detached run");
    }
    let Some(log) = admission.detached.get(id, scope) else {
        return write_error(&mut writer, 404, "Not Found", "no such detached run");
    };
    let Ok(mut from) = query_param(&request.query, "from").map_or(Ok(0), str::parse::<u64>) else {
        return write_error(
            &mut writer,
            400,
            "Bad Request",
            "from must be an event number",
        );
    };
    if !admitted.exchange(&admission.streams) {
        let busy = "the daemon is streaming as many runs as it admits";
        return write_error(&mut writer, 503, "Service Unavailable", busy);
    }
    // A client that stops reading gives up its stream, not the run.
    writer.set_write_timeout(Some(admission.request_timeout));
    if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
        return Ok(());
    }
    let mut idle_since = Instant::now();
    loop {
        let (events, ended) = log.since(from, Duration::from_secs(1));
        for event in &events {
            from = match (&event.n, &event.event) {
                (Some(n), _) => n + 1,
                (None, RunEvent::Dropped { to, .. }) => *to,
                (None, _) => from,
            };
            if write_event(&mut writer, event).is_err() {
                return Ok(());
            }
        }
        if ended {
            return Ok(());
        }
        if !events.is_empty() {
            idle_since = Instant::now();
        } else if idle_since.elapsed() >= KEEPALIVE {
            if writer
                .write_all(b"\n")
                .and_then(|()| writer.flush())
                .is_err()
            {
                return Ok(());
            }
            idle_since = Instant::now();
        }
    }
}
