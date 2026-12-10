//! A stack unit's process under init: its output to the host over the
//! vsock stdio channel, its ready command, and its exit status.
//!
//! A slot's agent runs one job and its output ends with it. A service's
//! process can leave children that outlive it with its standard output or
//! error still open, so once it exits init waits for its output only
//! briefly. Then it reports the exit status and winds down, so that the VM
//! resets and systemd restarts the service.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

use super::{connect_vsock, exit_status, find_on_path, run_as};
use crate::protocol::{GuestConfig, GuestIdentity, READY_MESSAGE, READY_VSOCK_PORT, ReadyCommand};
use crate::sandbox::io::{MAX_FRAME, STDIO_VSOCK_PORT, StdioFrame, status_code, write_frame};
use crate::signals::{self, Signals};
use crate::{info, warn};

/// How long init waits for the process's output to end once it has
/// exited, before reporting its status regardless.
const DRAIN_WINDOW: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(100);

/// The stdio connection. Taken, leaving None, when the exit status is
/// written: the host reads nothing after it.
type Sink = Arc<Mutex<Option<File>>>;

pub(super) struct ReadyRun {
    command: ReadyCommand,
    env: HashMap<String, String>,
    workdir: String,
    identity: Option<GuestIdentity>,
}

// [spec:ars:req:stack.ready]
pub(super) fn ready_run(
    config: &GuestConfig,
    env: &HashMap<String, String>,
    workdir: &str,
    identity: Option<GuestIdentity>,
) -> Option<ReadyRun> {
    let command = config.unit.as_ref()?.ready.clone()?;
    Some(ReadyRun {
        command,
        env: env.clone(),
        workdir: workdir.to_string(),
        identity,
    })
}

impl ReadyRun {
    // [spec:ars:req:stack.ready]
    fn spawn(&self) -> Result<Pid> {
        let argv = &self.command.command;
        let program = argv.first().context("the ready command is empty")?;
        let path = find_on_path(program, &self.env)
            .with_context(|| format!("{program} is not on the image's PATH"))?;
        let mut cmd = Command::new(path);
        signals::unblocked(&mut cmd);
        cmd.args(&argv[1..])
            .env_clear()
            .envs(&self.env)
            .current_dir(&self.workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(id) = &self.identity {
            run_as(&mut cmd, id.clone());
        }
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        // Init reaps it with every other child.
        Ok(Pid::from_raw(child.id() as i32))
    }
}

/// When to run the ready command: one attempt at a time, each starting
/// `interval` after the one before began, until one exits zero.
// [spec:ars:req:stack.ready]
#[derive(Debug)]
struct ReadyLoop {
    interval: Duration,
    next: Instant,
    running: bool,
    done: bool,
}

impl ReadyLoop {
    fn new(interval: Duration, now: Instant) -> ReadyLoop {
        ReadyLoop {
            interval: interval.max(Duration::from_secs(1)),
            next: now,
            running: false,
            done: false,
        }
    }

    fn due(&self, now: Instant) -> bool {
        !self.done && !self.running && now >= self.next
    }

    fn started(&mut self, now: Instant) {
        self.running = true;
        self.next = now + self.interval;
    }

    /// Whether this attempt is the one that makes the unit ready.
    fn finished(&mut self, success: bool) -> bool {
        self.running = false;
        let first = success && !self.done;
        self.done |= success;
        first
    }

    fn wake_in(&self, now: Instant) -> Duration {
        if self.done || self.running {
            return TICK;
        }
        self.next.saturating_duration_since(now).min(TICK)
    }
}

// [spec:ars:req:stack.logs]
fn drained(exited_at: Instant, now: Instant, open_streams: usize) -> bool {
    open_streams == 0 || now.saturating_duration_since(exited_at) >= DRAIN_WINDOW
}

/// Copies one of the process's streams to the host, a frame at a time, so
/// that each stream arrives in order.
// [spec:ars:req:stack.logs]
fn copy_stream(
    mut from: impl Read + Send + 'static,
    sink: Sink,
    frame: fn(Vec<u8>) -> StdioFrame,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return,
            };
            let mut sink = sink.lock().unwrap_or_else(|e| e.into_inner());
            let Some(out) = sink.as_mut() else { return };
            if write_frame(out, &frame(buf[..n].to_vec())).is_err() {
                return;
            }
        }
    })
}

/// Writes the exit status as the channel's last frame. A stream writer
/// stuck on a host that stopped reading would hold the lock forever, so
/// after the drain window init resets without reporting.
// [spec:ars:req:stack.logs]
fn finish(sink: &Sink, code: i32) {
    let deadline = Instant::now() + DRAIN_WINDOW;
    loop {
        if let Ok(mut guard) = sink.try_lock() {
            if let Some(mut out) = guard.take()
                && let Err(e) = write_frame(&mut out, &StdioFrame::Exit(code))
            {
                warn!("could not report the exit status: {e:#}");
            }
            return;
        }
        if Instant::now() >= deadline {
            warn!("the host stopped reading; resetting without reporting the exit status");
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

// [spec:ars:req:stack.ready]
fn report_ready() {
    let reported =
        connect_vsock(READY_VSOCK_PORT).and_then(|mut host| Ok(host.write_all(READY_MESSAGE)?));
    match reported {
        Ok(()) => info!("ready"),
        Err(e) => warn!("could not report readiness: {e:#}"),
    }
}

/// Every child that has exited, orphans included, as PID 1 must collect.
fn reap() -> Vec<(Pid, WaitStatus)> {
    let mut exited = vec![];
    while let Ok(status) = waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
        match status.pid() {
            Some(pid) => exited.push((pid, status)),
            None => break,
        }
    }
    exited
}

/// Runs the unit's process to its exit, as the stdio relay does for a
/// sandbox run, but reaping every child itself and waiting for the output
/// only for [`DRAIN_WINDOW`]. The first stop request reaches the process as
/// one SIGTERM.
// [spec:ars:req:stack.logs]
// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.guest]
pub(super) fn supervise(
    signals: &Signals,
    mut child: Child,
    ready: Option<ReadyRun>,
) -> Result<ExitStatus> {
    let main = Pid::from_raw(child.id() as i32);
    let stdout = child
        .stdout
        .take()
        .context("the unit's stdout is not piped")?;
    let stderr = child
        .stderr
        .take()
        .context("the unit's stderr is not piped")?;
    let sink: Sink = Arc::new(Mutex::new(Some(connect_vsock(STDIO_VSOCK_PORT)?)));
    let streams = [
        copy_stream(stdout, sink.clone(), StdioFrame::Stdout),
        copy_stream(stderr, sink.clone(), StdioFrame::Stderr),
    ];
    let mut ready = ready.map(|run| {
        let interval = Duration::from_secs(run.command.interval_secs);
        (ReadyLoop::new(interval, Instant::now()), run, None::<Pid>)
    });
    let mut status = None;
    let mut exited_at = None;
    let mut signalled = false;
    loop {
        let now = Instant::now();
        for (pid, wait) in reap() {
            if pid == main {
                status = Some(wait);
                exited_at = Some(now);
            } else if let Some((check, _, attempt)) = &mut ready
                && *attempt == Some(pid)
            {
                *attempt = None;
                if check.finished(matches!(wait, WaitStatus::Exited(_, 0))) {
                    report_ready();
                }
            }
        }
        if let Some(at) = exited_at {
            let open = streams.iter().filter(|s| !s.is_finished()).count();
            if drained(at, now, open) {
                break;
            }
        } else if let Some((check, run, attempt)) = &mut ready
            && check.due(now)
        {
            check.started(now);
            match run.spawn() {
                Ok(pid) => *attempt = Some(pid),
                Err(e) => {
                    warn!("ready command: {e:#}");
                    check.finished(false);
                }
            }
        }
        let wait = ready
            .as_ref()
            .map_or(TICK, |(check, _, _)| check.wake_in(now));
        if let Some(Signal::SIGINT | Signal::SIGTERM) = signals.wait(Some(wait))?
            && !signalled
            && exited_at.is_none()
        {
            info!("asked to stop; sending the process SIGTERM");
            let _ = kill(main, Signal::SIGTERM);
            signalled = true;
        }
    }
    let status = exit_status(status.context("the unit's process left no status")?);
    finish(&sink, status_code(status));
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn ready_command_runs_one_attempt_per_interval() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let mut check = ReadyLoop::new(Duration::from_secs(2), t0);
        assert!(check.due(t0), "the first attempt starts at once");
        check.started(t0);
        assert!(!check.due(secs(5)), "never two attempts at once");
        assert!(!check.finished(false));
        assert!(!check.due(secs(1)) && check.due(secs(2)));
        assert_eq!(check.wake_in(secs(1)), TICK.min(Duration::from_secs(1)));
        check.started(secs(2));
        // An attempt that outlasts the interval is followed at once.
        assert!(!check.finished(false));
        assert!(check.due(secs(7)));
        check.started(secs(7));
        assert!(check.finished(true), "the first success reports");
        assert!(!check.due(secs(100)), "and the loop stops");
        assert!(!check.finished(true), "readiness is reported once");

        let fast = ReadyLoop::new(Duration::ZERO, t0);
        assert_eq!(fast.interval, Duration::from_secs(1));
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn orphans_holding_output_delay_the_exit_briefly() {
        let t0 = Instant::now();
        assert!(drained(t0, t0, 0), "output ended with the process");
        assert!(!drained(t0, t0 + Duration::from_millis(1999), 1));
        assert!(drained(t0, t0 + DRAIN_WINDOW, 2), "an orphan holds it");
    }

    fn frames(mut bytes: &[u8]) -> Vec<StdioFrame> {
        let mut out = vec![];
        while let Some(frame) = crate::sandbox::io::read_frame(&mut bytes).unwrap() {
            out.push(frame);
        }
        out
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn the_exit_status_is_the_last_frame() {
        let dir = std::env::temp_dir().join(format!("arsonist-unit-sink-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let sink: Sink = Arc::new(Mutex::new(Some(File::create(&dir).unwrap())));
        let (reader, mut writer) = std::io::pipe().unwrap();
        let stream = copy_stream(reader, sink.clone(), StdioFrame::Stdout);
        writer.write_all(b"before\n").unwrap();
        while std::fs::metadata(&dir).unwrap().len() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        finish(&sink, 3);
        // An orphan still writing after the status is never forwarded.
        writer.write_all(b"after\n").unwrap();
        drop(writer);
        stream.join().unwrap();
        assert_eq!(
            frames(&std::fs::read(&dir).unwrap()),
            [
                StdioFrame::Stdout(b"before\n".to_vec()),
                StdioFrame::Exit(3)
            ]
        );
        std::fs::remove_file(&dir).unwrap();
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn a_stuck_writer_cannot_hold_the_reset() {
        let sink: Sink = Arc::new(Mutex::new(None));
        let held = sink.clone();
        let guard = thread::spawn(move || {
            let _held = held.lock().unwrap();
            thread::sleep(DRAIN_WINDOW + Duration::from_millis(500));
        });
        thread::sleep(Duration::from_millis(50));
        let start = Instant::now();
        finish(&sink, 0);
        let took = start.elapsed();
        assert!(took >= DRAIN_WINDOW && took < DRAIN_WINDOW * 2, "{took:?}");
        guard.join().unwrap();
    }
}
