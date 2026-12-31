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
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::sys::signal::{Signal, kill, killpg};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

use super::{connect_vsock, exit_status, find_on_path, run_as};
use arsonist_boot::{
    FAILED_MESSAGE, GuestConfig, MAX_FRAME, READY_MESSAGE, READY_VSOCK_PORT, ReadyCommand,
    StdioFrame, status_code, write_frame,
};

use crate::signals::{self, Signals};
use crate::user::GuestIdentity;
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
    /// Starts one attempt, leading a process group of its own so that one
    /// past its limit can be killed with whatever it started.
    // [spec:ars:req:stack.ready]
    // [spec:ars:req:stack.ready.attempt]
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
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(id) = &self.identity {
            run_as(&mut cmd, id.clone());
        }
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        // Init reaps it with every other child.
        Ok(Pid::from_raw(child.id() as i32))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Report {
    Passed,
    Failed,
}

/// When to run the ready command: one attempt at a time, each starting
/// `interval` after the one before began, until one exits zero, or for as
/// long as the unit runs with `keep_running`. An attempt still running
/// `attempt` after it began has overrun.
// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.ready.attempt]
// [spec:ars:req:network.balanced.live]
#[derive(Debug)]
struct ReadyLoop {
    interval: Duration,
    attempt: Duration,
    keep_running: bool,
    next: Instant,
    /// When the running attempt overruns; None while none runs.
    deadline: Option<Instant>,
    ready: bool,
}

impl ReadyLoop {
    fn new(interval: Duration, attempt: Duration, keep_running: bool, now: Instant) -> ReadyLoop {
        ReadyLoop {
            interval: interval.max(Duration::from_secs(1)),
            attempt,
            keep_running,
            next: now,
            deadline: None,
            ready: false,
        }
    }

    fn done(&self) -> bool {
        self.ready && !self.keep_running
    }

    fn due(&self, now: Instant) -> bool {
        !self.done() && self.deadline.is_none() && now >= self.next
    }

    fn started(&mut self, now: Instant) {
        self.deadline = Some(now + self.attempt);
        self.next = now + self.interval;
    }

    // [spec:ars:req:stack.ready.attempt]
    fn overran(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }

    /// What this attempt's end tells the host: that the unit is ready, once,
    /// and with `keep_running` how every later attempt ended too.
    // [spec:ars:req:stack.ready]
    // [spec:ars:req:network.balanced.live]
    fn finished(&mut self, success: bool) -> Option<Report> {
        self.deadline = None;
        let was_done = self.done();
        self.ready |= success;
        match success {
            true if !was_done => Some(Report::Passed),
            false if self.ready && !was_done => Some(Report::Failed),
            _ => None,
        }
    }

    fn wake_in(&self, now: Instant) -> Duration {
        if self.done() || self.deadline.is_some() {
            return TICK;
        }
        self.next.saturating_duration_since(now).min(TICK)
    }
}

// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.ready.attempt]
struct ReadyAttempts {
    check: ReadyLoop,
    run: ReadyRun,
    running: Option<Pid>,
}

impl ReadyAttempts {
    fn new(run: ReadyRun, now: Instant) -> ReadyAttempts {
        let secs = Duration::from_secs;
        let command = &run.command;
        ReadyAttempts {
            check: ReadyLoop::new(
                secs(command.interval_secs),
                secs(command.attempt_secs),
                command.keep_running,
                now,
            ),
            run,
            running: None,
        }
    }

    /// What to tell the host if `pid` was the running attempt.
    fn reaped(&mut self, pid: Pid, wait: WaitStatus) -> Option<Report> {
        if self.running != Some(pid) {
            return None;
        }
        self.running = None;
        self.check
            .finished(matches!(wait, WaitStatus::Exited(_, 0)))
    }

    /// An overrun attempt counts as failed once its group is killed, not
    /// once it is reaped, so a process that dies slowly holds back no
    /// attempt; init reaps it like any other child. Returns what an attempt
    /// that failed here tells the host.
    // [spec:ars:req:stack.ready.attempt]
    fn tick(&mut self, now: Instant) -> Option<Report> {
        let mut report = None;
        if let Some(pid) = self.running
            && self.check.overran(now)
        {
            let limit = self.check.attempt.as_secs();
            warn!("ready command: still running after {limit}s; killing it");
            let _ = killpg(pid, Signal::SIGKILL);
            self.running = None;
            report = self.check.finished(false);
        }
        if self.check.due(now) {
            self.check.started(now);
            match self.run.spawn() {
                Ok(pid) => self.running = Some(pid),
                Err(e) => {
                    warn!("ready command: {e:#}");
                    report = self.check.finished(false).or(report);
                }
            }
        }
        report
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

/// Tells the host how an attempt ended. Only the first, that the unit is
/// ready, is logged: with `keep_running` one follows every few seconds for
/// as long as the unit runs, and the host logs what it makes of them.
// [spec:ars:req:stack.ready]
// [spec:ars:req:network.balanced.live]
fn report(what: Report, first: bool) {
    let message = match what {
        Report::Passed => READY_MESSAGE,
        Report::Failed => FAILED_MESSAGE,
    };
    let reported =
        connect_vsock(READY_VSOCK_PORT).and_then(|mut host| Ok(host.write_all(message)?));
    match reported {
        Ok(()) if first => info!("ready"),
        Ok(()) => {}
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
/// sandbox run, its output and status going to the host over `stdio`, but
/// reaping every child itself and waiting for the output only for
/// [`DRAIN_WINDOW`]. The first stop request reaches the process as one
/// SIGTERM.
// [spec:ars:req:stack.logs]
// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.guest]
pub(super) fn supervise(
    signals: &Signals,
    mut child: Child,
    stdio: File,
    ready: Option<ReadyRun>,
    exec_registry: Option<Arc<super::exec::ExecRegistry>>,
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
    let sink: Sink = Arc::new(Mutex::new(Some(stdio)));
    let streams = [
        copy_stream(stdout, sink.clone(), StdioFrame::Stdout),
        copy_stream(stderr, sink.clone(), StdioFrame::Stderr),
    ];
    let mut ready = ready.map(|run| ReadyAttempts::new(run, Instant::now()));
    let mut status = None;
    let mut exited_at = None;
    let mut signalled = false;
    let mut reported = false;
    loop {
        let now = Instant::now();
        let mut results = vec![];
        for (pid, wait) in reap() {
            if pid == main {
                status = Some(wait);
                exited_at = Some(now);
            } else if exec_registry
                .as_ref()
                .is_some_and(|reg| reg.deliver_reap(pid, wait))
            {
            } else if let Some(attempts) = &mut ready {
                results.extend(attempts.reaped(pid, wait));
            }
        }
        if let Some(at) = exited_at {
            let open = streams.iter().filter(|s| !s.is_finished()).count();
            if drained(at, now, open) {
                break;
            }
        } else if let Some(attempts) = &mut ready {
            results.extend(attempts.tick(now));
        }
        for result in results {
            report(result, !reported);
            reported = true;
        }
        let wait = ready
            .as_ref()
            .map_or(TICK, |attempts| attempts.check.wake_in(now));
        if let Some(Signal::SIGINT | Signal::SIGTERM) = signals.wait(Some(wait))?
            && !signalled
            && exited_at.is_none()
        {
            info!("asked to stop; sending the process SIGTERM");
            if let Some(reg) = &exec_registry {
                reg.close_all();
            }
            let _ = kill(main, Signal::SIGTERM);
            signalled = true;
        }
    }
    if let Some(reg) = &exec_registry {
        reg.close_all();
    }
    let status = exit_status(status.context("the unit's process left no status")?);
    finish(&sink, status_code(status));
    Ok(status)
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn ready_command_runs_one_attempt_per_interval() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let mut check = ReadyLoop::new(Duration::from_secs(2), Duration::from_secs(10), false, t0);
        assert!(check.due(t0), "the first attempt starts at once");
        check.started(t0);
        assert!(!check.due(secs(5)), "never two attempts at once");
        assert_eq!(check.finished(false), None);
        assert!(!check.due(secs(1)) && check.due(secs(2)));
        assert_eq!(check.wake_in(secs(1)), TICK.min(Duration::from_secs(1)));
        check.started(secs(2));
        // An attempt that outlasts the interval is followed at once.
        assert_eq!(check.finished(false), None);
        assert!(check.due(secs(7)));
        check.started(secs(7));
        assert_eq!(check.finished(true), Some(Report::Passed));
        assert!(!check.due(secs(100)), "and the loop stops");
        assert_eq!(check.finished(true), None, "readiness is reported once");
        assert_eq!(check.finished(false), None);

        let fast = ReadyLoop::new(Duration::ZERO, Duration::from_secs(10), false, t0);
        assert_eq!(fast.interval, Duration::from_secs(1));
    }

    // [spec:ars:req:stack.ready.attempt/test]
    #[test]
    fn an_overrunning_attempt_fails_and_the_next_follows() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let mut check = ReadyLoop::new(Duration::from_secs(2), Duration::from_secs(10), false, t0);
        assert!(!check.overran(secs(100)), "nothing runs yet");
        check.started(t0);
        assert!(!check.overran(secs(9)) && check.overran(secs(10)));
        assert!(!check.due(secs(10)), "until the overrun attempt is counted");
        assert_eq!(check.finished(false), None, "a killed attempt is a failure");
        assert!(!check.overran(secs(10)));
        assert!(check.due(secs(10)), "the next attempt starts at once");
        check.started(secs(10));
        assert!(!check.overran(secs(19)) && check.overran(secs(20)));
        assert_eq!(check.finished(true), Some(Report::Passed));
        assert!(!check.overran(secs(100)), "and none runs after readiness");
    }

    // [spec:ars:req:network.balanced.live/test]
    #[test]
    fn a_kept_ready_command_reports_every_attempt() -> Result<()> {
        struct Reports {
            before_ready: Option<Report>,
            after: Vec<Option<Report>>,
            still_due: bool,
            overrun: Option<Report>,
        }
        fn run() -> Reports {
            let t0 = Instant::now();
            let secs = |n| t0 + Duration::from_secs(n);
            let interval = Duration::from_secs(2);
            let mut check = ReadyLoop::new(interval, Duration::from_secs(1), true, t0);
            check.started(t0);
            let before_ready = check.finished(false);
            let mut after = vec![];
            for (at, passed) in [(2, true), (4, true), (6, false), (8, false), (10, true)] {
                check.started(secs(at));
                after.push(check.finished(passed));
            }
            let still_due = !check.due(secs(11)) && check.due(secs(12));

            let mut hung = attempts_of("sleep 30", &std::env::temp_dir(), interval, t0);
            hung.check.keep_running = true;
            hung.check.ready = true;
            hung.tick(t0);
            let overrun = hung.tick(secs(2));
            Reports {
                before_ready,
                after,
                still_due,
                overrun,
            }
        }
        fn check(
            Reports {
                before_ready,
                after,
                still_due,
                overrun,
            }: Reports,
        ) -> Result<()> {
            let (passed, failed) = (Some(Report::Passed), Some(Report::Failed));
            ensure!(before_ready.is_none(), "{before_ready:?}");
            ensure!(
                after == [passed, passed, failed, failed, passed],
                "{after:?}"
            );
            ensure!(still_due, "the loop stopped");
            ensure!(overrun == failed, "{overrun:?}");
            Ok(())
        }
        check(run())
    }

    fn attempts_of(
        script: &str,
        dir: &std::path::Path,
        attempt: Duration,
        now: Instant,
    ) -> ReadyAttempts {
        let command = vec!["sh".into(), "-c".into(), script.into()];
        let run = ReadyRun {
            command: ReadyCommand {
                command,
                interval_secs: 60,
                attempt_secs: 0,
                keep_running: false,
            },
            env: HashMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            workdir: dir.display().to_string(),
            identity: None,
        };
        ReadyAttempts {
            check: ReadyLoop::new(Duration::from_secs(60), attempt, false, now),
            run,
            running: None,
        }
    }

    /// Whether `pid` has died, reaped or not.
    fn dead(pid: i32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
            Err(_) => true,
        }
    }

    // [spec:ars:req:stack.ready.attempt/test]
    #[test]
    fn a_hung_attempt_is_killed_with_its_children() {
        let dir =
            std::env::temp_dir().join(format!("arsonist-ready-attempt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let limit = Duration::from_millis(500);
        let t0 = Instant::now();
        let mut attempts = attempts_of("sleep 30 & echo $! > child; wait", &dir, limit, t0);
        attempts.tick(t0);
        let leader = attempts.running.expect("the attempt started");
        let deadline = Instant::now() + Duration::from_secs(10);
        let child = loop {
            let text = std::fs::read_to_string(dir.join("child")).unwrap_or_default();
            if let Ok(pid) = text.trim().parse::<i32>() {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the attempt never wrote its child"
            );
            thread::sleep(Duration::from_millis(10));
        };
        attempts.tick(t0 + limit - Duration::from_millis(1));
        assert_eq!(
            attempts.running,
            Some(leader),
            "within its limit it runs on"
        );
        assert!(!dead(child));
        attempts.tick(t0 + limit);
        assert_eq!(attempts.running, None, "killed and counted as failed");
        assert!(!attempts.check.ready && !attempts.check.due(t0 + limit));
        let status = waitpid(leader, None).unwrap();
        assert!(
            matches!(status, WaitStatus::Signaled(_, Signal::SIGKILL, _)),
            "{status:?}"
        );
        while !dead(child) {
            assert!(Instant::now() < deadline, "the attempt's child outlived it");
            thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir_all(&dir).unwrap();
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
        while let Some(frame) = arsonist_boot::read_frame(&mut bytes).unwrap() {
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
        let (locked, is_locked) = std::sync::mpsc::channel();
        let guard = thread::spawn(move || {
            let _held = held.lock().unwrap();
            locked.send(()).unwrap();
            thread::sleep(DRAIN_WINDOW + Duration::from_millis(500));
        });
        is_locked.recv().unwrap();
        let start = Instant::now();
        finish(&sink, 0);
        let took = start.elapsed();
        assert!(took >= DRAIN_WINDOW && took < DRAIN_WINDOW * 2, "{took:?}");
        guard.join().unwrap();
    }
}
