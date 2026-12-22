//! When a service is ready: once its VM runs, once the host can connect to
//! its `ready.tcp` port, or once init reports that its `ready.command`
//! exited zero. A job never reports readiness: systemd waits for its exit.
//! The check of a service that a balanced name lists goes on after that,
//! each attempt's result with it.

use std::io::Read;
use std::net::{SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::protocol::{FAILED_MESSAGE, READY_MESSAGE};
use crate::stack::{Ready, ReadyCheck, UnitKind};

/// The wait for a service without `ready` to start, as for one with it.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Check {
    Started,
    Tcp(u16),
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadyEvent {
    None,
    Ready,
    NotReady,
}

// [spec:ars:req:stack.ready]
#[derive(Debug)]
pub(super) struct Readiness {
    /// None for a job.
    check: Option<Check>,
    deadline: Instant,
    running: bool,
    reported: bool,
    decided: bool,
}

impl Readiness {
    // [spec:ars:req:stack.ready]
    pub(super) fn new(kind: UnitKind, ready: Option<&Ready>, booted: Instant) -> Readiness {
        let check = match (kind, ready.map(|r| (r.check(), r))) {
            (UnitKind::Job, _) => None,
            (UnitKind::Service, None) => Some(Check::Started),
            (UnitKind::Service, Some((ReadyCheck::Tcp(port), _))) => Some(Check::Tcp(port)),
            (UnitKind::Service, Some((ReadyCheck::Command(_), _))) => Some(Check::Command),
        };
        let timeout = ready.map_or(DEFAULT_TIMEOUT, |r| Duration::from_secs(r.timeout_secs));
        Readiness {
            check,
            deadline: booted + timeout,
            running: false,
            reported: false,
            decided: false,
        }
    }

    pub(super) fn check(&self) -> Option<Check> {
        self.check
    }

    pub(super) fn vm_running(&mut self) {
        self.running = true;
    }

    /// The TCP probe connected, or init reported the command's success.
    pub(super) fn reported(&mut self) {
        self.reported = true;
    }

    /// Ready or not ready, each at most once.
    // [spec:ars:req:stack.ready]
    pub(super) fn poll(&mut self, now: Instant) -> ReadyEvent {
        let Some(check) = self.check.filter(|_| !self.decided) else {
            return ReadyEvent::None;
        };
        let ready = match check {
            Check::Started => self.running,
            Check::Tcp(_) | Check::Command => self.reported,
        };
        if ready {
            self.decided = true;
            ReadyEvent::Ready
        } else if now >= self.deadline {
            self.decided = true;
            ReadyEvent::NotReady
        } else {
            ReadyEvent::None
        }
    }
}

/// Accepts one connection, giving up once `done` is set.
pub(super) fn accept_until(listener: &UnixListener, done: &AtomicBool) -> Option<UnixStream> {
    listener.set_nonblocking(true).ok()?;
    while !done.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok()?;
                return Some(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(_) => return None,
        }
    }
    None
}

/// Whether the attempt that init reports on the connection passed, if it
/// carries such a report. The guest is not trusted to write anything else,
/// or anything at all.
// [spec:ars:req:stack.ready]
// [spec:ars:req:network.balanced.live]
fn carried_report(mut stream: UnixStream) -> Option<bool> {
    stream.set_read_timeout(Some(CONNECT_TIMEOUT)).ok()?;
    let longest = READY_MESSAGE.len().max(FAILED_MESSAGE.len());
    let mut got = Vec::with_capacity(longest + 1);
    let mut limited = (&mut stream).take(longest as u64 + 1);
    limited.read_to_end(&mut got).ok()?;
    match got.as_slice() {
        READY_MESSAGE => Some(true),
        FAILED_MESSAGE => Some(false),
        _ => None,
    }
}

/// Listens on the jail's ready port for init's reports, sending on
/// `results` whether each attempt passed, until the first that did, or
/// with `keep_checking` until `done`.
// [spec:ars:req:stack.ready]
// [spec:ars:req:network.balanced.live]
pub(super) fn listen_for_reports(
    listener: UnixListener,
    keep_checking: bool,
    done: Arc<AtomicBool>,
    results: Sender<bool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while let Some(stream) = accept_until(&listener, &done) {
            let Some(passed) = carried_report(stream) else {
                continue;
            };
            let _ = results.send(passed);
            if passed && !keep_checking {
                return;
            }
        }
    })
}

/// Connects to the guest's port every `interval` until it accepts, or
/// with `keep_checking` until `done`, sending on `results` whether each
/// attempt was accepted. The host reaches a unit's guest address directly:
/// the stack firewall lets the replies back in as an established
/// connection.
// [spec:ars:req:stack.ready]
// [spec:ars:req:network.balanced.live]
pub(super) fn probe_tcp(
    guest: SocketAddrV4,
    interval: Duration,
    keep_checking: bool,
    done: Arc<AtomicBool>,
    results: Sender<bool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            let started = Instant::now();
            let accepted =
                TcpStream::connect_timeout(&SocketAddr::V4(guest), CONNECT_TIMEOUT).is_ok();
            let _ = results.send(accepted);
            if accepted && !keep_checking {
                return;
            }
            while !done.load(Ordering::Acquire) && started.elapsed() < interval {
                thread::sleep(POLL);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::mpsc;

    use anyhow::{Result, ensure};

    use super::*;
    use crate::stack::testing::temp_dir;

    fn ready(tcp: Option<u16>, command: bool, timeout_secs: u64) -> Ready {
        Ready {
            tcp,
            command: command.then(|| vec!["true".into()]),
            interval_secs: 2,
            timeout_secs,
            attempt_secs: None,
        }
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn services_become_ready_by_their_check() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);

        let mut started = Readiness::new(UnitKind::Service, None, t0);
        assert_eq!(started.check(), Some(Check::Started));
        started.reported();
        assert_eq!(
            started.poll(secs(1)),
            ReadyEvent::None,
            "only running counts"
        );
        started.vm_running();
        assert_eq!(started.poll(secs(1)), ReadyEvent::Ready);
        assert_eq!(started.poll(secs(2)), ReadyEvent::None, "notified once");

        let tcp = ready(Some(4500), false, 10);
        let mut by_tcp = Readiness::new(UnitKind::Service, Some(&tcp), t0);
        assert_eq!(by_tcp.check(), Some(Check::Tcp(4500)));
        by_tcp.vm_running();
        assert_eq!(by_tcp.poll(secs(9)), ReadyEvent::None);
        by_tcp.reported();
        assert_eq!(by_tcp.poll(secs(9)), ReadyEvent::Ready);

        let command = ready(None, true, 10);
        let by_command = Readiness::new(UnitKind::Service, Some(&command), t0);
        assert_eq!(by_command.check(), Some(Check::Command));
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn readiness_times_out_and_jobs_never_report() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let tcp = ready(Some(80), false, 10);
        let mut slow = Readiness::new(UnitKind::Service, Some(&tcp), t0);
        slow.vm_running();
        assert_eq!(slow.poll(secs(9)), ReadyEvent::None);
        assert_eq!(slow.poll(secs(10)), ReadyEvent::NotReady);
        slow.reported();
        assert_eq!(slow.poll(secs(11)), ReadyEvent::None, "decided already");

        let mut never = Readiness::new(UnitKind::Service, None, t0);
        assert_eq!(never.poll(secs(299)), ReadyEvent::None);
        assert_eq!(never.poll(secs(300)), ReadyEvent::NotReady, "300 s default");

        let mut job = Readiness::new(UnitKind::Job, None, t0);
        assert_eq!(job.check(), None);
        job.vm_running();
        job.reported();
        assert_eq!(job.poll(secs(1)), ReadyEvent::None);
        assert_eq!(job.poll(secs(1_000)), ReadyEvent::None);
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn only_inits_report_makes_a_command_ready() {
        let dir = temp_dir("ready-port");
        let path = dir.join("v.sock_1021");
        let listener = UnixListener::bind(&path).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread = listen_for_reports(listener, false, done.clone(), tx);
        for wrong in [&b""[..], b"ready", b"ready\nmore", b"READY=1\n"] {
            UnixStream::connect(&path)
                .unwrap()
                .write_all(wrong)
                .unwrap();
        }
        thread::sleep(Duration::from_millis(300));
        assert!(rx.try_recv().is_err());
        UnixStream::connect(&path)
            .unwrap()
            .write_all(READY_MESSAGE)
            .unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
        thread.join().unwrap();

        let quiet = UnixListener::bind(dir.join("quiet")).unwrap();
        let (tx, _rx) = mpsc::channel();
        let thread = listen_for_reports(quiet, false, done.clone(), tx);
        done.store(true, Ordering::Release);
        thread.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:network.balanced.live/test]
    #[test]
    fn kept_checks_go_on_after_ready() -> Result<()> {
        struct Results {
            command: Vec<bool>,
            port: Vec<bool>,
        }
        fn run() -> Results {
            let run = || -> Result<Results> {
                let dir = temp_dir("kept-checks");
                let done = Arc::new(AtomicBool::new(false));
                let wait = Duration::from_secs(5);

                let path = dir.join("v.sock_1021");
                let (tx, reports) = mpsc::channel();
                let listener = UnixListener::bind(&path)?;
                let listen = listen_for_reports(listener, true, done.clone(), tx);
                for message in [READY_MESSAGE, FAILED_MESSAGE, b"failed", READY_MESSAGE] {
                    UnixStream::connect(&path)?.write_all(message)?;
                }
                let command = (0..3).map(|_| reports.recv_timeout(wait));
                let command = command.collect::<Result<_, _>>()?;

                let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                let guest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, service.local_addr()?.port());
                let (tx, attempts) = mpsc::channel();
                let interval = Duration::from_millis(50);
                let probe = probe_tcp(guest, interval, true, done.clone(), tx);
                let mut port = vec![attempts.recv_timeout(wait)?, attempts.recv_timeout(wait)?];
                drop(service);
                while attempts.recv_timeout(wait)? {}
                port.push(false);
                let _again = TcpListener::bind(guest)?;
                while !attempts.recv_timeout(wait)? {}
                port.push(true);

                done.store(true, Ordering::Release);
                let joined = listen.join().is_ok() && probe.join().is_ok();
                ensure!(joined, "a check panicked");
                Ok(Results { command, port })
            };
            run().expect("the set-up")
        }
        fn check(Results { command, port }: Results) -> Result<()> {
            ensure!(command == [true, false, true], "{command:?}");
            ensure!(port == [true, true, false, true], "{port:?}");
            Ok(())
        }
        check(run())
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn the_tcp_probe_waits_for_a_listener() {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let guest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let done = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let interval = Duration::from_millis(100);
        let thread = probe_tcp(guest, interval, false, done.clone(), tx);
        thread::sleep(Duration::from_millis(250));
        assert!(rx.try_iter().all(|passed| !passed), "nothing listens yet");
        let _listener = TcpListener::bind(guest).unwrap();
        while !rx.recv_timeout(Duration::from_secs(5)).unwrap() {}
        thread.join().unwrap();
    }
}
