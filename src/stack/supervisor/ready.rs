//! When a service is ready: once its VM runs, once the host can connect to
//! its `ready.tcp` port, or once init reports that its `ready.command`
//! exited zero. A job never reports readiness: systemd waits for its exit.

use std::io::Read;
use std::net::{SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::protocol::READY_MESSAGE;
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

/// Whether a connection on the ready port carries init's report. The guest
/// is not trusted to write anything else, or anything at all.
// [spec:ars:req:stack.ready]
fn carries_report(mut stream: UnixStream) -> bool {
    if stream.set_read_timeout(Some(CONNECT_TIMEOUT)).is_err() {
        return false;
    }
    let mut got = Vec::with_capacity(READY_MESSAGE.len() + 1);
    let mut limited = (&mut stream).take(READY_MESSAGE.len() as u64 + 1);
    limited.read_to_end(&mut got).is_ok() && got == READY_MESSAGE
}

/// Listens on the jail's ready port for init's report, sending on `ready`
/// once it arrives.
// [spec:ars:req:stack.ready]
pub(super) fn listen_for_report(
    listener: UnixListener,
    done: Arc<AtomicBool>,
    ready: Sender<()>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while let Some(stream) = accept_until(&listener, &done) {
            if carries_report(stream) {
                let _ = ready.send(());
                return;
            }
        }
    })
}

/// Connects to the guest's port every `interval` until it accepts. The
/// host reaches a unit's guest address directly: the stack firewall lets
/// the replies back in as an established connection.
// [spec:ars:req:stack.ready]
pub(super) fn probe_tcp(
    guest: SocketAddrV4,
    interval: Duration,
    done: Arc<AtomicBool>,
    ready: Sender<()>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            let started = Instant::now();
            if TcpStream::connect_timeout(&SocketAddr::V4(guest), CONNECT_TIMEOUT).is_ok() {
                let _ = ready.send(());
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
        let thread = listen_for_report(listener, done.clone(), tx);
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
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        thread.join().unwrap();

        let quiet = UnixListener::bind(dir.join("quiet")).unwrap();
        let (tx, _rx) = mpsc::channel();
        let thread = listen_for_report(quiet, done.clone(), tx);
        done.store(true, Ordering::Release);
        thread.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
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
        let thread = probe_tcp(guest, Duration::from_millis(100), done.clone(), tx);
        thread::sleep(Duration::from_millis(250));
        assert!(rx.try_recv().is_err(), "nothing listens yet");
        let _listener = TcpListener::bind(guest).unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        thread.join().unwrap();
    }
}
