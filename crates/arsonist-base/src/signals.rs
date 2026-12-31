//! Signals and host control events to wait for, with a timeout, for the
//! single-threaded slot loop on the host.

#[cfg(unix)]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;

#[cfg(target_os = "linux")]
use anyhow::Context;
#[cfg(unix)]
use anyhow::Result;
#[cfg(target_os = "linux")]
use nix::errno::Errno;
#[cfg(target_os = "linux")]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(unix)]
use nix::sys::signal::{SigSet, Signal};
#[cfg(target_os = "linux")]
use nix::sys::signalfd::{SfdFlags, SignalFd};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::Signals;

/// Platform-neutral host supervision event delivered to the slot loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlEvent {
    Stop,
    ChildExit,
}

#[cfg(unix)]
impl ControlEvent {
    pub fn from_signal(signal: Signal) -> Option<Self> {
        match signal {
            Signal::SIGTERM | Signal::SIGINT => Some(Self::Stop),
            Signal::SIGCHLD => Some(Self::ChildExit),
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
pub struct Signals {
    fd: SignalFd,
}

#[cfg(target_os = "linux")]
impl Signals {
    /// Block `signals` for this thread and the threads it starts, so they
    /// arrive here. Start children through [`unblocked`], or they inherit
    /// the mask too.
    pub fn block(signals: &[Signal]) -> Result<Signals> {
        let mut set = SigSet::empty();
        for &s in signals {
            set.add(s);
        }
        set.thread_block().context("blocking signals")?;
        let fd = SignalFd::with_flags(&set, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .context("creating a signalfd")?;
        Ok(Signals { fd })
    }

    fn take(&self) -> Result<Option<Signal>> {
        match self.fd.read_signal() {
            Ok(Some(info)) => Ok(Signal::try_from(info.ssi_signo as i32).ok()),
            Ok(None) => Ok(None),
            Err(e) => Err(e).context("reading the signalfd"),
        }
    }

    /// The next signal, or None once `timeout` passes. No timeout waits for
    /// as long as it takes.
    pub fn wait(&self, timeout: Option<Duration>) -> Result<Option<Signal>> {
        if let Some(s) = self.take()? {
            return Ok(Some(s));
        }
        let timeout = match timeout {
            None => PollTimeout::NONE,
            Some(d) => PollTimeout::try_from(d).unwrap_or(PollTimeout::MAX),
        };
        let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, timeout) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(e).context("waiting for signals"),
        }
        self.take()
    }
}

#[cfg(unix)]
impl Signals {
    pub fn listen(watch_children: bool) -> Result<Self> {
        if watch_children {
            Self::block(&[Signal::SIGTERM, Signal::SIGINT, Signal::SIGCHLD])
        } else {
            Self::block(&[Signal::SIGTERM, Signal::SIGINT])
        }
    }

    pub fn wait_control(&self, timeout: Option<Duration>) -> Result<Option<ControlEvent>> {
        Ok(self.wait(timeout)?.and_then(ControlEvent::from_signal))
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError},
    };
    use std::time::Duration;

    use anyhow::{Result, bail};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    use super::ControlEvent;

    static STOP_LISTENERS: OnceLock<Mutex<Vec<Sender<ControlEvent>>>> = OnceLock::new();
    static HANDLER_REGISTERED: OnceLock<()> = OnceLock::new();
    /// Whether a stop came, which a listener that starts listening later
    /// still hears: a service's stop can come before its command listens.
    static STOPPED: AtomicBool = AtomicBool::new(false);

    fn listeners() -> &'static Mutex<Vec<Sender<ControlEvent>>> {
        STOP_LISTENERS.get_or_init(|| Mutex::new(Vec::new()))
    }

    /// Broadcast a host stop event (from Console Ctrl handler or SCM stop).
    pub fn notify_stop() {
        let mut guard = listeners().lock().unwrap_or_else(|e| e.into_inner());
        STOPPED.store(true, Ordering::Release);
        guard.retain(|tx| tx.send(ControlEvent::Stop).is_ok());
    }

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
                notify_stop();
                1
            }
            _ => 0,
        }
    }

    fn ensure_handler() -> Result<()> {
        if HANDLER_REGISTERED.get().is_some() {
            return Ok(());
        }
        // SAFETY: `console_ctrl_handler` matches the Win32 `PHANDLER_ROUTINE`
        // ABI and only accesses synchronized global state.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
        if ok == 0 {
            bail!(
                "SetConsoleCtrlHandler failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let _ = HANDLER_REGISTERED.set(());
        Ok(())
    }

    pub struct Signals {
        rx: Receiver<ControlEvent>,
    }

    impl Signals {
        pub fn listen(_watch_children: bool) -> Result<Self> {
            ensure_handler()?;
            let (tx, rx) = mpsc::channel();
            let mut guard = listeners().lock().unwrap_or_else(|e| e.into_inner());
            if STOPPED.load(Ordering::Acquire) {
                let _ = tx.send(ControlEvent::Stop);
            }
            guard.push(tx);
            Ok(Self { rx })
        }

        pub fn wait_control(&self, timeout: Option<Duration>) -> Result<Option<ControlEvent>> {
            match timeout {
                None => Ok(self.rx.recv().ok()),
                Some(d) if d.is_zero() => match self.rx.try_recv() {
                    Ok(ev) => Ok(Some(ev)),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => Ok(None),
                },
                Some(d) => match self.rx.recv_timeout(d) {
                    Ok(ev) => Ok(Some(ev)),
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => Ok(None),
                },
            }
        }
    }
}

#[cfg(windows)]
pub use windows_impl::{Signals, notify_stop};

/// A child inherits its parent's signal mask on Unix, and std's `Command`
/// leaves it as it is, so a child started after [`Signals::block`] would never
/// see those signals: an agent would ignore the SIGTERM that lets it finish.
#[cfg(unix)]
pub fn unblocked(cmd: &mut Command) -> &mut Command {
    // SAFETY: sigprocmask is async-signal-safe, so fine between fork and exec.
    unsafe { cmd.pre_exec(|| SigSet::empty().thread_set_mask().map_err(io::Error::from)) }
}

#[cfg(windows)]
pub fn unblocked(cmd: &mut Command) -> &mut Command {
    cmd
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn blocked_in_child(cmd: &mut Command) -> String {
        let out = cmd
            .args(["-E", "^SigBlk", "/proc/self/status"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    #[test]
    fn children_start_with_nothing_blocked() {
        let _signals = Signals::block(&[Signal::SIGUSR2]).unwrap();
        assert_ne!(
            blocked_in_child(&mut Command::new("grep")),
            "SigBlk:\t0000000000000000",
            "std's Command now resets the mask itself; unblocked() can go"
        );
        assert_eq!(
            blocked_in_child(unblocked(&mut Command::new("grep"))),
            "SigBlk:\t0000000000000000"
        );
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    #[test]
    fn stops_and_child_exits_are_told_apart() {
        for signal in [Signal::SIGTERM, Signal::SIGINT] {
            assert_eq!(ControlEvent::from_signal(signal), Some(ControlEvent::Stop));
        }
        let child = ControlEvent::from_signal(Signal::SIGCHLD);
        assert_eq!(child, Some(ControlEvent::ChildExit));
        assert_eq!(ControlEvent::from_signal(Signal::SIGUSR1), None);
    }

    #[test]
    fn nothing_to_control_is_none_at_the_timeout() {
        let signals = Signals::listen(false).unwrap();
        let waited = signals.wait_control(Some(Duration::from_millis(20)));
        assert_eq!(waited.unwrap(), None);
    }

    fn ended_by_term(child: &mut Command) -> bool {
        crate::log::before_forking();
        let mut child = child.arg("60").spawn().unwrap();
        let pid = nix::unistd::Pid::from_raw(child.id() as i32);
        nix::sys::signal::kill(pid, Signal::SIGTERM).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let ended = child.try_wait().unwrap();
        if ended.is_none() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        ended.is_some_and(|status| status.signal() == Some(Signal::SIGTERM as i32))
    }

    #[test]
    fn unblocked_children_end_at_a_blocked_signal() {
        let _signals = Signals::block(&[Signal::SIGTERM]).unwrap();
        assert!(ended_by_term(unblocked(&mut Command::new("sleep"))));
        assert!(
            !ended_by_term(&mut Command::new("sleep")),
            "std's Command now resets the mask itself; unblocked() can go"
        );
    }
}
