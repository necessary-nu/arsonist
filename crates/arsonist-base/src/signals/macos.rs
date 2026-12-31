use std::{
    cell::Cell,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::sys::signal::{SigSet, Signal};

pub struct Signals {
    queue: OwnedFd,
    pending: Cell<Option<(Signal, u64)>>,
}

impl Signals {
    /// Call before starting other threads so they inherit the blocked mask.
    pub fn block(signals: &[Signal]) -> Result<Self> {
        // SAFETY: kqueue returns either a new descriptor or -1.
        let descriptor = unsafe { libc::kqueue() };
        ensure!(
            descriptor >= 0,
            "creating signal queue: {}",
            io::Error::last_os_error()
        );
        // SAFETY: The successful kqueue call transferred a unique descriptor.
        let queue = unsafe { OwnedFd::from_raw_fd(descriptor) };
        // SAFETY: The descriptor is owned and remains open during fcntl.
        ensure!(
            unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "setting signal queue close-on-exec: {}",
            io::Error::last_os_error()
        );
        let mut set = SigSet::empty();
        let changes: Vec<_> = signals
            .iter()
            .map(|&signal| {
                set.add(signal);
                libc::kevent {
                    ident: signal as usize,
                    filter: libc::EVFILT_SIGNAL,
                    flags: libc::EV_ADD | libc::EV_CLEAR,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                }
            })
            .collect();
        set.thread_block().context("blocking signals")?;
        // SAFETY: The contiguous changes array is valid for its declared count; no events are read.
        ensure!(
            unsafe {
                libc::kevent(
                    descriptor,
                    changes.as_ptr(),
                    changes.len().try_into()?,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            } == 0,
            "registering signals: {}",
            io::Error::last_os_error()
        );
        Ok(Self {
            queue,
            pending: Cell::new(None),
        })
    }

    pub fn wait(&self, timeout: Option<Duration>) -> Result<Option<Signal>> {
        if let Some((signal, remaining)) = self.pending.take() {
            if remaining > 1 {
                self.pending.set(Some((signal, remaining - 1)));
            }
            return Ok(Some(signal));
        }
        let deadline = timeout.map(|duration| Instant::now() + duration);
        loop {
            let remaining = deadline.map(|end| end.saturating_duration_since(Instant::now()));
            let time = remaining.map(|duration| libc::timespec {
                tv_sec: duration.as_secs().min(i64::MAX as u64) as libc::time_t,
                tv_nsec: duration.subsec_nanos().into(),
            });
            // SAFETY: All-zero storage is valid for kevent's C scalar/pointer fields.
            let mut event: libc::kevent = unsafe { std::mem::zeroed() };
            // SAFETY: The queue is open, event is writable, and timeout remains live during the call.
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &mut event,
                    1,
                    time.as_ref().map_or(std::ptr::null(), |value| value),
                )
            };
            if count == 0 {
                return Ok(None);
            }
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).context("waiting for signals");
            }
            let error = event.data;
            ensure!(
                event.flags & libc::EV_ERROR == 0,
                "signal queue error: {error}"
            );
            let signal = Signal::try_from(event.ident as i32)?;
            let count = u64::try_from(event.data).context("negative signal count")?;
            // EVFILT_SIGNAL coalesces occurrences; dropping its count could lose a forced stop.
            if count > 1 {
                self.pending.set(Some((signal, count - 1)));
            }
            return Ok(Some(signal));
        }
    }
}

#[cfg(test)]
mod tests {
    use nix::{sys::signal::SigHandler, unistd::Pid};

    use super::*;

    /// Ignored, since the test runner's other threads do not block it and
    /// it would end the process: the queue counts it all the same.
    fn raise_ignored(signal: Signal) {
        // SAFETY: ignoring a signal installs no handler.
        unsafe { nix::sys::signal::signal(signal, SigHandler::SigIgn) }.unwrap();
        nix::sys::signal::kill(Pid::this(), signal).unwrap();
    }

    #[test]
    fn repeated_signals_are_each_delivered() {
        let signals = Signals::block(&[Signal::SIGUSR2]).unwrap();
        for _ in 0..3 {
            raise_ignored(Signal::SIGUSR2);
        }
        let short = Some(Duration::from_millis(50));
        for _ in 0..3 {
            assert_eq!(signals.wait(short).unwrap(), Some(Signal::SIGUSR2));
        }
        assert_eq!(signals.wait(short).unwrap(), None);
    }

    #[test]
    fn waits_end_at_their_timeout() {
        let signals = Signals::block(&[Signal::SIGUSR1]).unwrap();
        let started = Instant::now();
        let timeout = Duration::from_millis(30);
        assert_eq!(signals.wait(Some(timeout)).unwrap(), None);
        assert!(started.elapsed() >= timeout);
    }
}
