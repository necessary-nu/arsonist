//! Reads with a deadline, over the daemon's Unix socket or named pipe; the
//! daemon bounds a request with them, and the client an answer.

use std::{
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};

/// Whether `path` names one named pipe on this machine, `\\.\pipe\<name>`.
// [spec:ars:req:arrowslit.sandbox.daemon]
pub fn validate_pipe_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    let suffix = raw
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| anyhow::anyhow!("named pipe {raw:?} must start with \\\\.\\pipe\\"))?;
    ensure!(
        !suffix.is_empty() && !suffix.contains('\\') && !suffix.contains('/'),
        "named pipe {raw:?} must name one pipe under \\\\.\\pipe\\"
    );
    Ok(())
}

pub trait ReadTimeout {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

#[cfg(unix)]
impl ReadTimeout for std::os::unix::net::UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        unless_shut(std::os::unix::net::UnixStream::set_read_timeout(
            self, timeout,
        ))
    }
}

/// `set`, a socket timeout, with a socket shut both ways taken as bounded.
/// macOS refuses every socket option with EINVAL from the moment the peer
/// closes, though what the peer wrote is still there to read; a read then
/// returns it and then the end, and a write fails at once, so there is no
/// wait left to bound.
#[cfg(unix)]
pub(crate) fn unless_shut(set: io::Result<()>) -> io::Result<()> {
    match set {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        set => set,
    }
}

#[cfg(windows)]
impl ReadTimeout for crate::pipe::OverlappedPipe {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        crate::pipe::OverlappedPipe::set_read_timeout(self, timeout);
        Ok(())
    }
}

/// Bytes in memory never keep a read waiting.
impl<T: AsRef<[u8]>> ReadTimeout for io::Cursor<T> {
    fn set_read_timeout(&mut self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// Reads that fail once a deadline passes. Each read waits only for what is
/// left of it, so a peer trickling one byte at a time cannot stretch it.
// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.pipe-identity]
pub struct Deadline<R> {
    inner: R,
    until: Option<Instant>,
    late: &'static str,
}

impl<R: ReadTimeout> Deadline<R> {
    /// Reads that fail with `late`, as `io::ErrorKind::TimedOut`, once
    /// `within` has passed.
    pub fn new(inner: R, within: Duration, late: &'static str) -> Self {
        Self {
            inner,
            until: Some(Instant::now() + within),
            late,
        }
    }

    /// Lift the deadline once what it bounds is in: a run's stdin or output
    /// may idle for as long as the run does.
    pub fn lift(&mut self) -> io::Result<()> {
        self.until = None;
        self.inner.set_read_timeout(None)
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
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

/// Whether `err` comes of a deadline passing.
pub fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn a_deadline_reads_what_a_closed_peer_wrote() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(b"answer").unwrap();
        drop(theirs);
        let mut answer = Deadline::new(ours, Duration::from_secs(5), "late");
        let mut read = Vec::new();
        answer.read_to_end(&mut read).unwrap();
        assert_eq!(read, b"answer");
        answer.lift().unwrap();
    }
}
