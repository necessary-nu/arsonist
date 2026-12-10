//! The guest's output on its way to the unit's journal: the process's
//! standard output and error from the vsock stdio channel, and the VM's
//! console from Firecracker.
//!
//! journald reads a line that starts with `<N>` as one logged at priority
//! N, and broadcasts emergencies to every terminal on the host. The guest
//! is not trusted to choose, so every line it writes is passed on whole,
//! after a prefix of the supervisor's own, and never interleaved with
//! another writer's partial line. journald also splits lines at NUL and
//! at `LineMax`, so those split here first.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread::{self, JoinHandle};

use crate::sandbox::io::{StdioFrame, read_frame};

use super::ready::accept_until;

/// Well below journald's default `LineMax` of 48 KiB.
const MAX_LINE: usize = 16 << 10;
/// journald's info level, as systemd gives a service's output by default.
const JOURNAL_PREFIX: &[u8] = b"<6>";

/// The prefix for each line: none outside the journal, as on a terminal.
pub(super) fn line_prefix() -> &'static [u8] {
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        JOURNAL_PREFIX
    } else {
        b""
    }
}

/// Splits one stream into whole lines, each with the prefix.
// [spec:ars:req:stack.logs]
pub(super) struct Lines {
    prefix: &'static [u8],
    partial: Vec<u8>,
}

impl Lines {
    pub(super) fn new(prefix: &'static [u8]) -> Lines {
        Lines {
            prefix,
            partial: vec![],
        }
    }

    /// Appends the lines `data` completes to `out`; the rest of a line waits
    /// for more.
    pub(super) fn push(&mut self, data: &[u8], out: &mut Vec<u8>) {
        for &byte in data {
            if byte == b'\n' || byte == 0 {
                self.emit(out);
            } else {
                self.partial.push(byte);
                if self.partial.len() >= MAX_LINE {
                    self.emit(out);
                }
            }
        }
    }

    /// The stream ended: a last line without a newline gets one.
    pub(super) fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.partial.is_empty() {
            self.emit(out);
        }
    }

    fn emit(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.prefix);
        out.append(&mut self.partial);
        out.push(b'\n');
    }
}

/// Writes whole lines at once, so that lines from other threads writing
/// to the same descriptor fall between them.
fn write_lines(to: &mut dyn Write, buf: &mut Vec<u8>) {
    if !buf.is_empty() {
        let _ = to.write_all(buf).and_then(|()| to.flush());
        buf.clear();
    }
}

pub(super) type Sink = Box<dyn Write + Send>;

pub(super) fn stdout_sink() -> Sink {
    Box::new(io::stdout())
}

pub(super) fn stderr_sink() -> Sink {
    Box::new(io::stderr())
}

/// The host's end of the boot-private stdio channel: the process's
/// standard output and error, each in order, until the exit status it
/// returns. The guest's standard input is empty, so nothing goes back.
// [spec:ars:req:stack.logs]
pub(super) fn relay_stdio(
    listener: UnixListener,
    done: Arc<AtomicBool>,
    prefix: &'static [u8],
    mut out: Sink,
    mut err: Sink,
) -> JoinHandle<Option<i32>> {
    thread::spawn(move || {
        let mut stream = accept_until(&listener, &done)?;
        drop(listener);
        let (mut out_lines, mut err_lines) = (Lines::new(prefix), Lines::new(prefix));
        let mut buf = vec![];
        let code = loop {
            match read_frame(&mut stream) {
                Ok(Some(StdioFrame::Stdout(data))) => {
                    out_lines.push(&data, &mut buf);
                    write_lines(&mut out, &mut buf);
                }
                Ok(Some(StdioFrame::Stderr(data))) => {
                    err_lines.push(&data, &mut buf);
                    write_lines(&mut err, &mut buf);
                }
                Ok(Some(StdioFrame::Exit(code))) => break Some(code),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break None,
            }
        };
        out_lines.finish(&mut buf);
        write_lines(&mut out, &mut buf);
        err_lines.finish(&mut buf);
        write_lines(&mut err, &mut buf);
        code
    })
}

/// Copies one of Firecracker's streams, which carry the VM's console.
// [spec:ars:req:stack.logs]
pub(super) fn copy_console(
    mut from: impl Read + Send + 'static,
    prefix: &'static [u8],
    mut to: Sink,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut lines = Lines::new(prefix);
        let mut chunk = vec![0u8; 8192];
        let mut buf = vec![];
        loop {
            match from.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => lines.push(&chunk[..n], &mut buf),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            write_lines(&mut to, &mut buf);
        }
        lines.finish(&mut buf);
        write_lines(&mut to, &mut buf);
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;
    use crate::sandbox::io::write_frame;
    use crate::stack::testing::temp_dir;

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    fn tag(chunks: &[&[u8]]) -> String {
        let mut lines = Lines::new(JOURNAL_PREFIX);
        let mut out = vec![];
        for chunk in chunks {
            lines.push(chunk, &mut out);
        }
        lines.finish(&mut out);
        String::from_utf8(out).unwrap()
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn guests_cannot_choose_a_journal_priority() {
        assert_eq!(tag(&[b"one\ntw", b"o\n"]), "<6>one\n<6>two\n");
        assert_eq!(tag(&[b"<0>panic\n"]), "<6><0>panic\n");
        assert_eq!(tag(&[b"ok\0<0>panic"]), "<6>ok\n<6><0>panic\n");
        assert_eq!(tag(&[b"\n"]), "<6>\n");
        assert_eq!(tag(&[b"no newline"]), "<6>no newline\n");
        let long = format!("{}<0>panic\n", "x".repeat(MAX_LINE));
        let tagged = tag(&[long.as_bytes()]);
        let lines: Vec<&str> = tagged.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|l| l.starts_with("<6>")), "{}", lines[1]);
        let mut bare = Lines::new(b"");
        let mut out = vec![];
        bare.push(b"plain\n", &mut out);
        assert_eq!(out, b"plain\n");
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn stdio_frames_reach_each_stream_in_order() {
        let dir = temp_dir("stdio-relay");
        let path = dir.join("v.sock_1023");
        let listener = UnixListener::bind(&path).unwrap();
        let (out, err) = (Shared::default(), Shared::default());
        let done = Arc::new(AtomicBool::new(false));
        let relay = relay_stdio(
            listener,
            done.clone(),
            JOURNAL_PREFIX,
            Box::new(out.clone()),
            Box::new(err.clone()),
        );
        let mut guest = UnixStream::connect(&path).unwrap();
        let frames = [
            StdioFrame::Stdout(b"listening on ".to_vec()),
            StdioFrame::Stderr(b"warn: <0>slow\n".to_vec()),
            StdioFrame::Stdout(b":4500\nsecond\n".to_vec()),
            StdioFrame::Stdin(b"ignored".to_vec()),
            StdioFrame::Stderr(b"cut".to_vec()),
            StdioFrame::Exit(143),
            StdioFrame::Stdout(b"after the status\n".to_vec()),
        ];
        for frame in &frames {
            write_frame(&mut guest, frame).unwrap();
        }
        assert_eq!(relay.join().unwrap(), Some(143));
        assert_eq!(out.text(), "<6>listening on :4500\n<6>second\n");
        assert_eq!(err.text(), "<6>warn: <0>slow\n<6>cut\n");

        // The VM went away without reporting, or never connected.
        let listener = UnixListener::bind(dir.join("cut")).unwrap();
        let relay = relay_stdio(listener, done.clone(), b"", stdout_sink(), stderr_sink());
        let guest = UnixStream::connect(dir.join("cut")).unwrap();
        drop(guest);
        assert_eq!(relay.join().unwrap(), None);
        let listener = UnixListener::bind(dir.join("never")).unwrap();
        let relay = relay_stdio(listener, done.clone(), b"", stdout_sink(), stderr_sink());
        std::thread::sleep(Duration::from_millis(100));
        done.store(true, Ordering::Release);
        assert_eq!(relay.join().unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:stack.logs/test]
    #[test]
    fn console_lines_are_tagged_too() {
        let out = Shared::default();
        let (reader, mut writer) = io::pipe().unwrap();
        let copier = copy_console(reader, JOURNAL_PREFIX, Box::new(out.clone()));
        writer
            .write_all(b"[    0.1] Linux\n<0>spoof\npartial")
            .unwrap();
        drop(writer);
        copier.join().unwrap();
        assert_eq!(out.text(), "<6>[    0.1] Linux\n<6><0>spoof\n<6>partial\n");
    }
}
