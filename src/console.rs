//! Guest output on its way to a journal: a VM's console from Firecracker,
//! and a stack unit's standard output and error.
//!
//! journald reads a line that starts with `<N>` as one logged at priority
//! N, and broadcasts emergencies to every terminal on the host. The guest
//! is not trusted to choose, so every line it writes is passed on whole,
//! after a prefix of the host's own, and never interleaved with another
//! writer's partial line. journald also splits lines at NUL and at
//! `LineMax`, so those split here first.

use std::io::{self, Read, Write};
use std::thread::{self, JoinHandle};

/// Well below journald's default `LineMax` of 48 KiB.
const MAX_LINE: usize = 16 << 10;
/// journald's info level, as systemd gives a service's output by default.
pub(crate) const JOURNAL_PREFIX: &[u8] = b"<6>";

/// The prefix for each line: none outside the journal, as on a terminal.
pub fn line_prefix() -> &'static [u8] {
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        JOURNAL_PREFIX
    } else {
        b""
    }
}

/// Splits one stream into whole lines, each with the prefix.
// [spec:ars:req:stack.logs]
// [spec:ars:req:runtime.slots.console-priority]
pub struct Lines {
    prefix: &'static [u8],
    partial: Vec<u8>,
}

impl Lines {
    pub fn new(prefix: &'static [u8]) -> Lines {
        Lines {
            prefix,
            partial: vec![],
        }
    }

    /// Appends the lines `data` completes to `out`; the rest of a line waits
    /// for more.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) {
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
    pub fn finish(&mut self, out: &mut Vec<u8>) {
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
pub fn write_lines(to: &mut dyn Write, buf: &mut Vec<u8>) {
    if !buf.is_empty() {
        let _ = to.write_all(buf).and_then(|()| to.flush());
        buf.clear();
    }
}

pub type Sink = Box<dyn Write + Send>;

pub fn stdout_sink() -> Sink {
    Box::new(io::stdout())
}

pub fn stderr_sink() -> Sink {
    Box::new(io::stderr())
}

/// Copies one of Firecracker's streams, which carry the VM's console.
// [spec:ars:req:stack.logs]
// [spec:ars:req:runtime.slots.console-priority]
pub fn copy_console(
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

/// How much of Firecracker's standard error a failed run quotes.
const TAIL: usize = 4 << 10;

/// Keeps the last [`TAIL`] bytes of Firecracker's standard error, which
/// has the jailer's errors and Firecracker's own, for an error to quote
/// once the stream ends. They come as one line: the error may reach a
/// journal, which would read a `<N>` starting any line as its priority.
pub fn tail(mut from: impl Read + Send + 'static) -> JoinHandle<String> {
    thread::spawn(move || {
        let mut tail = vec![];
        let mut chunk = vec![0u8; 8192];
        loop {
            match from.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    tail.extend_from_slice(&chunk[..n]);
                    tail.drain(..tail.len().saturating_sub(TAIL));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&tail)
            .replace(|c: char| c.is_control() && c != '\n', " ")
            .split('\n')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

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
    // [spec:ars:req:runtime.slots.console-priority/test]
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

    #[test]
    fn tails_keep_the_last_bytes_on_one_line() {
        let (reader, mut writer) = io::pipe().unwrap();
        let copier = tail(reader);
        writer.write_all(&[b'x'; 3 * TAIL]).unwrap();
        writer
            .write_all(b"\n<0>Jailer error: no cgroup\r\n\0\x1b[1mbold\n")
            .unwrap();
        drop(writer);
        let text = copier.join().unwrap();
        assert!(text.len() <= TAIL, "{}", text.len());
        assert!(text.starts_with("xxx"));
        assert!(
            text.ends_with("x; <0>Jailer error: no cgroup; [1mbold"),
            "{text}"
        );
        assert!(!text.contains(char::is_control), "{text}");
    }
}
