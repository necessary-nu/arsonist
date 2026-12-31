//! The host's end of a stack unit's boot-private stdio channel, on its way
//! to the unit's journal through [`arsonist_vm::console`].
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread::{self, JoinHandle};

use arsonist_vm::console::{Lines, write_lines};
pub(super) use arsonist_vm::console::{Sink, copy_console, line_prefix, stderr_sink, stdout_sink};
use arsonist_vm::io::{StdioFrame, read_frame};

use super::ready::accept_until;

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

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use arsonist_vm::console::JOURNAL_PREFIX;
    use arsonist_vm::io::write_frame;

    use super::*;
    use crate::testing::temp_dir;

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
}
