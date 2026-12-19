//! The guest's end of the stdio channel, shared by every guest agent: a
//! child's stdio relayed as [`StdioFrame`]s.

use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::stdio::{MAX_FRAME, StdioFrame, read_frame, write_frame};

/// The exit code a shell would report for `status`: 128 plus the signal
/// for a process a signal ended.
pub fn status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return 128 + signal;
    }
    1
}

/// Relay a guest child's stdin/stdout/stderr over framed stdio streams,
/// flushing stdout and stderr before writing `StdioFrame::Exit`.
// [spec:ars:req:sandbox.stdio+1]
pub fn relay_child_stdio<R, W>(
    child: &mut Child,
    mut from_host: R,
    to_host: W,
) -> io::Result<ExitStatus>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let mut child_stdin = child.stdin.take().ok_or_else(|| not_piped("stdin"))?;
    let child_stdout = child.stdout.take().ok_or_else(|| not_piped("stdout"))?;
    let child_stderr = child.stderr.take().ok_or_else(|| not_piped("stderr"))?;

    let stdin_thread = thread::spawn(move || {
        while let Ok(Some(frame)) = read_frame(&mut from_host) {
            match frame {
                StdioFrame::Stdin(bytes) => {
                    if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                        break;
                    }
                }
                StdioFrame::StdinEof => break,
                _ => {}
            }
        }
        drop(child_stdin);
    });

    let sink = Arc::new(Mutex::new(to_host));
    let stdout_thread = pump(child_stdout, sink.clone(), StdioFrame::Stdout);
    let stderr_thread = pump(child_stderr, sink.clone(), StdioFrame::Stderr);

    let status = child
        .wait()
        .map_err(|e| io::Error::new(e.kind(), format!("waiting for guest process: {e}")))?;
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    {
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        let _ = write_frame(&mut *guard, &StdioFrame::Exit(status_code(status)));
    }
    drop(stdin_thread);
    Ok(status)
}

/// Frame what `from` reads onto `sink` until it ends.
fn pump<R, W>(mut from: R, sink: Arc<Mutex<W>>, frame: fn(Vec<u8>) -> StdioFrame) -> JoinHandle<()>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
                    if write_frame(&mut *guard, &frame(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    })
}

fn not_piped(stream: &str) -> io::Error {
    io::Error::other(format!("child {stream} not piped"))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    use super::*;

    // [spec:ars:req:sandbox.stdio+1/test]
    #[test]
    fn relay_child_stdio_streams_eof_output_and_exit() {
        let (mut host_side, guest_side) = UnixStream::pair().unwrap();
        let guest_out = guest_side.try_clone().unwrap();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "input=$(cat); printf 'echo:%s' \"$input\"; printf 'warn' >&2; exit 7",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let pump = thread::spawn(move || relay_child_stdio(&mut child, guest_side, guest_out));

        write_frame(&mut host_side, &StdioFrame::Stdin(b"hello ".to_vec())).unwrap();
        write_frame(&mut host_side, &StdioFrame::Stdin(b"acp".to_vec())).unwrap();
        write_frame(&mut host_side, &StdioFrame::StdinEof).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        while let Some(frame) = read_frame(&mut host_side).unwrap() {
            match frame {
                StdioFrame::Stdout(b) => stdout.extend(b),
                StdioFrame::Stderr(b) => stderr.extend(b),
                StdioFrame::Exit(c) => {
                    exit_code = Some(c);
                    break;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let status = pump.join().unwrap().unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(exit_code, Some(7));
        assert_eq!(stdout, b"echo:hello acp");
        assert_eq!(stderr, b"warn");
    }

    #[test]
    fn signalled_processes_exit_as_a_shell_reports() {
        let killed = Command::new("/bin/sh")
            .args(["-c", "kill -9 $$"])
            .status()
            .unwrap();
        assert_eq!(status_code(killed), 128 + 9);
        let mut unpiped = Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .spawn()
            .unwrap();
        let err = relay_child_stdio(&mut unpiped, io::empty(), io::sink()).unwrap_err();
        assert_eq!(err.to_string(), "child stdin not piped");
        unpiped.wait().unwrap();
    }
}
