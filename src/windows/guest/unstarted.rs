//! A failure in the guest before the job's process starts. It reaches the
//! host as the process's own: the reason on its standard error when the job
//! has stdio, and the status a shell gives a command it could not run.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use anyhow::Result;

use super::{GuestHooks, write_shared_control};
use crate::sandbox::io::{StdioFrame, write_frame};
use crate::warn;
use crate::windows::protocol::ToHost;

/// Why the process did not start, with the status a shell gives it: 127
/// for a command not found, 126 for one that could not be started.
#[derive(Debug)]
pub(super) struct NotStarted {
    status: i32,
    why: String,
}

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for NotStarted {}

/// The exit status the guest reports for a failure: any failure but
/// starting the process itself is 1.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(super) fn unstarted_status(e: &anyhow::Error) -> i32 {
    e.downcast_ref::<NotStarted>().map_or(1, |n| n.status)
}

/// Starts `cmd`, or says why not as a shell would. A missing working
/// directory is checked first, so that it is named rather than left to
/// whatever error the spawn gives for it.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(super) fn start(cmd: &mut Command) -> Result<Child, NotStarted> {
    let program = Path::new(cmd.get_program()).display().to_string();
    if let Some(dir) = cmd.get_current_dir()
        && !dir.is_dir()
    {
        return Err(NotStarted {
            status: 126,
            why: format!("starting {program}: no directory {}", dir.display()),
        });
    }
    cmd.spawn().map_err(|e| NotStarted {
        status: if e.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        },
        why: format!("starting {program}: {e}"),
    })
}

/// Reports a failure before the process started as the process's exit: the
/// reason and status over stdio, which the host waits on whether or not the
/// process starts, then the status over the control stream. The stdio
/// frames go first, as a process's last output does.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(super) fn report_unstarted<W: Write>(
    hooks: &dyn GuestHooks,
    stdio: bool,
    control: &Arc<Mutex<W>>,
    why: &str,
    status: i32,
) -> Result<()> {
    if stdio {
        let reported = hooks.connect_stdio().and_then(|(_, mut to_host)| {
            let message = format!("arsonist windows-guest: {why}\n").into_bytes();
            write_frame(&mut to_host, &StdioFrame::Stderr(message))?;
            write_frame(&mut to_host, &StdioFrame::Exit(status))?;
            to_host.flush()?;
            Ok(())
        });
        if let Err(e) = reported {
            warn!("could not report the failure over stdio: {e:#}");
        }
    }
    write_shared_control(
        control,
        &ToHost::Exited {
            success: false,
            code: Some(status),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{TcpListener, TcpStream};

    use super::super::{DuplexStream, SessionOutcome, run_control_session_with_hooks};
    use super::*;
    use crate::sandbox::io::read_frame;
    use crate::windows::protocol::{Job, ToGuest};

    fn not_started<T>(result: Result<T, NotStarted>) -> (i32, String) {
        let Err(e) = result else { panic!("it started") };
        (e.status, e.why)
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn start_failures_take_a_shells_status() {
        let dir =
            std::env::temp_dir().join(format!("arsonist-wguest-start-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (status, why) = not_started(start(&mut Command::new(dir.join("gone.exe"))));
        assert_eq!(status, 127, "{why}");
        let (status, why) = not_started(start(&mut Command::new("arsonist-no-such-command")));
        assert_eq!(status, 127, "{why}");
        fs::write(dir.join("data.exe"), b"not a program").unwrap();
        let (status, why) = not_started(start(&mut Command::new(dir.join("data.exe"))));
        assert_eq!(status, 126, "{why}");
        let nowhere = dir.join("nowhere");
        let (status, why) = not_started(start(
            Command::new(std::env::current_exe().unwrap()).current_dir(&nowhere),
        ));
        assert_eq!(status, 126);
        assert!(
            why.ends_with(&format!("no directory {}", nowhere.display())),
            "{why}"
        );

        let unstarted = anyhow::Error::new(NotStarted {
            status: 127,
            why: "nope".into(),
        });
        assert_eq!(
            unstarted_status(&unstarted.context("starting the job")),
            127
        );
        assert_eq!(unstarted_status(&anyhow::anyhow!("mounting volumes")), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    struct Loopback(std::net::SocketAddr);

    impl GuestHooks for Loopback {
        fn connect_stdio(&self) -> Result<DuplexStream> {
            let s = TcpStream::connect(self.0)?;
            Ok((Box::new(s.try_clone()?), Box::new(s)))
        }
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn unstarted_jobs_report_over_stdio_then_control() {
        let stdio = TcpListener::bind("127.0.0.1:0").unwrap();
        let hooks = Loopback(stdio.local_addr().unwrap());
        let control = Arc::new(Mutex::new(Vec::<u8>::new()));
        report_unstarted(&hooks, true, &control, "nope is not a command", 127).unwrap();
        let (mut from_guest, _) = stdio.accept().unwrap();
        let mut frames = vec![];
        while let Some(frame) = read_frame(&mut from_guest).unwrap() {
            frames.push(frame);
        }
        assert_eq!(
            frames,
            [
                StdioFrame::Stderr(b"arsonist windows-guest: nope is not a command\n".to_vec()),
                StdioFrame::Exit(127),
            ]
        );
        let sent: ToHost =
            serde_json::from_slice(control.lock().unwrap().trim_ascii_end()).unwrap();
        assert_eq!(
            sent,
            ToHost::Exited {
                success: false,
                code: Some(127),
            }
        );

        // Without stdio only the control stream hears of it.
        let control = Arc::new(Mutex::new(Vec::<u8>::new()));
        report_unstarted(&hooks, false, &control, "mounting volumes", 1).unwrap();
        stdio.set_nonblocking(true).unwrap();
        assert!(stdio.accept().is_err());
        assert!(String::from_utf8_lossy(&control.lock().unwrap()).contains("\"code\":1"));
    }

    /// What the guest writes to the host, kept for the test to read.
    #[derive(Clone, Default)]
    struct Sent(Arc<Mutex<Vec<u8>>>);

    impl Write for Sent {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn jobs_that_cannot_start_end_with_their_status() {
        let stdio = TcpListener::bind("127.0.0.1:0").unwrap();
        let job = Job {
            env: vec![],
            command: vec!["arsonist-no-such-command".into()],
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: true,
            bridges: vec![],
            volumes: vec![],
            info: None,
            entropy_seed: None,
            utc_unix_secs: None,
        };
        let wire = format!(
            "{}\n",
            serde_json::to_string(&ToGuest::Job(Box::new(job))).unwrap()
        );
        let control = Sent::default();
        let dir = std::env::temp_dir();
        let outcome = run_control_session_with_hooks(
            io::Cursor::new(wire.into_bytes()),
            control.clone(),
            &dir,
            &dir.join("arsonist-unused-vm.json"),
            Arc::new(Loopback(stdio.local_addr().unwrap())),
        )
        .unwrap();
        assert_eq!(outcome, SessionOutcome::Completed { exit_code: 127 });
        let sent: ToHost =
            serde_json::from_slice(control.0.lock().unwrap().trim_ascii_end()).unwrap();
        assert_eq!(
            sent,
            ToHost::Exited {
                success: false,
                code: Some(127),
            }
        );
        let (mut from_guest, _) = stdio.accept().unwrap();
        let mut frames = vec![];
        while let Some(frame) = read_frame(&mut from_guest).unwrap() {
            frames.push(frame);
        }
        let [StdioFrame::Stderr(why), StdioFrame::Exit(127)] = frames.as_slice() else {
            panic!("{frames:?}");
        };
        let why = String::from_utf8_lossy(why);
        assert!(
            why.starts_with("arsonist windows-guest: starting arsonist-no-such-command: "),
            "{why}"
        );
    }
}
