//! A failure in init before the process starts. For a boot with stdio, a
//! sandbox run or a stack unit, it reaches the host as the process's own
//! standard error and exit status, as a shell would report a command it
//! could not run.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use nix::sys::socket::{setsockopt, sockopt};

use super::find_on_path;
use arsonist_boot::{StdioFrame, write_frame};

use crate::{error, warn};

/// The longest a failure report waits, closing the stdio channel, for
/// Firecracker to take what init wrote.
const REPORT_LINGER_SECS: i32 = 2;

/// What a failure does, which the boot's config decides once init has
/// read it.
pub(super) struct OnFailure {
    pub(super) delay: Duration,
    /// The stdio channel, until the process's relay takes it.
    pub(super) stdio: Option<File>,
    pub(super) power_off: bool,
}

impl OnFailure {
    pub(super) fn new(delay: Duration) -> OnFailure {
        OnFailure {
            delay,
            stdio: None,
            power_off: false,
        }
    }

    /// A failure with the stdio channel still here came before the process
    /// started, so init reports it as the process's exit.
    // [spec:ars:req:sandbox.run.unreported-exit]
    pub(super) fn fail(&mut self, why: &str, status: i32) {
        error!("{why}; resetting in {}s", self.delay.as_secs());
        if let Some(stdio) = self.stdio.take() {
            report_unstarted(stdio, why, status);
        }
        std::thread::sleep(self.delay);
    }
}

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

/// The exit status init reports for a failure: any failure but starting
/// the process itself is 1.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(super) fn unstarted_status(e: &anyhow::Error) -> i32 {
    e.downcast_ref::<NotStarted>().map_or(1, |n| n.status)
}

/// Writes `why` as the process's standard error and `status` as its exit.
/// The reset that follows could otherwise overtake the frames on their way
/// out of the VM, so the channel closes lingering, which waits until
/// Firecracker has taken them.
// [spec:ars:req:sandbox.run.unreported-exit]
fn report_unstarted(mut stdio: File, why: &str, status: i32) {
    let message = format!("arsonist init: {why}\n").into_bytes();
    let reported = write_frame(&mut stdio, &StdioFrame::Stderr(message))
        .and_then(|()| write_frame(&mut stdio, &StdioFrame::Exit(status)));
    if let Err(e) = reported {
        warn!("could not report the failure to the host: {e:#}");
        return;
    }
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: REPORT_LINGER_SECS,
    };
    if let Err(e) = setsockopt(&stdio, sockopt::Linger, &linger) {
        warn!("the failure report may not reach the host: {e}");
    }
}

/// Where `program` is, or that it is not there as a shell would say.
// [spec:ars:req:sandbox.run.unreported-exit]
pub(super) fn program_to_run(
    program: &str,
    env: &HashMap<String, String>,
) -> Result<PathBuf, NotStarted> {
    find_on_path(program, env).ok_or_else(|| NotStarted {
        status: 127,
        why: format!("{program} is not on the image's PATH"),
    })
}

/// Starts `cmd`, or says why not as a shell would. A missing working
/// directory fails the spawn as a missing program does, so it is checked
/// first.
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use super::*;
    use arsonist_boot::read_frame;

    fn not_started<T>(result: Result<T, NotStarted>) -> (i32, String) {
        let Err(e) = result else { panic!("it started") };
        (e.status, e.why)
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn start_failures_take_a_shells_status() {
        let dir = std::env::temp_dir().join(format!("arsonist-guest-start-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let put = |name: &str, data: &str, mode: u32| {
            fs::write(dir.join(name), data).unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        };
        put("run", "#!/bin/sh\nexit 0\n", 0o755);
        put("data", "", 0o644);
        let env = HashMap::from([("PATH".to_string(), dir.display().to_string())]);
        assert_eq!(program_to_run("run", &env).unwrap(), dir.join("run"));
        assert_eq!(
            not_started(program_to_run("nope", &env)),
            (127, "nope is not on the image's PATH".into())
        );
        let (status, why) = not_started(start(&mut Command::new(dir.join("gone"))));
        assert_eq!(status, 127, "{why}");
        let (status, why) = not_started(start(&mut Command::new(dir.join("data"))));
        assert_eq!(status, 126, "{why}");
        let nowhere = dir.join("nowhere");
        let (status, why) = not_started(start(Command::new(dir.join("run")).current_dir(&nowhere)));
        assert_eq!(status, 126);
        assert!(
            why.ends_with(&format!("no directory {}", nowhere.display())),
            "{why}"
        );
        let mut child = start(Command::new(dir.join("run")).current_dir(&dir)).unwrap();
        assert!(child.wait().unwrap().success());

        let unstarted = anyhow::Error::new(NotStarted {
            status: 127,
            why: "nope".into(),
        });
        assert_eq!(
            unstarted_status(&unstarted.context("starting the job")),
            127
        );
        assert_eq!(unstarted_status(&anyhow::anyhow!("mounting erofs")), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn early_failures_report_as_the_process_exit() {
        let (host, guest) = UnixStream::pair().unwrap();
        let mut on_failure = OnFailure::new(Duration::ZERO);
        on_failure.stdio = Some(File::from(OwnedFd::from(guest)));
        let began = Instant::now();
        on_failure.fail("nope is not on the image's PATH", 127);
        assert!(began.elapsed() < Duration::from_secs(1));
        assert!(on_failure.stdio.is_none());
        let mut frames = vec![];
        let mut from_guest = &host;
        while let Some(frame) = read_frame(&mut from_guest).unwrap() {
            frames.push(frame);
        }
        assert_eq!(
            frames,
            [
                StdioFrame::Stderr(b"arsonist init: nope is not on the image's PATH\n".to_vec()),
                StdioFrame::Exit(127),
            ]
        );
    }
}
