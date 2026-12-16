//! systemd's readiness notification: one datagram to `$NOTIFY_SOCKET`,
//! which names a socket path, or an abstract socket when it starts with
//! `@`.

use std::ffi::OsStr;
use std::io::IoSlice;
use std::os::fd::{AsFd, AsRawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

pub(in crate::stack) const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

/// Tells systemd the service is ready. False when nothing listens, as
/// when the supervisor runs outside a `Type=notify` service.
// [spec:ars:req:stack.ready]
pub(super) fn notify_ready() -> Result<bool> {
    notify(
        std::env::var_os(NOTIFY_SOCKET).as_deref(),
        b"READY=1\nSTATUS=ready\n",
    )
}

// [spec:ars:req:stack.ready]
pub(in crate::stack) fn notify(socket: Option<&OsStr>, message: &[u8]) -> Result<bool> {
    let Some(socket) = socket.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    let addr = notify_addr(socket)?;
    let sender = UnixDatagram::unbound().context("making a datagram socket")?;
    sender
        .send_to_addr(message, &addr)
        .with_context(|| format!("notifying systemd at {}", socket.display()))?;
    Ok(true)
}

/// Waits until systemd has handled every notification sent before it, as
/// sd_notify_barrier(3) does: the write end of a pipe goes with BARRIER=1,
/// and systemd closes it when it gets there. False when nothing listens.
/// A sender that exits right after notifying, as `stack publish reload`
/// does, would otherwise race systemd's handling of its exit.
// [spec:ars:req:stack.network.tls.reload]
pub(in crate::stack) fn barrier(socket: Option<&OsStr>, timeout: Duration) -> Result<bool> {
    let Some(socket) = socket.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    let sender = UnixDatagram::unbound().context("making a datagram socket")?;
    sender
        .connect_addr(&notify_addr(socket)?)
        .with_context(|| format!("reaching systemd at {}", socket.display()))?;
    let (reader, writer) = std::io::pipe()?;
    let fds = [writer.as_raw_fd()];
    sendmsg::<()>(
        sender.as_raw_fd(),
        &[IoSlice::new(b"BARRIER=1")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .with_context(|| format!("notifying systemd at {}", socket.display()))?;
    drop(writer);
    let wait = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX);
    let mut hangup = [PollFd::new(reader.as_fd(), PollFlags::empty())];
    let ready = poll(&mut hangup, wait).context("waiting for systemd")?;
    ensure!(
        ready > 0,
        "systemd did not take the notification within {timeout:?}"
    );
    Ok(true)
}

fn notify_addr(socket: &OsStr) -> Result<SocketAddr> {
    let bytes = socket.as_bytes();
    let addr = match bytes.first() {
        Some(b'@') => SocketAddr::from_abstract_name(&bytes[1..]),
        Some(b'/') => SocketAddr::from_pathname(Path::new(socket)),
        _ => bail!(
            "{NOTIFY_SOCKET} {} is neither an absolute path nor an abstract socket",
            socket.display()
        ),
    };
    addr.with_context(|| format!("{NOTIFY_SOCKET} {}", socket.display()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::stack::testing::temp_dir;

    fn received(socket: &UnixDatagram) -> String {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 256];
        let n = socket.recv(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn readiness_reaches_path_and_abstract_sockets() {
        let dir = temp_dir("notify");
        let path = dir.join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        assert!(notify(Some(path.as_os_str()), b"READY=1\n").unwrap());
        assert_eq!(received(&listener), "READY=1\n");

        let name = format!("arsonist-notify-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixDatagram::bind_addr(&addr).unwrap();
        let socket = format!("@{name}");
        assert!(notify(Some(OsStr::new(&socket)), b"READY=1\n").unwrap());
        assert_eq!(received(&listener), "READY=1\n");

        assert!(!notify(None, b"READY=1\n").unwrap(), "not under systemd");
        assert!(!notify(Some(OsStr::new("")), b"READY=1\n").unwrap());
        let relative = format!(
            "{}",
            notify(Some(OsStr::new("run/notify")), b"x").unwrap_err()
        );
        assert!(relative.contains("neither an absolute path"), "{relative}");
        assert!(notify(Some(dir.join("missing").as_os_str()), b"x").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A stand-in for systemd that takes one notification, holds the
    /// descriptors it carries for `hold`, then closes them.
    fn systemd(socket: UnixDatagram, hold: Duration) -> std::thread::JoinHandle<(String, usize)> {
        use std::io::IoSliceMut;
        use std::os::fd::{FromRawFd, OwnedFd, RawFd};

        use nix::sys::socket::{ControlMessageOwned, recvmsg};
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let mut space = nix::cmsg_space!([RawFd; 1]);
            let mut iov = [IoSliceMut::new(&mut buf)];
            let msg = recvmsg::<()>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut space),
                MsgFlags::empty(),
            )
            .unwrap();
            let fds: Vec<OwnedFd> = msg
                .cmsgs()
                .unwrap()
                .flat_map(|c| match c {
                    ControlMessageOwned::ScmRights(fds) => fds,
                    _ => vec![],
                })
                // SAFETY: SCM_RIGHTS gave this process these descriptors.
                .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
                .collect();
            let len = msg.bytes;
            std::thread::sleep(hold);
            (String::from_utf8_lossy(&buf[..len]).into_owned(), fds.len())
        })
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_barrier_waits_until_systemd_closes_it() -> Result<()> {
        struct Barriers {
            taken: String,
            waited: Duration,
            seen: (String, usize),
            busy: String,
            outside: String,
        }
        fn outcome(barred: Result<bool>) -> String {
            barred.map_or_else(|e| format!("{e:#}"), |b| b.to_string())
        }
        fn bar() -> Barriers {
            let dir = temp_dir("barrier");
            let path = dir.join("notify");
            let quick = UnixDatagram::bind(&path).expect("a socket");
            let handler = systemd(quick, Duration::from_millis(300));
            let started = std::time::Instant::now();
            let taken = outcome(barrier(Some(path.as_os_str()), Duration::from_secs(5)));
            let waited = started.elapsed();
            let seen = handler.join().expect("systemd's stand-in");
            let busy = dir.join("busy");
            let slow = UnixDatagram::bind(&busy).expect("a socket");
            let handler = systemd(slow, Duration::from_secs(2));
            let busy = outcome(barrier(Some(busy.as_os_str()), Duration::from_millis(200)));
            handler.join().expect("systemd's stand-in");
            Barriers {
                taken,
                waited,
                seen,
                busy,
                outside: outcome(barrier(None, Duration::from_secs(1))),
            }
        }
        fn check(
            Barriers {
                taken,
                waited,
                seen,
                busy,
                outside,
            }: Barriers,
        ) -> Result<()> {
            ensure!(taken == "true", "{taken}");
            ensure!(
                waited >= Duration::from_millis(250),
                "returned before systemd: {waited:?}"
            );
            ensure!(seen == ("BARRIER=1".to_string(), 1), "{seen:?}");
            ensure!(busy.contains("did not take the notification"), "{busy}");
            ensure!(outside == "false", "not under systemd: {outside}");
            Ok(())
        }
        check(bar())
    }
}
