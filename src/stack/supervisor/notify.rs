//! systemd's readiness notification: one datagram to `$NOTIFY_SOCKET`,
//! which names a socket path, or an abstract socket when it starts with
//! `@`.

use std::ffi::OsStr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;

use anyhow::{Context, Result, bail};

pub(super) const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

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
pub(super) fn notify(socket: Option<&OsStr>, message: &[u8]) -> Result<bool> {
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
}
