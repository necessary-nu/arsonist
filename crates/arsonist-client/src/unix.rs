//! Who is at the other end of a Unix socket.

use std::{io, os::fd::AsRawFd, os::unix::net::UnixStream};

use anyhow::{Result, ensure};

/// The effective UID of the process at the other end of `stream`.
// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.server-identity]
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `stream` is a valid Unix domain socket and `cred` has exact ucred size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        ensure!(
            rc == 0,
            "SO_PEERCRED failed: {}",
            io::Error::last_os_error()
        );
        Ok(cred.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        // SAFETY: `stream` is a valid Unix domain socket; getpeereid writes peer credentials.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        ensure!(rc == 0, "getpeereid failed: {}", io::Error::last_os_error());
        Ok(euid)
    }
}

/// Whether a client may send a request to a socket that `server` serves:
/// root, or `daemon_uid`, the account the daemon runs as.
// [spec:ars:req:sandbox.daemon.server-identity]
pub fn server_uid_trusted(server: u32, daemon_uid: u32) -> bool {
    server == 0 || server == daemon_uid
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[test]
    fn the_cli_trusts_root_and_the_daemons_account() {
        assert!(server_uid_trusted(0, 0));
        assert!(!server_uid_trusted(1000, 0));
        assert!(server_uid_trusted(0, 501));
        assert!(server_uid_trusted(501, 501));
        assert!(!server_uid_trusted(502, 501));
    }

    #[test]
    fn a_socket_pair_shows_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), unsafe { libc::geteuid() });
    }
}
