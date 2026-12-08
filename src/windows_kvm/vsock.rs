//! Linux host `AF_VSOCK` transport and deterministic per-slot guest CID
//! assignment matching `windows::protocol` ports (`1021`..`1024 + i`).

use anyhow::{Context, Result};

pub use crate::windows::protocol::{BRIDGE_PORT_BASE, CONTROL_PORT, SSH_AGENT_PORT, STDIO_PORT};

/// Map a 0-based Arsonist slot index to a unique `vhost-vsock-pci` guest CID
/// (`0`, `1`, `2` are reserved for hypervisor, local loopback, and host).
// [spec:ars:req:windows-kvm.lifecycle]
pub fn slot_vsock_cid(slot_index: u32) -> Result<u32> {
    3u32.checked_add(slot_index).context("vsock CID overflow")
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail, ensure};

    /// Connected Linux `AF_VSOCK` stream safe to clone for duplex read/write threads.
    #[derive(Clone)]
    pub struct VsockStream {
        fd: Arc<OwnedFd>,
    }

    impl VsockStream {
        /// Connect to a guest listening on `(cid, port)`, retrying until `timeout`
        /// while the Windows guest boots and starts `arsonist windows-guest`.
        // [spec:ars:req:windows-kvm.lifecycle]
        pub fn connect_retry(cid: u32, port: u32, timeout: Duration) -> Result<Self> {
            ensure!(cid >= 3, "guest vsock cid must be >= 3, got {cid}");
            ensure!(port > 0, "vsock port must be nonzero");
            let deadline = Instant::now() + timeout;
            loop {
                match Self::connect_once(cid, port) {
                    Ok(stream) => return Ok(stream),
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("connecting AF_VSOCK cid {cid} port {port}"));
                    }
                }
            }
        }

        fn connect_once(cid: u32, port: u32) -> io::Result<Self> {
            // SAFETY: creates a Linux AF_VSOCK stream socket.
            let raw =
                unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid fd owned exclusively here.
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
            addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
            addr.svm_cid = cid;
            addr.svm_port = port;

            // SAFETY: `addr` matches `sockaddr_vm` size and layout.
            let rc = unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_vm).cast(),
                    size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: Arc::new(owned),
            })
        }

        pub fn shutdown_write(&self) {
            // SAFETY: `self.fd` is a valid open socket descriptor.
            unsafe {
                libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR);
            }
        }

        pub fn shutdown_both(&self) {
            // SAFETY: `self.fd` is a valid open socket descriptor.
            unsafe {
                libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
    }

    impl Read for VsockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: `buf` is valid writable memory of `buf.len()` bytes.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    impl Write for VsockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // SAFETY: `buf` is valid readable memory of `buf.len()` bytes.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Host-side `AF_VSOCK` listener accepting guest-initiated connections
    /// (stdio port `1023`, SSH agent port `1022`, bridges `1024 + i`).
    pub struct VsockListener {
        fd: OwnedFd,
    }

    impl VsockListener {
        pub fn bind(port: u32) -> Result<Self> {
            ensure!(port > 0, "vsock listen port must be nonzero");
            let raw =
                unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw < 0 {
                bail!("AF_VSOCK socket() failed: {}", io::Error::last_os_error());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
            addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
            addr.svm_cid = libc::VMADDR_CID_ANY;
            addr.svm_port = port;

            let rc = unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_vm).cast(),
                    size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                bail!(
                    "AF_VSOCK bind(port {port}) failed: {}",
                    io::Error::last_os_error()
                );
            }
            let rc = unsafe { libc::listen(owned.as_raw_fd(), 16) };
            if rc != 0 {
                bail!(
                    "AF_VSOCK listen(port {port}) failed: {}",
                    io::Error::last_os_error()
                );
            }
            Ok(Self { fd: owned })
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> Result<()> {
            let flags = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_GETFL) };
            ensure!(flags >= 0, "fcntl(F_GETFL) failed");
            let new_flags = if nonblocking {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            };
            let rc = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_SETFL, new_flags) };
            ensure!(rc == 0, "fcntl(F_SETFL) failed");
            Ok(())
        }

        /// Accept one connection and return `(stream, peer_cid)`.
        pub fn accept(&self) -> io::Result<(VsockStream, u32)> {
            let mut peer: libc::sockaddr_vm = unsafe { zeroed() };
            let mut len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            let client = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    (&mut peer as *mut libc::sockaddr_vm).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if client < 0 {
                return Err(io::Error::last_os_error());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(client) };
            Ok((
                VsockStream {
                    fd: Arc::new(owned),
                },
                peer.svm_cid,
            ))
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{VsockListener, VsockStream};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_vsock_cids_avoid_reserved_values() {
        assert_eq!(slot_vsock_cid(0).unwrap(), 3);
        assert_eq!(slot_vsock_cid(1).unwrap(), 4);
        assert!(slot_vsock_cid(u32::MAX).is_err());
    }
}
