//! Hyper-V socket (`AF_HYPERV`) GUID addressing and WinSock2 transport.
//!
//! Hyper-V sockets provide a boot-private byte stream between the Windows host
//! and guest partitions without any virtual NIC, mirroring Firecracker vsock.

use anyhow::{Result, ensure};

use crate::{hcs_schema::hv_socket_service_id, parse_guid_bytes, validate_uuid};

/// Well-known VM GUID targeting the parent host partition from inside a guest.
pub const HV_GUID_PARENT: &str = "a42e7cda-d03f-480c-9cc2-a4de20abb878";
pub const HV_GUID_WILDCARD: &str = "00000000-0000-0000-0000-000000000000";

/// Derive the binary `GUID` for numeric `AF_HYPERV` port `port` using
/// Microsoft's standard `HV_GUID_VSOCK_TEMPLATE`.
// [spec:ars:req:arrowslit.guest.protocol]
pub fn hv_service_guid_bytes(port: u32) -> Result<[u8; 16]> {
    ensure!(port > 0, "AF_HYPERV port must be nonzero");
    parse_guid_bytes(&hv_socket_service_id(port))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HvAddr {
    pub vm_id: String,
    pub port: u32,
}

impl HvAddr {
    pub fn new(vm_id: impl Into<String>, port: u32) -> Result<Self> {
        let vm_id = vm_id.into();
        validate_uuid(&vm_id)?;
        ensure!(port > 0, "AF_HYPERV port must be nonzero");
        Ok(Self { vm_id, port })
    }
}

#[cfg(windows)]
mod win {
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::sync::{Arc, Once};

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Networking::WinSock::{
        FIONBIO, INVALID_SOCKET, SD_BOTH, SD_SEND, SOCK_STREAM, SOCKET, SOCKET_ERROR, WSADATA,
        WSAGetLastError, WSAStartup, accept, bind, closesocket, connect, ioctlsocket, listen, recv,
        send, shutdown, socket,
    };

    use super::{HvAddr, hv_service_guid_bytes};
    use crate::parse_guid_bytes;

    const AF_HYPERV: i32 = 34;
    const HV_PROTOCOL_RAW: i32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrHv {
        family: u16,
        reserved: u16,
        vm_id: [u8; 16],
        service_id: [u8; 16],
    }

    static WSA_INIT: Once = Once::new();

    fn ensure_winsock() {
        WSA_INIT.call_once(|| {
            let mut data: WSADATA = unsafe { zeroed() };
            // SAFETY: WSAStartup initializes WinSock 2.2 once per process.
            let _ = unsafe { WSAStartup(0x0202, &mut data) };
        });
    }

    fn make_sockaddr(addr: &HvAddr) -> Result<SockAddrHv> {
        Ok(SockAddrHv {
            family: AF_HYPERV as u16,
            reserved: 0,
            vm_id: parse_guid_bytes(&addr.vm_id)?,
            service_id: hv_service_guid_bytes(addr.port)?,
        })
    }

    struct OwnedSocket(SOCKET);

    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an exclusively owned WinSock handle closed on last reference drop.
            unsafe {
                closesocket(self.0);
            }
        }
    }

    /// Connected `AF_HYPERV` stream socket safe to clone for duplex read/write threads.
    #[derive(Clone)]
    pub struct HvStream {
        inner: Arc<OwnedSocket>,
    }

    impl HvStream {
        pub fn connect(addr: &HvAddr) -> Result<Self> {
            ensure_winsock();
            let sa = make_sockaddr(addr)?;
            // SAFETY: creates an AF_HYPERV stream socket.
            let sock = unsafe { socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) };
            if sock == INVALID_SOCKET {
                bail!("AF_HYPERV socket() failed: WSA error {}", unsafe {
                    WSAGetLastError()
                });
            }
            // SAFETY: `sa` matches `SOCKADDR_HV` layout and size.
            let rc = unsafe {
                connect(
                    sock,
                    (&sa as *const SockAddrHv).cast(),
                    size_of::<SockAddrHv>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!(
                    "AF_HYPERV connect({}, port {}) failed: WSA error {err}",
                    addr.vm_id,
                    addr.port
                );
            }
            Ok(Self {
                inner: Arc::new(OwnedSocket(sock)),
            })
        }

        pub fn shutdown_write(&self) {
            unsafe {
                shutdown(self.inner.0, SD_SEND);
            }
        }

        pub fn shutdown_both(&self) {
            unsafe {
                shutdown(self.inner.0, SD_BOTH);
            }
        }
    }

    impl Read for HvStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is valid for `len` bytes.
            let n = unsafe { recv(self.inner.0, buf.as_mut_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(n as usize)
        }
    }

    impl Write for HvStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is valid for `len` bytes.
            let n = unsafe { send(self.inner.0, buf.as_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(n as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Listening `AF_HYPERV` socket bound to one VM GUID (or wildcard) and port.
    pub struct HvListener {
        inner: OwnedSocket,
    }

    impl HvListener {
        pub fn bind(addr: &HvAddr) -> Result<Self> {
            ensure_winsock();
            let sa = make_sockaddr(addr)?;
            // SAFETY: creates an AF_HYPERV listening socket.
            let sock = unsafe { socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) };
            if sock == INVALID_SOCKET {
                bail!("AF_HYPERV socket() failed: WSA error {}", unsafe {
                    WSAGetLastError()
                });
            }
            let rc = unsafe {
                bind(
                    sock,
                    (&sa as *const SockAddrHv).cast(),
                    size_of::<SockAddrHv>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!("AF_HYPERV bind(port {}) failed: WSA error {err}", addr.port);
            }
            let rc = unsafe { listen(sock, 16) };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!(
                    "AF_HYPERV listen(port {}) failed: WSA error {err}",
                    addr.port
                );
            }
            Ok(Self {
                inner: OwnedSocket(sock),
            })
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> Result<()> {
            let mut mode: u32 = u32::from(nonblocking);
            let rc = unsafe { ioctlsocket(self.inner.0, FIONBIO, &mut mode) };
            if rc == SOCKET_ERROR {
                bail!("ioctlsocket(FIONBIO) failed: WSA error {}", unsafe {
                    WSAGetLastError()
                });
            }
            Ok(())
        }

        pub fn accept(&self) -> Result<HvStream> {
            let client =
                unsafe { accept(self.inner.0, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client == INVALID_SOCKET {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
                    .context("AF_HYPERV accept");
            }
            Ok(HvStream {
                inner: Arc::new(OwnedSocket(client)),
            })
        }
    }
}

#[cfg(windows)]
pub use win::{HvListener, HvStream};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hv_service_guid_encodes_mixed_endian_bytes() {
        let bytes = hv_service_guid_bytes(1022).unwrap();
        assert_eq!(&bytes[0..4], &[0xfe, 0x03, 0x00, 0x00]);
        assert_eq!(&bytes[4..6], &[0xcb, 0xfa]);
        assert_eq!(&bytes[6..8], &[0xe6, 0x11]);
        assert_eq!(
            &bytes[8..16],
            &[0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]
        );
        assert!(hv_service_guid_bytes(0).is_err());
        assert!(HvAddr::new(HV_GUID_PARENT, 1021).is_ok());
        assert!(HvAddr::new("bad", 1021).is_err());
    }

    #[test]
    fn hv_addr_validates_ports_and_known_guids() {
        let ctrl = HvAddr::new(HV_GUID_WILDCARD, 1022).unwrap();
        assert_eq!(ctrl.vm_id, HV_GUID_WILDCARD);
        assert_eq!(ctrl.port, 1022);
        assert!(HvAddr::new(HV_GUID_PARENT, 0).is_err());
        let bridge = hv_service_guid_bytes(1024).unwrap();
        assert_eq!(&bridge[0..4], &[0x00, 0x04, 0x00, 0x00]);
        let ssh = hv_service_guid_bytes(1021).unwrap();
        assert_eq!(&ssh[0..4], &[0xfd, 0x03, 0x00, 0x00]);
    }
}
