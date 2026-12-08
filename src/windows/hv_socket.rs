//! Hyper-V socket (`AF_HYPERV`) GUID addressing and WinSock2 transport.
//!
//! Hyper-V sockets provide a boot-private byte stream between the Windows host
//! and guest partitions without any virtual NIC, mirroring Firecracker vsock.

use anyhow::{Result, ensure};

/// Wildcard VM GUID used by a host listener or guest connector targeting its parent.
pub const HV_GUID_PARENT: &str = "a42e7cda-d03f-480c-9cc2-a4de20abb878";
pub const HV_GUID_WILDCARD: &str = "00000000-0000-0000-0000-000000000000";

/// Convert a canonical UUID string into Windows binary `GUID` layout
/// (little-endian `Data1`, `Data2`, `Data3`; big-endian `Data4`).
pub fn parse_guid_bytes(uuid: &str) -> Result<[u8; 16]> {
    arrowslit::validate_uuid(uuid)?;
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    let d1 = u32::from_str_radix(&hex[0..8], 16)?;
    let d2 = u16::from_str_radix(&hex[8..12], 16)?;
    let d3 = u16::from_str_radix(&hex[12..16], 16)?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16)?;
    }
    Ok(out)
}

/// Derive the binary `GUID` for numeric `AF_HYPERV` port `port` using
/// Microsoft's standard `HV_GUID_VSOCK_TEMPLATE`.
// [spec:ars:req:arrowslit.guest.protocol]
pub fn hv_service_guid_bytes(port: u32) -> Result<[u8; 16]> {
    ensure!(port > 0, "AF_HYPERV port must be nonzero");
    parse_guid_bytes(&arrowslit::hcs_schema::hv_socket_service_id(port))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HvAddr {
    pub vm_id: String,
    pub port: u32,
}

impl HvAddr {
    pub fn new(vm_id: impl Into<String>, port: u32) -> Result<Self> {
        let vm_id = vm_id.into();
        arrowslit::validate_uuid(&vm_id)?;
        ensure!(port > 0, "AF_HYPERV port must be nonzero");
        Ok(Self { vm_id, port })
    }
}

#[cfg(windows)]
mod win {
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::sync::Once;

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Networking::WinSock::{
        INVALID_SOCKET, SD_BOTH, SD_SEND, SOCK_STREAM, SOCKET, SOCKET_ERROR, WSADATA,
        WSAGetLastError, WSAStartup, accept, bind, closesocket, connect, listen, recv, send,
        shutdown, socket,
    };

    use super::{HvAddr, hv_service_guid_bytes, parse_guid_bytes};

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

    /// Connected `AF_HYPERV` stream socket.
    pub struct HvStream {
        sock: SOCKET,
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
            Ok(Self { sock })
        }

        pub fn shutdown_write(&self) {
            unsafe {
                shutdown(self.sock, SD_SEND);
            }
        }

        pub fn shutdown_both(&self) {
            unsafe {
                shutdown(self.sock, SD_BOTH);
            }
        }
    }

    impl Read for HvStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is valid for `len` bytes.
            let n = unsafe { recv(self.sock, buf.as_mut_ptr(), len, 0) };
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
            let n = unsafe { send(self.sock, buf.as_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(n as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for HvStream {
        fn drop(&mut self) {
            unsafe {
                closesocket(self.sock);
            }
        }
    }

    /// Listening `AF_HYPERV` socket bound to one VM GUID (or wildcard) and port.
    pub struct HvListener {
        sock: SOCKET,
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
            Ok(Self { sock })
        }

        pub fn accept(&self) -> Result<HvStream> {
            let client = unsafe { accept(self.sock, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client == INVALID_SOCKET {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
                    .context("AF_HYPERV accept");
            }
            Ok(HvStream { sock: client })
        }
    }

    impl Drop for HvListener {
        fn drop(&mut self) {
            unsafe {
                closesocket(self.sock);
            }
        }
    }
}

#[cfg(windows)]
pub use win::{HvListener, HvStream};

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.guest.protocol/test]
    #[test]
    fn hv_service_guid_encodes_mixed_endian_bytes() {
        let bytes = hv_service_guid_bytes(1022).unwrap();
        // 1022 = 0x000003fe -> little-endian Data1 = [0xfe, 0x03, 0x00, 0x00]
        assert_eq!(&bytes[0..4], &[0xfe, 0x03, 0x00, 0x00]);
        // Data2 = 0xfacb -> little-endian [0xcb, 0xfa]
        assert_eq!(&bytes[4..6], &[0xcb, 0xfa]);
        // Data3 = 0x11e6 -> little-endian [0xe6, 0x11]
        assert_eq!(&bytes[6..8], &[0xe6, 0x11]);
        // Data4 = big-endian bd58-64006a7986d3
        assert_eq!(
            &bytes[8..16],
            &[0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]
        );
        assert!(hv_service_guid_bytes(0).is_err());
        assert!(HvAddr::new(HV_GUID_PARENT, 1021).is_ok());
        assert!(HvAddr::new("bad", 1021).is_err());
    }
}
