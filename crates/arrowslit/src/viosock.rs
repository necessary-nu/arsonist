//! VirtIO-Win `viosock` (`AF_VSOCK`) addressing, WinSock2 transport, and UTC
//! guest clock resynchronization for Windows guests running on Linux KVM.

use anyhow::{Result, ensure};

/// Wildcard vsock CID for binding a listening socket inside a guest.
pub const VMADDR_CID_ANY: u32 = u32::MAX;
/// Well-known vsock CID targeting the Linux KVM host from inside a guest.
pub const VMADDR_CID_HOST: u32 = 2;

/// Binary `SOCKADDR_VM` layout shared by Linux `AF_VSOCK` and Windows `viosock`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrVm {
    pub family: u16,
    pub reserved1: u16,
    pub port: u32,
    pub cid: u32,
    pub flags: u8,
    pub zero: [u8; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VioSockAddr {
    pub cid: u32,
    pub port: u32,
}

impl VioSockAddr {
    // [spec:ars:req:windows-kvm.guest.viosock]
    pub fn new(cid: u32, port: u32) -> Result<Self> {
        ensure!(port > 0, "viosock port must be nonzero");
        Ok(Self { cid, port })
    }

    pub fn to_sockaddr_vm(self, family: u16) -> SockAddrVm {
        SockAddrVm {
            family,
            reserved1: 0,
            port: self.port,
            cid: self.cid,
            flags: 0,
            zero: [0; 3],
        }
    }
}

/// UTC calendar fields matching Win32 `SYSTEMTIME` for post-snapshot clock resync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

/// Convert seconds since the Unix epoch (1970-01-01T00:00:00Z) to UTC calendar
/// fields using Howard Hinnant's civil-from-days algorithm.
// [spec:ars:req:windows-kvm.guest.viosock]
pub fn unix_secs_to_utc(unix_secs: u64) -> UtcDateTime {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = (rem / 3600) as u16;
    let minute = ((rem % 3600) / 60) as u16;
    let second = (rem % 60) as u16;

    // 1970-01-01 was Thursday (4, where Sunday = 0 matching Win32 SYSTEMTIME).
    let day_of_week = ((days + 4).rem_euclid(7)) as u16;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    if month <= 2 {
        year += 1;
    }

    UtcDateTime {
        year: year as u16,
        month,
        day_of_week,
        day,
        hour,
        minute,
        second,
    }
}

#[cfg(windows)]
mod win {
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::sync::{Arc, Once};

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Networking::WinSock::{
        INVALID_SOCKET, SD_BOTH, SD_SEND, SOCK_STREAM, SOCKET, SOCKET_ERROR, WSADATA,
        WSAGetLastError, WSAStartup, accept, bind, closesocket, connect, listen, recv, send,
        shutdown, socket,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::{SockAddrVm, VioSockAddr, unix_secs_to_utc};

    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetSystemTime(system_time: *const SystemTime) -> i32;
    }

    static WSA_INIT: Once = Once::new();

    fn ensure_winsock() {
        WSA_INIT.call_once(|| {
            let mut data: WSADATA = unsafe { zeroed() };
            // SAFETY: WSAStartup initializes WinSock 2.2 once per process.
            let _ = unsafe { WSAStartup(0x0202, &mut data) };
        });
    }

    /// Resolve the dynamic Winsock address family registered by `viosock.sys`
    /// via `viosocklib.dll::VioSockGetAF`.
    // [spec:ars:req:windows-kvm.guest.viosock]
    pub fn viosock_address_family() -> Result<i32> {
        let dll: Vec<u16> = "viosocklib.dll\0".encode_utf16().collect();
        // SAFETY: `dll` is a NUL-terminated UTF-16 module name.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            bail!("viosocklib.dll not found (virtio-win viosock driver not installed)");
        }
        // SAFETY: `VioSockGetAF` is exported by virtio-win's viosocklib.dll.
        let sym = unsafe { GetProcAddress(module, c"VioSockGetAF".as_ptr().cast()) }
            .context("VioSockGetAF export missing from viosocklib.dll")?;
        let get_af: unsafe extern "C" fn() -> u16 = unsafe { std::mem::transmute(sym) };
        let af = unsafe { get_af() };
        if af == 0 {
            bail!("viosock driver is not active (VioSockGetAF returned 0)");
        }
        Ok(i32::from(af))
    }

    /// Resynchronize the guest's Windows UTC system clock after a warm snapshot restore.
    // [spec:ars:req:windows-kvm.guest.viosock]
    pub fn set_system_time_utc(unix_secs: u64) -> Result<()> {
        let dt = unix_secs_to_utc(unix_secs);
        let st = SystemTime {
            year: dt.year,
            month: dt.month,
            day_of_week: dt.day_of_week,
            day: dt.day,
            hour: dt.hour,
            minute: dt.minute,
            second: dt.second,
            milliseconds: 0,
        };
        // SAFETY: `st` is a valid Win32 `SYSTEMTIME` struct.
        let ok = unsafe { SetSystemTime(&st) };
        if ok == 0 {
            bail!("SetSystemTime failed: {}", io::Error::last_os_error());
        }
        Ok(())
    }

    struct OwnedSocket(SOCKET);

    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            // SAFETY: exclusively owned WinSock handle closed on last drop.
            unsafe {
                closesocket(self.0);
            }
        }
    }

    #[derive(Clone)]
    pub struct VioSockStream {
        inner: Arc<OwnedSocket>,
    }

    impl VioSockStream {
        pub fn connect(addr: VioSockAddr) -> Result<Self> {
            ensure_winsock();
            let af = viosock_address_family()?;
            let sa = addr.to_sockaddr_vm(af as u16);
            // SAFETY: creates a viosock stream socket with the driver's registered AF.
            let sock = unsafe { socket(af, SOCK_STREAM, 0) };
            if sock == INVALID_SOCKET {
                bail!("viosock socket() failed: WSA error {}", unsafe {
                    WSAGetLastError()
                });
            }
            // SAFETY: `sa` matches `SOCKADDR_VM` layout and size.
            let rc = unsafe {
                connect(
                    sock,
                    (&sa as *const SockAddrVm).cast(),
                    size_of::<SockAddrVm>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!(
                    "viosock connect(cid {}, port {}) failed: WSA error {err}",
                    addr.cid,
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

    impl Read for VioSockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(i32::MAX as usize) as i32;
            let n = unsafe { recv(self.inner.0, buf.as_mut_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(n as usize)
        }
    }

    impl Write for VioSockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = buf.len().min(i32::MAX as usize) as i32;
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

    pub struct VioSockListener {
        inner: OwnedSocket,
    }

    impl VioSockListener {
        pub fn bind(addr: VioSockAddr) -> Result<Self> {
            ensure_winsock();
            let af = viosock_address_family()?;
            let sa = addr.to_sockaddr_vm(af as u16);
            let sock = unsafe { socket(af, SOCK_STREAM, 0) };
            if sock == INVALID_SOCKET {
                bail!("viosock socket() failed: WSA error {}", unsafe {
                    WSAGetLastError()
                });
            }
            let rc = unsafe {
                bind(
                    sock,
                    (&sa as *const SockAddrVm).cast(),
                    size_of::<SockAddrVm>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!("viosock bind(port {}) failed: WSA error {err}", addr.port);
            }
            let rc = unsafe { listen(sock, 16) };
            if rc == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError() };
                unsafe { closesocket(sock) };
                bail!("viosock listen(port {}) failed: WSA error {err}", addr.port);
            }
            Ok(Self {
                inner: OwnedSocket(sock),
            })
        }

        pub fn accept(&self) -> Result<VioSockStream> {
            let client =
                unsafe { accept(self.inner.0, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client == INVALID_SOCKET {
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
                    .context("viosock accept");
            }
            Ok(VioSockStream {
                inner: Arc::new(OwnedSocket(client)),
            })
        }
    }
}

#[cfg(windows)]
pub use win::{VioSockListener, VioSockStream, set_system_time_utc, viosock_address_family};

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:windows-kvm.guest.viosock/test]
    #[test]
    fn viosock_addr_and_utc_clock_conversion_validate() {
        assert!(VioSockAddr::new(VMADDR_CID_HOST, 0).is_err());
        let addr = VioSockAddr::new(VMADDR_CID_HOST, 1021).unwrap();
        let sa = addr.to_sockaddr_vm(40);
        assert_eq!(std::mem::size_of::<SockAddrVm>(), 16);
        assert_eq!(sa.family, 40);
        assert_eq!(sa.cid, VMADDR_CID_HOST);
        assert_eq!(sa.port, 1021);
        assert_eq!(sa.zero, [0; 3]);

        // 1970-01-01T00:00:00Z (Thursday = 4)
        assert_eq!(
            unix_secs_to_utc(0),
            UtcDateTime {
                year: 1970,
                month: 1,
                day_of_week: 4,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
            }
        );
        // 2024-02-29T12:34:56Z (leap day, Thursday = 4)
        assert_eq!(
            unix_secs_to_utc(1_709_210_096),
            UtcDateTime {
                year: 2024,
                month: 2,
                day_of_week: 4,
                day: 29,
                hour: 12,
                minute: 34,
                second: 56,
            }
        );
        // 2026-12-08T19:45:00Z (Tuesday = 2)
        assert_eq!(
            unix_secs_to_utc(1_796_759_100),
            UtcDateTime {
                year: 2026,
                month: 12,
                day_of_week: 2,
                day: 8,
                hour: 19,
                minute: 45,
                second: 0,
            }
        );
    }
}
