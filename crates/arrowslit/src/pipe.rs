//! Win32 SDDL-protected overlapped full-duplex named pipe server and client helpers.
//!
//! Opening both server and client handles with `FILE_FLAG_OVERLAPPED` allows
//! concurrent `ReadFile` and `WriteFile` calls from separate threads on the
//! same pipe instance without blocking each other in the Windows kernel.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, IsWellKnownSid,
    PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, WaitForSingleObject,
};

/// A finite wait in whole milliseconds: never 0, which would not wait at
/// all, nor u32::MAX, which is INFINITE.
fn wait_millis(timeout: Duration) -> u32 {
    timeout.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

struct OwnedPipeHandle {
    handle: HANDLE,
    is_server: bool,
}

// SAFETY: Win32 overlapped pipe handles can be shared across threads for
// concurrent overlapped ReadFile / WriteFile operations.
unsafe impl Send for OwnedPipeHandle {}
unsafe impl Sync for OwnedPipeHandle {}

impl Drop for OwnedPipeHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                if self.is_server {
                    FlushFileBuffers(self.handle);
                }
                CancelIoEx(self.handle, ptr::null());
                CloseHandle(self.handle);
            }
        }
    }
}

/// Cloneable full-duplex Win32 overlapped named-pipe stream. Each clone keeps
/// its own read timeout.
#[derive(Clone)]
pub struct OverlappedPipe {
    inner: Arc<OwnedPipeHandle>,
    read_timeout: Option<Duration>,
}

impl OverlappedPipe {
    fn new(handle: HANDLE, is_server: bool) -> Self {
        Self {
            inner: Arc::new(OwnedPipeHandle { handle, is_server }),
            read_timeout: None,
        }
    }

    /// Bound how long each `read` on this clone waits; `None` waits forever.
    /// A read that times out fails with `io::ErrorKind::TimedOut`.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    fn wait_read(&self, ov: &mut OVERLAPPED) -> io::Result<u32> {
        if let Some(timeout) = self.read_timeout
            && unsafe { WaitForSingleObject(ov.hEvent, wait_millis(timeout)) } == WAIT_TIMEOUT
        {
            unsafe { CancelIoEx(self.inner.handle, ov) };
            // The kernel owns `ov` and the buffer until the cancelled read
            // completes, so wait for it before returning.
            return match self.wait_overlapped(ov) {
                Err(e) if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => Err(
                    io::Error::new(io::ErrorKind::TimedOut, "named pipe read timed out"),
                ),
                other => other,
            };
        }
        self.wait_overlapped(ov)
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    /// Identify the client of a server pipe by impersonating it. The client
    /// must have written to the pipe first.
    pub fn client_identity(&self) -> io::Result<ClientIdentity> {
        if unsafe { ImpersonateNamedPipeClient(self.inner.handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        let mut len = 0u32;
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len) };
        // u64s keep TOKEN_USER and the SID it points into aligned.
        let mut user = vec![0u64; (len as usize).div_ceil(8).max(1)];
        if unsafe {
            GetTokenInformation(token.0, TokenUser, user.as_mut_ptr().cast(), len, &mut len)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let local_system = unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0;
        Ok(ClientIdentity {
            sid: sid_string(sid)?,
            system: local_system || is_member(&token, WinBuiltinAdministratorsSid)?,
        })
    }

    /// Cancel any pending overlapped I/O on this pipe handle (e.g. a background
    /// stdin reader thread when the run completes).
    pub fn cancel_io(&self) {
        unsafe {
            CancelIoEx(self.inner.handle, ptr::null());
        }
    }

    fn wait_overlapped(&self, ov: &mut OVERLAPPED) -> io::Result<u32> {
        let mut transferred = 0u32;
        let ok = unsafe { GetOverlappedResult(self.inner.handle, ov, &mut transferred, 1) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(transferred)
    }
}

impl Read for OverlappedPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let mut read_bytes = 0u32;
        let len = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            ReadFile(
                self.inner.handle,
                buf.as_mut_ptr(),
                len,
                &mut read_bytes,
                &mut ov,
            )
        };
        let res = if ok != 0 {
            Ok(read_bytes as usize)
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                match self.wait_read(&mut ov) {
                    Ok(n) => Ok(n as usize),
                    Err(e)
                        if matches!(
                            e.raw_os_error().map(|c| c as u32),
                            Some(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF)
                        ) =>
                    {
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            } else if err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF {
                Ok(0)
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        };
        unsafe { CloseHandle(event) };
        res
    }
}

impl Write for OverlappedPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let mut written = 0u32;
        let len = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe { WriteFile(self.inner.handle, buf.as_ptr(), len, &mut written, &mut ov) };
        let res = if ok != 0 {
            Ok(written as usize)
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                self.wait_overlapped(&mut ov).map(|n| n as usize)
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        };
        unsafe { CloseHandle(event) };
        res
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Who is on the other end of a server pipe, from its token.
pub struct ClientIdentity {
    /// The token's user SID, as `S-1-...`.
    pub sid: String,
    /// LocalSystem, or an elevated member of BUILTIN\Administrators.
    pub system: bool,
}

struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // A thread left impersonating would go on acting as the client.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

/// Whether an impersonation token holds `group` enabled; a filtered
/// administrator's deny-only membership does not count.
fn is_member(token: &Token, group: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let mut buf = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut len = SECURITY_MAX_SID_SIZE;
    let sid: PSID = buf.as_mut_ptr().cast();
    if unsafe { CreateWellKnownSid(group, ptr::null_mut(), sid, &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    if unsafe { CheckTokenMembership(token.0, sid, &mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

/// Owned connected server-side named-pipe instance; flushes on final drop.
pub struct PipeServerConn {
    pipe: OverlappedPipe,
}

impl PipeServerConn {
    pub fn try_clone(&self) -> io::Result<OverlappedPipe> {
        self.pipe.try_clone()
    }

    pub fn file_mut(&mut self) -> &mut OverlappedPipe {
        &mut self.pipe
    }

    pub fn into_pipe(self) -> OverlappedPipe {
        self.pipe
    }
}

/// Create one named-pipe instance secured by `sddl` and block until a client connects.
pub fn accept_secure_pipe(pipe_path: &Path, sddl: &str) -> Result<PipeServerConn> {
    let pipe_w: Vec<u16> = pipe_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let sddl_w = wide(sddl);

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `sd` is released via `LocalFree`.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            io::Error::last_os_error()
        );
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    unsafe { LocalFree(sd) };

    if handle == INVALID_HANDLE_VALUE {
        bail!(
            "CreateNamedPipeW({}) failed: {}",
            pipe_path.display(),
            io::Error::last_os_error()
        );
    }

    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        let err = io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        return Err(err).with_context(|| format!("CreateEventW({})", pipe_path.display()));
    }
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event;
    let connected = unsafe { ConnectNamedPipe(handle, &mut ov) };
    if connected == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let mut dummy = 0u32;
            let wait_ok = unsafe { GetOverlappedResult(handle, &ov, &mut dummy, 1) };
            if wait_ok == 0 {
                let wait_err = io::Error::last_os_error();
                unsafe {
                    CloseHandle(event);
                    CloseHandle(handle);
                }
                return Err(wait_err)
                    .with_context(|| format!("ConnectNamedPipe({})", pipe_path.display()));
            }
        } else if err != ERROR_PIPE_CONNECTED {
            unsafe {
                CloseHandle(event);
                CloseHandle(handle);
            }
            return Err(io::Error::from_raw_os_error(err as i32))
                .with_context(|| format!("ConnectNamedPipe({})", pipe_path.display()));
        }
    }
    unsafe { CloseHandle(event) };

    Ok(PipeServerConn {
        pipe: OverlappedPipe::new(handle, true),
    })
}

/// Connect to a Windows named pipe in overlapped full-duplex mode, retrying
/// briefly when all instances are busy.
pub fn open_pipe(pipe_path: &Path, wait_ms: u32) -> Result<OverlappedPipe> {
    let pipe_w: Vec<u16> = pipe_path.as_os_str().encode_wide().chain(Some(0)).collect();
    loop {
        let handle = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(OverlappedPipe::new(handle, false));
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            let waited = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), wait_ms) };
            if waited == 0 {
                return Err(io::Error::from_raw_os_error(err as i32))
                    .with_context(|| format!("waiting on {}", pipe_path.display()));
            }
        } else {
            return Err(io::Error::from_raw_os_error(err as i32))
                .with_context(|| format!("connecting to {}", pipe_path.display()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_timeouts_stay_finite_and_nonzero() {
        assert_eq!(wait_millis(Duration::ZERO), 1);
        assert_eq!(wait_millis(Duration::from_micros(10)), 1);
        assert_eq!(wait_millis(Duration::from_millis(1500)), 1500);
        assert_eq!(wait_millis(Duration::from_secs(u64::MAX)), u32::MAX - 1);
    }
}
