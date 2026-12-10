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
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING,
    ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT,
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
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, INFINITE, OpenThreadToken, WaitForSingleObject,
};

/// A finite wait in whole milliseconds: never 0, which would not wait at
/// all, nor u32::MAX, which is INFINITE.
fn wait_millis(timeout: Duration) -> u32 {
    timeout.as_millis().clamp(1, u128::from(u32::MAX - 1)) as u32
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

struct OwnedPipeHandle(HANDLE);

// SAFETY: Win32 overlapped pipe handles can be shared across threads for
// concurrent overlapped ReadFile / WriteFile operations.
unsafe impl Send for OwnedPipeHandle {}
unsafe impl Sync for OwnedPipeHandle {}

impl Drop for OwnedPipeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // Closing a server end leaves what it wrote for the client to
            // read; only DisconnectNamedPipe discards it. FlushFileBuffers
            // would wait for the client to read, however long it takes.
            unsafe {
                CancelIoEx(self.0, ptr::null());
                CloseHandle(self.0);
            }
        }
    }
}

/// Cloneable full-duplex Win32 overlapped named-pipe stream. Each clone keeps
/// its own read and write timeouts.
#[derive(Clone)]
pub struct OverlappedPipe {
    inner: Arc<OwnedPipeHandle>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl OverlappedPipe {
    fn new(handle: HANDLE) -> Self {
        Self {
            inner: Arc::new(OwnedPipeHandle(handle)),
            read_timeout: None,
            write_timeout: None,
        }
    }

    /// Bound how long each `read` on this clone waits; `None` waits forever.
    /// A read that times out fails with `io::ErrorKind::TimedOut`.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// Bound how long each `write` on this clone waits for the peer to make
    /// room by reading; `None` waits forever. A write that times out fails
    /// with `io::ErrorKind::TimedOut`, and part of it may have been sent.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    fn wait_io(
        &self,
        ov: &mut OVERLAPPED,
        timeout: Option<Duration>,
        what: &'static str,
    ) -> io::Result<u32> {
        if let Some(timeout) = timeout
            && unsafe { WaitForSingleObject(ov.hEvent, wait_millis(timeout)) } == WAIT_TIMEOUT
        {
            unsafe { CancelIoEx(self.inner.0, ov) };
            // The kernel owns `ov` and the buffer until the cancelled I/O
            // completes, so wait for it before returning.
            return match self.wait_overlapped(ov) {
                Err(e) if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, what))
                }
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
        if unsafe { ImpersonateNamedPipeClient(self.inner.0) } == 0 {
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
            CancelIoEx(self.inner.0, ptr::null());
        }
    }

    fn wait_overlapped(&self, ov: &mut OVERLAPPED) -> io::Result<u32> {
        let mut transferred = 0u32;
        let ok = unsafe { GetOverlappedResult(self.inner.0, ov, &mut transferred, 1) };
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
                self.inner.0,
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
                match self.wait_io(&mut ov, self.read_timeout, "named pipe read timed out") {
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
        let ok = unsafe { WriteFile(self.inner.0, buf.as_ptr(), len, &mut written, &mut ov) };
        let res = if ok != 0 {
            Ok(written as usize)
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                self.wait_io(&mut ov, self.write_timeout, "named pipe write timed out")
                    .map(|n| n as usize)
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

/// Owned connected server-side named-pipe instance.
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

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let sddl_w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `sd` is released on drop.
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
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Create one instance of the pipe `name`, which only local clients may
/// open. `first` fails when the name already has an instance.
fn create_instance(name: &[u16], sd: &SecurityDescriptor, first: bool) -> io::Result<HANDLE> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// A named pipe served by this process. It always has an instance of ours
/// waiting for a client: a connected instance is handed out only once the
/// next one exists.
// [spec:ars:req:sandbox.daemon.pipe-identity]
pub struct PipeListener {
    name: Vec<u16>,
    display: String,
    sd: SecurityDescriptor,
    instance: HANDLE,
    event: HANDLE,
    // Boxed: the kernel writes to it while a connect is pending.
    ov: Box<OVERLAPPED>,
    pending: bool,
}

// SAFETY: the handles may be used from any thread, and the OVERLAPPED is
// only touched through `&mut self`.
unsafe impl Send for PipeListener {}

impl PipeListener {
    /// Create the pipe as its first instance, so that serving fails when
    /// another process already holds the name.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    pub fn bind(pipe_path: &Path, sddl: &str) -> Result<Self> {
        Self::create(pipe_path, sddl, true)
    }

    fn create(pipe_path: &Path, sddl: &str, first: bool) -> Result<Self> {
        let name: Vec<u16> = pipe_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let display = pipe_path.display().to_string();
        let sd = SecurityDescriptor::from_sddl(sddl)?;
        let instance = create_instance(&name, &sd, first).map_err(|err| {
            if first && err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                anyhow::anyhow!("named pipe {display} already exists: another process holds it")
            } else {
                anyhow::anyhow!("CreateNamedPipeW({display}) failed: {err}")
            }
        })?;
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(instance) };
            return Err(err).with_context(|| format!("CreateEventW({display})"));
        }
        Ok(Self {
            name,
            display,
            sd,
            instance,
            event,
            ov: Box::new(unsafe { std::mem::zeroed() }),
            pending: false,
        })
    }

    /// Wait up to `timeout` (`None`: as long as it takes) for a client.
    /// `Ok(None)` when none has connected, or one came and went.
    // [spec:ars:req:sandbox.daemon.pipe-identity]
    pub fn accept(&mut self, timeout: Option<Duration>) -> Result<Option<PipeServerConn>> {
        if !self.listen()? {
            let wait = timeout.map_or(INFINITE, wait_millis);
            if unsafe { WaitForSingleObject(self.event, wait) } == WAIT_TIMEOUT {
                return Ok(None);
            }
            self.pending = false;
            let mut transferred = 0u32;
            if unsafe { GetOverlappedResult(self.instance, &*self.ov, &mut transferred, 0) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                    unsafe { DisconnectNamedPipe(self.instance) };
                    return Ok(None);
                }
                return Err(err).with_context(|| format!("ConnectNamedPipe({})", self.display));
            }
        }
        let next = create_instance(&self.name, &self.sd, false)
            .with_context(|| format!("CreateNamedPipeW({})", self.display))?;
        let connected = std::mem::replace(&mut self.instance, next);
        Ok(Some(PipeServerConn {
            pipe: OverlappedPipe::new(connected),
        }))
    }

    /// Have the instance wait for a client, unless it already is: true once
    /// one has connected.
    fn listen(&mut self) -> Result<bool> {
        if self.pending {
            return Ok(false);
        }
        loop {
            *self.ov = unsafe { std::mem::zeroed() };
            self.ov.hEvent = self.event;
            if unsafe { ConnectNamedPipe(self.instance, &mut *self.ov) } != 0 {
                return Ok(true);
            }
            match unsafe { GetLastError() } {
                ERROR_IO_PENDING => {
                    self.pending = true;
                    return Ok(false);
                }
                ERROR_PIPE_CONNECTED => return Ok(true),
                // A client connected and closed before we listened.
                ERROR_NO_DATA => unsafe {
                    DisconnectNamedPipe(self.instance);
                },
                err => {
                    return Err(io::Error::from_raw_os_error(err as i32))
                        .with_context(|| format!("ConnectNamedPipe({})", self.display));
                }
            }
        }
    }
}

impl Drop for PipeListener {
    fn drop(&mut self) {
        unsafe {
            if self.pending {
                CancelIoEx(self.instance, &*self.ov);
                // The kernel owns `ov` until the cancelled connect completes.
                let mut transferred = 0u32;
                GetOverlappedResult(self.instance, &*self.ov, &mut transferred, 1);
            }
            CloseHandle(self.instance);
            CloseHandle(self.event);
        }
    }
}

/// Create one named-pipe instance secured by `sddl` and block until a client connects.
pub fn accept_secure_pipe(pipe_path: &Path, sddl: &str) -> Result<PipeServerConn> {
    let mut listener = PipeListener::create(pipe_path, sddl, false)?;
    loop {
        if let Some(conn) = listener.accept(None)? {
            return Ok(conn);
        }
    }
}

/// Connect to a Windows named pipe in overlapped full-duplex mode, retrying
/// briefly when all instances are busy. The server may identify the client
/// but not act as it.
// [spec:ars:req:sandbox.daemon.pipe-identity]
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
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(OverlappedPipe::new(handle));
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    use windows_sys::Win32::Security::{
        SECURITY_IMPERSONATION_LEVEL, SecurityIdentification, TokenImpersonationLevel,
    };

    use super::*;

    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";

    fn unique_pipe() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        PathBuf::from(format!(
            r"\\.\pipe\arrowslit-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Serve one client on a thread of its own, once it is listening.
    fn serve<T: Send + 'static>(
        f: impl FnOnce(OverlappedPipe) -> T + Send + 'static,
    ) -> (OverlappedPipe, thread::JoinHandle<T>) {
        let path = unique_pipe();
        let server = {
            let path = path.clone();
            thread::spawn(move || f(accept_secure_pipe(&path, SDDL).unwrap().into_pipe()))
        };
        for _ in 0..250 {
            if let Ok(client) = open_pipe(&path, 1_000) {
                return (client, server);
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("{} never listened", path.display());
    }

    /// Join a server thread that must end without the client's help.
    fn finished<T>(server: thread::JoinHandle<T>) -> T {
        let started = Instant::now();
        while !server.is_finished() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the server is waiting on its client"
            );
            thread::sleep(Duration::from_millis(10));
        }
        server.join().unwrap()
    }

    /// How far the server of `pipe` may act as its client, from its token.
    fn impersonation_level(pipe: &OverlappedPipe) -> SECURITY_IMPERSONATION_LEVEL {
        assert_ne!(unsafe { ImpersonateNamedPipeClient(pipe.inner.0) }, 0);
        let _revert = Revert;
        let mut token: HANDLE = ptr::null_mut();
        assert_ne!(
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) },
            0
        );
        let token = Token(token);
        let mut level: SECURITY_IMPERSONATION_LEVEL = 0;
        let mut len = 0u32;
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.0,
                    TokenImpersonationLevel,
                    (&mut level as *mut SECURITY_IMPERSONATION_LEVEL).cast(),
                    std::mem::size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
                    &mut len,
                )
            },
            0
        );
        level
    }

    // [spec:ars:req:sandbox.daemon.pipe-identity/test]
    #[test]
    fn binding_refuses_a_name_already_taken() {
        let path = unique_pipe();
        let _held = PipeListener::bind(&path, SDDL).unwrap();
        let err = PipeListener::bind(&path, SDDL).err().unwrap();
        assert!(format!("{err:#}").contains("already exists"), "{err:#}");
    }

    // [spec:ars:req:sandbox.daemon.pipe-identity/test]
    #[test]
    fn the_name_always_has_a_listening_instance() {
        let path = unique_pipe();
        let mut listener = PipeListener::bind(&path, SDDL).unwrap();
        let first = open_pipe(&path, 1_000).unwrap();
        let served = listener.accept(Some(Duration::from_secs(5))).unwrap();
        // With the first client still connected, the next finds an instance
        // waiting at once, and no one else can create the pipe anew.
        let second = open_pipe(&path, 1).unwrap();
        assert!(PipeListener::bind(&path, SDDL).is_err());
        drop((first, served));
        assert!(
            listener
                .accept(Some(Duration::from_secs(5)))
                .unwrap()
                .is_some()
        );
        let third = open_pipe(&path, 1).unwrap();
        assert!(PipeListener::bind(&path, SDDL).is_err());
        drop((second, third));
    }

    #[test]
    fn accept_times_out_and_keeps_listening() {
        let path = unique_pipe();
        let mut listener = PipeListener::bind(&path, SDDL).unwrap();
        let started = Instant::now();
        assert!(
            listener
                .accept(Some(Duration::from_millis(100)))
                .unwrap()
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        let _client = open_pipe(&path, 1_000).unwrap();
        assert!(
            listener
                .accept(Some(Duration::from_secs(5)))
                .unwrap()
                .is_some()
        );
    }

    // [spec:ars:req:sandbox.daemon.pipe-identity/test]
    #[test]
    fn clients_connect_at_identification_level() {
        let (mut client, server) = serve(|mut pipe| {
            pipe.read_exact(&mut [0u8; 1]).unwrap();
            let level = impersonation_level(&pipe);
            (level, pipe.client_identity().map(|id| id.sid))
        });
        client.write_all(b"x").unwrap();
        let (level, sid) = finished(server);
        assert_eq!(level, SecurityIdentification);
        assert!(sid.unwrap().starts_with("S-1-"));
    }

    #[test]
    fn finite_timeouts_stay_finite_and_nonzero() {
        assert_eq!(wait_millis(Duration::ZERO), 1);
        assert_eq!(wait_millis(Duration::from_micros(10)), 1);
        assert_eq!(wait_millis(Duration::from_millis(1500)), 1500);
        assert_eq!(wait_millis(Duration::from_secs(u64::MAX)), u32::MAX - 1);
    }

    #[test]
    fn closing_does_not_wait_and_keeps_the_answer() {
        let answer: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        let sent = answer.clone();
        let (mut client, server) = serve(move |mut pipe| {
            let mut request = [0u8; 4];
            pipe.read_exact(&mut request).unwrap();
            pipe.write_all(&sent[..100]).unwrap();
            pipe.write_all(&sent[100..]).unwrap();
            let closing = Instant::now();
            drop(pipe);
            closing.elapsed()
        });
        client.write_all(b"ping").unwrap();
        let closing = finished(server);
        assert!(closing < Duration::from_secs(1), "closing took {closing:?}");
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        assert!(
            got == answer,
            "read {} of {} bytes",
            got.len(),
            answer.len()
        );
    }

    #[test]
    fn writes_time_out_when_the_client_never_reads() {
        let (client, server) = serve(|mut pipe| {
            pipe.set_write_timeout(Some(Duration::from_millis(200)));
            let started = Instant::now();
            let err = pipe.write_all(&vec![0u8; 1 << 20]).unwrap_err();
            (err.kind(), started.elapsed())
        });
        let (kind, waited) = finished(server);
        assert_eq!(kind, io::ErrorKind::TimedOut);
        assert!(
            waited < Duration::from_secs(2),
            "the write waited {waited:?}"
        );
        drop(client);
    }

    #[test]
    fn reads_time_out_when_the_client_never_writes() {
        let (client, server) = serve(|mut pipe| {
            pipe.set_read_timeout(Some(Duration::from_millis(200)));
            pipe.read(&mut [0u8; 16]).unwrap_err().kind()
        });
        assert_eq!(finished(server), io::ErrorKind::TimedOut);
        drop(client);
    }
}
