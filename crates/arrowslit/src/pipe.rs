//! Win32 SDDL-protected named pipe server and client helpers.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

/// Owned connected server-side named-pipe instance; flushes and disconnects on drop.
pub struct PipeServerConn {
    file: File,
}

impl PipeServerConn {
    pub fn try_clone(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

impl Drop for PipeServerConn {
    fn drop(&mut self) {
        let handle = self.file.as_raw_handle();
        // Flush buffered response bytes before `self.file` closes the pipe handle
        // (closing sends ERROR_BROKEN_PIPE so clients observe clean EOF).
        unsafe {
            FlushFileBuffers(handle);
        }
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
            PIPE_ACCESS_DUPLEX,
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

    let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
    if connected == 0
        && io::Error::last_os_error().raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32)
    {
        let err = io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        return Err(err).with_context(|| format!("ConnectNamedPipe({})", pipe_path.display()));
    }

    // SAFETY: `handle` is an exclusively owned connected server pipe handle.
    let file = unsafe { File::from_raw_handle(handle) };
    Ok(PipeServerConn { file })
}

/// Connect to a Windows named pipe, retrying briefly when all instances are busy.
pub fn open_pipe(pipe_path: &Path, wait_ms: u32) -> Result<File> {
    let pipe_w: Vec<u16> = pipe_path.as_os_str().encode_wide().chain(Some(0)).collect();
    loop {
        match OpenOptions::new().read(true).write(true).open(pipe_path) {
            Ok(file) => return Ok(file),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                let waited = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), wait_ms) };
                if waited == 0 {
                    return Err(err).with_context(|| format!("waiting on {}", pipe_path.display()));
                }
            }
            Err(err) => {
                return Err(err).with_context(|| format!("connecting to {}", pipe_path.display()));
            }
        }
    }
}
