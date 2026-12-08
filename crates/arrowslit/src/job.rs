//! Windows Job Object confinement and graceful `CTRL_BREAK_EVENT` delivery.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::process::Child;
use std::ptr;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

/// RAII Job Object with `KILL_ON_JOB_CLOSE` ensuring no child tree survives exit.
pub struct JobObject {
    handle: HANDLE,
}

// SAFETY: Win32 Job Object handles are kernel objects safe to move across threads.
unsafe impl Send for JobObject {}

impl JobObject {
    pub fn create_kill_on_close() -> Result<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            bail!("CreateJobObjectW failed: {}", io::Error::last_os_error());
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            bail!("SetInformationJobObject failed: {err}");
        }
        Ok(Self { handle })
    }

    pub fn assign(&self, child: &Child) -> Result<()> {
        let ok = unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle()) };
        if ok == 0 {
            bail!(
                "AssignProcessToJobObject failed: {}",
                io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            bail!("TerminateJobObject failed: {}", io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Deliver a graceful `CTRL_BREAK_EVENT` to a child process group (`CREATE_NEW_PROCESS_GROUP`).
pub fn send_ctrl_break(pid: u32) -> bool {
    // SAFETY: Win32 delivers CTRL_BREAK_EVENT asynchronously to the process group `pid`.
    unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0 }
}
