//! Windows Application Event Log emitter.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};

use windows_sys::Win32::System::EventLog::{
    EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

static SOURCE: AtomicIsize = AtomicIsize::new(0);

fn source_handle() -> isize {
    let existing = SOURCE.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let name: Vec<u16> = OsStr::new("Arsonist")
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: `name` is NUL-terminated UTF-16; handle stays open for process lifetime.
    let h = unsafe { RegisterEventSourceW(ptr::null(), name.as_ptr()) } as isize;
    if h != 0 {
        SOURCE.store(h, Ordering::Release);
    }
    h
}

pub fn emit(priority: u8, text: &str) {
    let h = source_handle();
    if h == 0 {
        return;
    }
    let kind = match priority {
        0..=3 => EVENTLOG_ERROR_TYPE,
        4 => EVENTLOG_WARNING_TYPE,
        _ => EVENTLOG_INFORMATION_TYPE,
    };
    let wide: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let strings = [wide.as_ptr()];
    // SAFETY: `h` came from `RegisterEventSourceW` and `strings` points to one valid UTF-16 string.
    unsafe {
        ReportEventW(
            h as *mut c_void,
            kind,
            0,
            1,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        );
    }
}
