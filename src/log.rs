//! Log lines on stderr, plus journald priority prefixes on Linux and native
//! Apple Unified Logging (`os_log`) on macOS under subsystem
//! `nu.necessary.arsonist`.

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

pub const SUBSYSTEM: &str = "nu.necessary.arsonist";

static PRIORITY_PREFIX: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char, c_void};
    use std::sync::atomic::{AtomicPtr, Ordering};

    use super::SUBSYSTEM;

    const OS_LOG_TYPE_DEFAULT: u8 = 0x00;
    const OS_LOG_TYPE_ERROR: u8 = 0x10;

    static HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

    unsafe extern "C" {
        fn os_log_create(subsystem: *const c_char, category: *const c_char) -> *mut c_void;
        fn arsonist_os_log_emit(log: *mut c_void, level: u8, msg: *const c_char);
    }

    pub fn set_category(category: &str) {
        let Ok(sub) = CString::new(SUBSYSTEM) else {
            return;
        };
        let Ok(cat) = CString::new(category) else {
            return;
        };
        // SAFETY: `sub` and `cat` are valid NUL-terminated strings; Apple's
        // `os_log_create` returns an immortal cached `os_log_t` per pair.
        let handle = unsafe { os_log_create(sub.as_ptr(), cat.as_ptr()) };
        if !handle.is_null() {
            HANDLE.store(handle, Ordering::Release);
        }
    }

    pub fn emit(is_error: bool, text: &str) {
        let mut handle = HANDLE.load(Ordering::Acquire);
        if handle.is_null() {
            set_category("arsonist");
            handle = HANDLE.load(Ordering::Acquire);
            if handle.is_null() {
                return;
            }
        }
        let sanitized = text.replace('\0', " ");
        let Ok(msg) = CString::new(sanitized) else {
            return;
        };
        let level = if is_error {
            OS_LOG_TYPE_ERROR
        } else {
            OS_LOG_TYPE_DEFAULT
        };
        // SAFETY: `handle` came from `os_log_create` and `msg` is NUL-terminated.
        unsafe { arsonist_os_log_emit(handle, level, msg.as_ptr()) };
    }
}

#[cfg(windows)]
mod windows_log {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicIsize, Ordering};

    use windows_sys::Win32::System::EventLog::{
        EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
        RegisterEventSourceW, ReportEventW,
    };

    static SOURCE: AtomicIsize = AtomicIsize::new(0);

    fn handle() -> isize {
        let existing = SOURCE.load(Ordering::Acquire);
        if existing != 0 {
            return existing;
        }
        let name: Vec<u16> = OsStr::new("Arsonist")
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: `name` is NUL-terminated UTF-16; returned handle stays valid for process lifetime.
        let h = unsafe { RegisterEventSourceW(ptr::null(), name.as_ptr()) } as isize;
        if h != 0 {
            SOURCE.store(h, Ordering::Release);
        }
        h
    }

    pub fn emit(priority: u8, text: &str) {
        let h = handle();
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
                h as *mut core::ffi::c_void,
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
}

pub fn init() {
    PRIORITY_PREFIX.store(
        std::env::var_os("JOURNAL_STREAM").is_some(),
        Ordering::Relaxed,
    );
    if ::log::set_logger(&Bridge).is_ok() {
        ::log::set_max_level(::log::LevelFilter::Info);
    }
}

pub fn set_category(category: &str) {
    #[cfg(target_os = "macos")]
    macos::set_category(category);
    #[cfg(not(target_os = "macos"))]
    let _ = category;
}

pub fn slot_category(slot: &str) -> String {
    format!("slot.{slot}")
}

pub fn macos_log_predicate(category: &str) -> String {
    format!(r#"subsystem == "{SUBSYSTEM}" && category == "{category}""#)
}

/// The ssh agent's log lines, written as arsonist's own. ssh-agent-lib's
/// are left out: it logs every request it refuses as an error, and the
/// agent logs its own failures.
struct Bridge;

impl ::log::Log for Bridge {
    fn enabled(&self, metadata: &::log::Metadata) -> bool {
        metadata.target().starts_with("bao_ssh_agent")
    }

    fn log(&self, record: &::log::Record) {
        if self.enabled(record.metadata()) {
            let priority = match record.level() {
                ::log::Level::Error => 3,
                ::log::Level::Warn => 4,
                _ => 6,
            };
            write(priority, *record.args());
        }
    }

    fn flush(&self) {}
}

pub fn init_guest() {
    PRIORITY_PREFIX.store(true, Ordering::Relaxed);
}

#[doc(hidden)]
pub fn write(priority: u8, args: fmt::Arguments) {
    let message = args.to_string();
    #[cfg(target_os = "macos")]
    macos::emit(priority <= 4, &message);
    #[cfg(windows)]
    windows_log::emit(priority, &message);

    if PRIORITY_PREFIX.load(Ordering::Relaxed) {
        eprintln!("<{priority}>arsonist: {message}");
    } else {
        let label = match priority {
            0..=3 => "error: ",
            4 => "warning: ",
            _ => "",
        };
        eprintln!("{label}{message}");
    }
}

/// Forward one line of guest stdout/stderr into the host slot's log stream
/// (terminal stdio plus `os_log` on macOS).
pub fn write_guest_line(is_stderr: bool, line: &str) {
    #[cfg(target_os = "macos")]
    macos::emit(is_stderr, line);
    #[cfg(windows)]
    windows_log::emit(if is_stderr { 3 } else { 6 }, line);

    if is_stderr {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{line}");
    } else {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
    }
}

#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::log::write(3, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => { $crate::log::write(4, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! info {
    ($($t:tt)*) => { $crate::log::write(6, format_args!($($t)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_log_predicate_targets_slot_category() {
        let cat = slot_category("macos-1");
        assert_eq!(cat, "slot.macos-1");
        assert_eq!(
            macos_log_predicate(&cat),
            r#"subsystem == "nu.necessary.arsonist" && category == "slot.macos-1""#
        );
        set_category("test.unit");
        write_guest_line(false, "guest-stdout-test");
        write_guest_line(true, "guest-stderr-test");
    }
}
