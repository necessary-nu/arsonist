//! Log lines on stderr, plus journald priority prefixes on Linux, native
//! Apple Unified Logging (`os_log`) on macOS under subsystem
//! `nu.necessary.arsonist`, and the Windows Application Event Log under
//! source `Arsonist`.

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

pub fn init() {
    PRIORITY_PREFIX.store(
        std::env::var_os("JOURNAL_STREAM").is_some(),
        Ordering::Relaxed,
    );
    if ::log::set_logger(&Bridge).is_ok() {
        ::log::set_max_level(::log::LevelFilter::Info);
    }
}

/// What a guest line is written under in the Windows Event Log, which
/// `arsonist slot logs` selects a slot's lines by.
#[cfg(windows)]
static CATEGORY: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn set_category(category: &str) {
    #[cfg(target_os = "macos")]
    macos::set_category(category);
    #[cfg(windows)]
    {
        *CATEGORY.lock().unwrap_or_else(|e| e.into_inner()) = category.to_owned();
    }
    #[cfg(not(any(target_os = "macos", windows)))]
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

/// Every line written while tests run, for tests that check what a log
/// line must never hold.
#[cfg(feature = "testing")]
pub static WRITTEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[doc(hidden)]
pub fn write(priority: u8, args: fmt::Arguments) {
    let message = args.to_string();
    #[cfg(feature = "testing")]
    WRITTEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(message.clone());
    #[cfg(target_os = "macos")]
    macos::emit(priority <= 4, &message);
    #[cfg(windows)]
    arrowslit::event_log::emit(priority, &message);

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
/// (terminal stdio plus `os_log` on macOS, or the Event Log on Windows).
pub fn write_guest_line(is_stderr: bool, line: &str) {
    #[cfg(target_os = "macos")]
    macos::emit(is_stderr, line);
    #[cfg(windows)]
    {
        let category = CATEGORY.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let text = if category.is_empty() {
            line.to_owned()
        } else {
            format!("{category}: {line}")
        };
        arrowslit::event_log::emit(if is_stderr { 3 } else { 6 }, &text);
    }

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

/// Logs once before a test forks. On macOS a child forked while another
/// thread makes the process's first use of `os_log` is killed before it
/// execs.
#[cfg(all(test, unix))]
pub(crate) fn before_forking() {
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| write(6, format_args!("testing")));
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

    #[cfg(feature = "testing")]
    #[test]
    fn written_lines_are_kept_for_tests() {
        crate::warn!("kept {}", "whole");
        let written = WRITTEN.lock().unwrap();
        assert!(written.iter().any(|line| line == "kept whole"));
    }

    #[test]
    fn only_the_ssh_agents_own_lines_are_bridged() {
        let bridged = |target| {
            let metadata = ::log::Metadata::builder().target(target).build();
            ::log::Log::enabled(&Bridge, &metadata)
        };
        assert!(bridged("bao_ssh_agent"));
        assert!(bridged("bao_ssh_agent::agent"));
        assert!(!bridged("ssh_agent_lib::agent"));
        assert!(!bridged("ureq"));
    }
}
