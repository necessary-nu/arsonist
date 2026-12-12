//! The entry point of Arsonist's Windows services.
//!
//! `arsonist install` registers each service to run `arsonist --service
//! <command>`. With `--service`, `arsonist` connects to the service control
//! manager (SCM) as that service's process, reports it running and runs the
//! command. A stop asks the command to stop as Ctrl+C does on a console: a
//! slot drains its job, `serve` its runs, and the image updater finishes its
//! pass. Until the command ends the service reports `SERVICE_STOP_PENDING`,
//! with progress every few seconds so that SCM never takes it for hung, and
//! then `SERVICE_STOPPED` with an exit code that has SCM's failure actions
//! restart it after a failure or to upgrade it, and not after a stop.

/// The control `arsonist install` sends each running service it
/// reconfigures. A service whose executable was replaced, or whose
/// registered command line changed, stops as for a stop and then has SCM
/// restart it into the new one; any other service ignores it. SCM leaves
/// controls 128 to 255 to services.
pub const UPGRADE_CONTROL: u32 = 128;

/// Why a service is stopping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopping {
    /// A stop, or the system shutting down: SCM must not restart it.
    Stop,
    /// To run an upgraded arsonist, which SCM's failure actions start.
    Upgrade,
}

/// Whether SCM's failure actions restart a service that ended `stopping`,
/// its command having `succeeded` or not. A service that was asked to stop
/// stays stopped whatever its command returned.
// [spec:ars:req:arrowslit.host.service]
pub fn restarts(stopping: Option<Stopping>, succeeded: bool) -> bool {
    match stopping {
        Some(Stopping::Stop) => false,
        Some(Stopping::Upgrade) => true,
        None => !succeeded,
    }
}

/// Whether a service runs other than what is installed for it: its
/// executable file was `replaced`, or SCM has `registered` a command line
/// other than the one it `runs`.
// [spec:ars:req:arrowslit.host.service]
pub fn upgraded(registered: Option<&str>, runs: &str, replaced: bool) -> bool {
    replaced || registered.is_some_and(|registered| registered.trim() != runs.trim())
}

#[cfg(windows)]
pub use scm::{run, wait_at_shutdown};

#[cfg(windows)]
mod scm {
    use std::ffi::c_void;
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;
    use std::{ptr, thread};

    use anyhow::{Context, Result};
    use windows_sys::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
    };
    use windows_sys::Win32::System::Console::AllocConsole;
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
        QUERY_SERVICE_CONFIGW, QueryServiceConfigW, RegisterServiceCtrlHandlerExW, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_PRESHUTDOWN_INFO,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_PRESHUTDOWN_INFO, SERVICE_QUERY_CONFIG, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
        SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
        StartServiceCtrlDispatcherW,
    };
    use windows_sys::core::PWSTR;

    use super::{Stopping, UPGRADE_CONTROL, restarts};
    use crate::{error, info, slot::executable::Executable, warn};

    /// How long SCM is told to wait for the next report while a service
    /// starts or stops.
    const WAIT_HINT: Duration = Duration::from_secs(30);
    /// How often a stopping service reports that it is still draining.
    const PROGRESS_EVERY: Duration = Duration::from_secs(10);

    type Command = Box<dyn FnOnce() -> Result<ExitCode> + Send>;

    /// The command [`run`] leaves for the service's thread, and whether
    /// system shutdown waits for the service.
    static COMMAND: Mutex<Option<(Command, bool)>> = Mutex::new(None);
    static SERVICE: Mutex<Option<Service>> = Mutex::new(None);
    static FAILED: AtomicBool = AtomicBool::new(false);

    struct Service {
        /// The service's name, NUL-terminated.
        name: Vec<u16>,
        handle: SERVICE_STATUS_HANDLE,
        waits_at_shutdown: bool,
        state: u32,
        checkpoint: u32,
        stopping: Option<Stopping>,
        executable: Option<Executable>,
    }

    // SAFETY: the status handle only names this process's service to
    // SetServiceStatus, which any thread may call.
    unsafe impl Send for Service {}

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `command` as the service SCM started this process for, and
    /// return once it has stopped. `waits_at_shutdown` takes the
    /// pre-shutdown notification, so that system shutdown waits for the
    /// service to stop as it does for a stop.
    // [spec:ars:req:arrowslit.host.service]
    pub fn run(
        waits_at_shutdown: bool,
        command: impl FnOnce() -> Result<ExitCode> + Send + 'static,
    ) -> ExitCode {
        *lock(&COMMAND) = Some((Box::new(command), waits_at_shutdown));
        // SCM ignores the name of a service that has its process to itself.
        let mut name = [0u16];
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: `table` ends with a null entry and outlives the call, which
        // returns once the service has stopped.
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            error!(
                "--service is for the service control manager, which `arsonist install` registers each service with: {}",
                io::Error::last_os_error()
            );
            return ExitCode::FAILURE;
        }
        if FAILED.load(Ordering::Acquire) {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }

    // [spec:ars:req:arrowslit.host.service]
    unsafe extern "system" fn service_main(argc: u32, argv: *mut PWSTR) {
        let name = if argc > 0 {
            // SAFETY: SCM passes the service's name as the first argument.
            unsafe { wide_with_nul(*argv) }
        } else {
            vec![0]
        };
        let Some((command, waits_at_shutdown)) = lock(&COMMAND).take() else {
            return;
        };
        // SAFETY: `name` is NUL-terminated, and `handler` only reaches
        // synchronized state.
        let handle =
            unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), ptr::null()) };
        if handle.is_null() {
            error!(
                "registering the service's control handler: {}",
                io::Error::last_os_error()
            );
            return;
        }
        *lock(&SERVICE) = Some(Service {
            name,
            handle,
            waits_at_shutdown,
            state: 0,
            checkpoint: 0,
            stopping: None,
            executable: Executable::current().ok(),
        });
        report(SERVICE_START_PENDING, false);
        // A child that takes Ctrl+Break, as arrowslit does to drain its
        // job, takes it on its parent's console, and a service has none.
        // SAFETY: takes no arguments; a process with a console keeps it.
        unsafe { AllocConsole() };
        report(SERVICE_RUNNING, false);

        let succeeded = match catch_unwind(AssertUnwindSafe(command)) {
            Ok(Ok(code)) => code == ExitCode::SUCCESS,
            Ok(Err(e)) => {
                error!("{e:#}");
                false
            }
            Err(panic) => {
                let why = panic
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                error!("the service's command panicked: {why}");
                false
            }
        };
        let stopping = lock(&SERVICE).as_ref().and_then(|s| s.stopping);
        let failed = restarts(stopping, succeeded);
        FAILED.store(failed, Ordering::Release);
        report(SERVICE_STOPPED, failed);
    }

    /// Tell SCM the service is in `state`. A pending state counts one more
    /// step of progress. `failed`, with `SERVICE_STOPPED`, has SCM's failure
    /// actions apply.
    fn report(state: u32, failed: bool) {
        if let Some(service) = lock(&SERVICE).as_mut() {
            service.report(state, failed);
        }
    }

    impl Service {
        fn report(&mut self, state: u32, failed: bool) {
            if self.state == SERVICE_STOPPED {
                return;
            }
            let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
            self.state = state;
            self.checkpoint = if pending { self.checkpoint + 1 } else { 0 };
            let mut accepted = 0;
            if state == SERVICE_RUNNING {
                accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
                if self.waits_at_shutdown {
                    accepted |= SERVICE_ACCEPT_PRESHUTDOWN;
                }
            }
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: state,
                dwControlsAccepted: accepted,
                dwWin32ExitCode: if failed {
                    ERROR_SERVICE_SPECIFIC_ERROR
                } else {
                    NO_ERROR
                },
                dwServiceSpecificExitCode: u32::from(failed),
                dwCheckPoint: self.checkpoint,
                dwWaitHint: if pending {
                    WAIT_HINT.as_millis() as u32
                } else {
                    0
                },
            };
            // SAFETY: `handle` came from RegisterServiceCtrlHandlerExW and
            // `status` is a valid SERVICE_STATUS.
            if unsafe { SetServiceStatus(self.handle, &status) } == 0 {
                warn!(
                    "reporting the service's state: {}",
                    io::Error::last_os_error()
                );
            }
        }

        /// Whether this process runs other than what is installed for its
        /// service.
        fn upgraded(&self) -> bool {
            let replaced = self.executable.as_ref().is_some_and(Executable::replaced);
            // SAFETY: GetCommandLineW returns this process's command line,
            // NUL-terminated, for the life of the process.
            let runs = unsafe { wide_string(GetCommandLineW()) };
            let registered = registered_command_line(&self.name);
            if let Err(e) = &registered {
                warn!("reading the service's command line: {e}");
            }
            super::upgraded(registered.ok().as_deref(), &runs, replaced)
        }
    }

    // [spec:ars:req:arrowslit.host.service]
    unsafe extern "system" fn handler(
        control: u32,
        _event: u32,
        _data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        let mut guard = lock(&SERVICE);
        let Some(service) = guard.as_mut() else {
            return NO_ERROR;
        };
        let stopping = match control {
            SERVICE_CONTROL_INTERROGATE => return NO_ERROR,
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
                Stopping::Stop
            }
            UPGRADE_CONTROL if service.state == SERVICE_RUNNING && service.upgraded() => {
                let name = String::from_utf16_lossy(&service.name[..service.name.len() - 1]);
                info!(
                    "{name}: arsonist was upgraded; restarting into it once what it runs has stopped"
                );
                Stopping::Upgrade
            }
            UPGRADE_CONTROL => return NO_ERROR,
            _ => return ERROR_CALL_NOT_IMPLEMENTED,
        };
        if service.state != SERVICE_RUNNING {
            return NO_ERROR;
        }
        service.stopping = Some(stopping);
        service.report(SERVICE_STOP_PENDING, false);
        drop(guard);
        crate::signals::notify_stop();
        thread::spawn(|| {
            loop {
                thread::sleep(PROGRESS_EVERY);
                let mut guard = lock(&SERVICE);
                match guard.as_mut() {
                    Some(service) if service.state == SERVICE_STOP_PENDING => {
                        service.report(SERVICE_STOP_PENDING, false)
                    }
                    _ => return,
                }
            }
        });
        NO_ERROR
    }

    /// A service control manager handle, closed on drop.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is open and closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    /// `name` must end in a NUL.
    fn open_service(name: &[u16], access: u32) -> io::Result<Handle> {
        // SAFETY: null names this computer's active services database.
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Handle(manager);
        // SAFETY: `manager` stays open past the call, and the caller ends
        // `name` with a NUL.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
        if service.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(service))
    }

    fn registered_command_line(name: &[u16]) -> io::Result<String> {
        let service = open_service(name, SERVICE_QUERY_CONFIG)?;
        let mut needed = 0u32;
        // SAFETY: a zero-sized query only reports the size it needs.
        unsafe { QueryServiceConfigW(service.0, ptr::null_mut(), 0, &mut needed) };
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` holds `needed` bytes, aligned for the structure.
        if unsafe { QueryServiceConfigW(service.0, buf.as_mut_ptr().cast(), needed, &mut needed) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: QueryServiceConfigW filled `buf` with the structure and
        // the strings it points to.
        let config = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
        // SAFETY: the binary path is NUL-terminated within `buf`.
        Ok(unsafe { wide_string(config.lpBinaryPathName) })
    }

    /// Have system shutdown wait for the service `name` to stop, however
    /// long the jobs it drains take, as a stop does.
    // [spec:ars:req:arrowslit.host.service]
    pub fn wait_at_shutdown(name: &str) -> Result<()> {
        let name_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let service = open_service(&name_w, SERVICE_CHANGE_CONFIG)
            .with_context(|| format!("opening service {name}"))?;
        // INFINITE.
        let info = SERVICE_PRESHUTDOWN_INFO {
            dwPreshutdownTimeout: u32::MAX,
        };
        // SAFETY: `service` is open for SERVICE_CHANGE_CONFIG and `info` is
        // the structure this level takes.
        if unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_PRESHUTDOWN_INFO,
                (&raw const info).cast(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("setting {name}'s pre-shutdown timeout"));
        }
        Ok(())
    }

    /// The NUL-terminated wide string at `p`, its NUL kept.
    ///
    /// # Safety
    /// `p` must point to a NUL-terminated wide string.
    unsafe fn wide_with_nul(p: *const u16) -> Vec<u16> {
        let mut len = 0;
        // SAFETY: the caller promises a NUL before the end.
        while unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `len + 1` units, the NUL included, are readable.
        unsafe { std::slice::from_raw_parts(p, len + 1) }.to_vec()
    }

    /// # Safety
    /// `p` must point to a NUL-terminated wide string.
    unsafe fn wide_string(p: *const u16) -> String {
        // SAFETY: as the caller promises.
        let wide = unsafe { wide_with_nul(p) };
        String::from_utf16_lossy(&wide[..wide.len() - 1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.host.service/test]
    #[test]
    fn only_failures_and_upgrades_restart_a_service() {
        assert!(!restarts(Some(Stopping::Stop), true));
        // Stopped, even when draining failed.
        assert!(!restarts(Some(Stopping::Stop), false));
        assert!(restarts(Some(Stopping::Upgrade), true));
        assert!(restarts(None, false));
        assert!(!restarts(None, true));

        let runs = r#""C:\a\arsonist.exe" --config "C:\c.toml" --service serve"#;
        assert!(!upgraded(Some(runs), runs, false));
        assert!(!upgraded(Some(&format!("{runs} ")), runs, false));
        assert!(!upgraded(None, runs, false));
        assert!(upgraded(Some(&runs.replace(r"C:\a", r"C:\b")), runs, false));
        assert!(upgraded(Some(runs), runs, true));
    }
}
