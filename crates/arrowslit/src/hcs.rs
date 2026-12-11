//! Windows HCS (`computecore.dll`) and Virtual Disk (`virtdisk.dll`) bindings.
//!
//! `computecore.dll` is loaded dynamically at runtime so hosts without the
//! Hyper-V / Containers feature report a clear compatibility error instead of
//! failing at executable load time.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, HANDLE, HMODULE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Storage::Vhd::{
    CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS,
    CREATE_VIRTUAL_DISK_PARAMETERS_0, CREATE_VIRTUAL_DISK_PARAMETERS_0_1,
    CREATE_VIRTUAL_DISK_VERSION_2, CreateVirtualDisk, VIRTUAL_DISK_ACCESS_NONE,
    VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::Config;
use crate::confinement::apply_boot_dacl;
use crate::hcs_schema::{
    build_compute_system_document, build_files_process_document, build_save_state_document,
    build_scsi_hot_attach_document, set_volume_path,
};
use crate::layer::{LayerMount, create_sandbox_layer, mount_layers};

/// The disk `CreateSandboxLayer` makes in a sandbox layer's folder.
const SANDBOX_DISK: &str = "sandbox.vhdx";

type HcsOperation = *mut c_void;
type HcsSystem = *mut c_void;
type HcsProcess = *mut c_void;
type Hresult = i32;

#[repr(C)]
struct HcsProcessInformation {
    process_id: u32,
    reserved: u32,
    std_input: HANDLE,
    std_output: HANDLE,
    std_error: HANDLE,
}

type FnCreateOperation = unsafe extern "system" fn(*const c_void, *const c_void) -> HcsOperation;
type FnCloseOperation = unsafe extern "system" fn(HcsOperation);
type FnWaitOperation = unsafe extern "system" fn(HcsOperation, u32, *mut *mut u16) -> Hresult;
type FnWaitOpProcessInfo = unsafe extern "system" fn(
    HcsOperation,
    u32,
    *mut HcsProcessInformation,
    *mut *mut u16,
) -> Hresult;
type FnCreateSystem = unsafe extern "system" fn(
    *const u16,
    *const u16,
    HcsOperation,
    *const c_void,
    *mut HcsSystem,
) -> Hresult;
type FnStartSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnPauseSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnShutDownSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnTerminateSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnModifySystem =
    unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16, *const c_void) -> Hresult;
type FnSaveSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnWaitSystem = unsafe extern "system" fn(HcsSystem, u32, *mut *mut u16) -> Hresult;
type FnCloseSystem = unsafe extern "system" fn(HcsSystem);
type FnCreateProcess = unsafe extern "system" fn(
    HcsSystem,
    *const u16,
    HcsOperation,
    *const c_void,
    *mut HcsProcess,
) -> Hresult;
type FnGetProcessProperties =
    unsafe extern "system" fn(HcsProcess, HcsOperation, *const u16) -> Hresult;
type FnModifyProcess = unsafe extern "system" fn(HcsProcess, HcsOperation, *const u16) -> Hresult;
type FnSignalProcess = unsafe extern "system" fn(HcsProcess, HcsOperation, *const u16) -> Hresult;
type FnTerminateProcess =
    unsafe extern "system" fn(HcsProcess, HcsOperation, *const u16) -> Hresult;
type FnCloseProcess = unsafe extern "system" fn(HcsProcess);

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

unsafe fn take_hcs_string(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: HCS allocates NUL-terminated UTF-16 result documents with LocalAlloc.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        LocalFree(ptr as *mut c_void);
        text
    }
}

/// Dynamically resolved entrypoints from Windows `computecore.dll`.
// [spec:ars:req:arrowslit.host.compatibility]
pub struct HcsApi {
    _module: HMODULE,
    create_operation: FnCreateOperation,
    close_operation: FnCloseOperation,
    wait_operation: FnWaitOperation,
    wait_op_proc: FnWaitOpProcessInfo,
    create_system: FnCreateSystem,
    start_system: FnStartSystem,
    pause_system: FnPauseSystem,
    shutdown_system: FnShutDownSystem,
    terminate_system: FnTerminateSystem,
    modify_system: FnModifySystem,
    save_system: FnSaveSystem,
    wait_system: FnWaitSystem,
    close_system: FnCloseSystem,
    create_process: FnCreateProcess,
    get_process_properties: FnGetProcessProperties,
    modify_process: FnModifyProcess,
    signal_process: FnSignalProcess,
    terminate_process: FnTerminateProcess,
    close_process: FnCloseProcess,
}

impl HcsApi {
    // [spec:ars:req:arrowslit.host.compatibility]
    pub fn load() -> Result<Self> {
        let dll = wide("computecore.dll");
        // SAFETY: `dll` is NUL-terminated UTF-16; the loaded module stays pinned.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            bail!(
                "computecore.dll is unavailable (enable Hyper-V and Containers Windows features): {}",
                std::io::Error::last_os_error()
            );
        }
        unsafe fn sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
            let p = unsafe { GetProcAddress(module, name.as_ptr()) };
            if p.is_none() {
                let sym_name = String::from_utf8_lossy(name);
                bail!("computecore.dll missing export {sym_name}");
            }
            Ok(unsafe { std::mem::transmute_copy(&p) })
        }
        // SAFETY: each export signature matches Microsoft's `computecore.h` ABI.
        unsafe {
            Ok(Self {
                _module: module,
                create_operation: sym(module, b"HcsCreateOperation\0")?,
                close_operation: sym(module, b"HcsCloseOperation\0")?,
                wait_operation: sym(module, b"HcsWaitForOperationResult\0")?,
                wait_op_proc: sym(module, b"HcsWaitForOperationResultAndProcessInfo\0")?,
                create_system: sym(module, b"HcsCreateComputeSystem\0")?,
                start_system: sym(module, b"HcsStartComputeSystem\0")?,
                pause_system: sym(module, b"HcsPauseComputeSystem\0")?,
                shutdown_system: sym(module, b"HcsShutDownComputeSystem\0")?,
                terminate_system: sym(module, b"HcsTerminateComputeSystem\0")?,
                modify_system: sym(module, b"HcsModifyComputeSystem\0")?,
                save_system: sym(module, b"HcsSaveComputeSystem\0")?,
                wait_system: sym(module, b"HcsWaitForComputeSystemExit\0")?,
                close_system: sym(module, b"HcsCloseComputeSystem\0")?,
                create_process: sym(module, b"HcsCreateProcess\0")?,
                get_process_properties: sym(module, b"HcsGetProcessProperties\0")?,
                modify_process: sym(module, b"HcsModifyProcess\0")?,
                signal_process: sym(module, b"HcsSignalProcess\0")?,
                terminate_process: sym(module, b"HcsTerminateProcess\0")?,
                close_process: sym(module, b"HcsCloseProcess\0")?,
            })
        }
    }

    fn run_op(
        &self,
        what: &str,
        timeout_ms: u32,
        issue: impl FnOnce(HcsOperation) -> Hresult,
    ) -> Result<String> {
        // SAFETY: synchronous HCS operation handle created and closed within this scope.
        let op = unsafe { (self.create_operation)(ptr::null(), ptr::null()) };
        if op.is_null() {
            bail!("{what}: HcsCreateOperation returned null");
        }
        let hr = issue(op);
        let mut result_doc: *mut u16 = ptr::null_mut();
        let wait_hr = if hr >= 0 {
            unsafe { (self.wait_operation)(op, timeout_ms, &mut result_doc) }
        } else {
            hr
        };
        unsafe { (self.close_operation)(op) };
        let detail = unsafe { take_hcs_string(result_doc) };
        if wait_hr < 0 {
            bail!("{what} failed (HRESULT 0x{:08x}): {detail}", wait_hr as u32);
        }
        Ok(detail)
    }

    // [spec:ars:req:arrowslit.executor.process]
    pub fn create(&self, cfg: &Config) -> Result<ComputeSystem<'_>> {
        let mut doc = build_compute_system_document(cfg)?;
        let mut layers = None;
        if let Some(hv) = &cfg.hyperv {
            apply_boot_dacl(&hv.boot_vhdx, &cfg.vm_id)?;
        }
        if let Some(ctr) = &cfg.container {
            if ctr.create_sandbox {
                let (home, name) = ctr
                    .sandbox_folder
                    .parent()
                    .zip(ctr.sandbox_folder.file_name())
                    .context("sandbox_folder has no parent directory")?;
                create_sandbox_layer(home, &name.to_string_lossy(), &ctr.layers)?;
            }
            apply_boot_dacl(&ctr.sandbox_folder, &cfg.vm_id)?;
            // hcsshim's v1 Argon containers run on their mounted sandbox
            // volume; without VolumePath HCS finds no file system.
            if ctr.process_isolated {
                let mount = mount_layers(&ctr.sandbox_folder, &ctr.layers)?;
                set_volume_path(&mut doc, mount.volume_path())?;
                layers = Some(mount);
            }
        }
        if let Some(cache) = &cfg.cache_vhdx {
            apply_boot_dacl(cache, &cfg.vm_id)?;
        }
        if let Some(restore) = &cfg.restore_state {
            apply_boot_dacl(restore, &cfg.vm_id)?;
        }
        for vol in &cfg.volume_vhdxs {
            apply_boot_dacl(&vol.path, &cfg.vm_id)?;
        }

        let id_w = wide(&cfg.vm_id);
        let doc_w = wide(&doc.to_string());
        let mut handle: HcsSystem = ptr::null_mut();
        self.run_op("HcsCreateComputeSystem", 60_000, |op| unsafe {
            (self.create_system)(id_w.as_ptr(), doc_w.as_ptr(), op, ptr::null(), &mut handle)
        })?;
        let system = ComputeSystem {
            api: self,
            handle,
            _layers: layers,
        };
        // CreateSandboxLayer grants every VM's worker (`NT VIRTUAL
        // MACHINE\Virtual Machines`) and the `vmWorkerProcess` capability
        // read and write on the sandbox disk. HCS needs the grant only while
        // HcsCreateComputeSystem runs: the utility VM's worker, under an
        // account HCS picks then, opens the disk through the group and keeps
        // its handle. With the boot's DACL alone, no sibling VM's worker can
        // open the disk.
        // [spec:ars:req:arrowslit.confinement.identity]
        if let Some(ctr) = &cfg.container {
            apply_boot_dacl(&ctr.sandbox_folder.join(SANDBOX_DISK), &cfg.vm_id)?;
        }
        Ok(system)
    }
}

/// Active HCS compute system handle; closed automatically on drop.
// [spec:ars:req:arrowslit.executor.process]
pub struct ComputeSystem<'a> {
    api: &'a HcsApi,
    handle: HcsSystem,
    /// Dropped after `handle` is closed.
    _layers: Option<LayerMount>,
}

impl ComputeSystem<'_> {
    pub fn start(&self) -> Result<()> {
        self.api
            .run_op("HcsStartComputeSystem", 60_000, |op| unsafe {
                (self.api.start_system)(self.handle, op, ptr::null())
            })?;
        Ok(())
    }

    pub fn hot_attach_vhdx(&self, lun: u8, path: &Path, read_only: bool) -> Result<()> {
        let payload = build_scsi_hot_attach_document(lun, path, read_only).to_string();
        let payload_w = wide(&payload);
        self.api
            .run_op("HcsModifyComputeSystem", 30_000, |op| unsafe {
                (self.api.modify_system)(self.handle, op, payload_w.as_ptr(), ptr::null())
            })?;
        Ok(())
    }

    pub fn pause(&self) -> Result<()> {
        self.api
            .run_op("HcsPauseComputeSystem", 30_000, |op| unsafe {
                (self.api.pause_system)(self.handle, op, ptr::null())
            })?;
        Ok(())
    }

    pub fn save(&self, save_path: &Path) -> Result<()> {
        let options = build_save_state_document(save_path).to_string();
        let options_w = wide(&options);
        self.api
            .run_op("HcsSaveComputeSystem", 120_000, |op| unsafe {
                (self.api.save_system)(self.handle, op, options_w.as_ptr())
            })?;
        Ok(())
    }

    pub fn shutdown(&self) -> Result<()> {
        self.api
            .run_op("HcsShutDownComputeSystem", 30_000, |op| unsafe {
                (self.api.shutdown_system)(self.handle, op, ptr::null())
            })?;
        Ok(())
    }

    pub fn terminate(&self) -> Result<()> {
        self.api
            .run_op("HcsTerminateComputeSystem", 30_000, |op| unsafe {
                (self.api.terminate_system)(self.handle, op, ptr::null())
            })?;
        Ok(())
    }

    pub fn wait_exit(&self, timeout_ms: u32) -> Result<bool> {
        let mut result_doc: *mut u16 = ptr::null_mut();
        // SAFETY: `self.handle` is a valid HCS compute system handle.
        let hr = unsafe { (self.api.wait_system)(self.handle, timeout_ms, &mut result_doc) };
        let detail = unsafe { take_hcs_string(result_doc) };
        // WAIT_TIMEOUT (0x80070102) or HCS_E_OPERATION_TIMEOUT (0x80370109)
        if matches!(hr as u32, 0x8007_0102 | 0x8037_0109) {
            return Ok(false);
        }
        if hr < 0 {
            bail!(
                "HcsWaitForComputeSystemExit failed (HRESULT 0x{:08x}): {detail}",
                hr as u32
            );
        }
        Ok(true)
    }

    /// Start one process in this compute system from its HCS
    /// `ProcessParameters` JSON, taking the stdio pipes HCS made for it.
    fn start_process(&self, process_params_json: &str) -> Result<StartedProcess<'_>> {
        let params_w = wide(process_params_json);
        // SAFETY: synchronous HCS operation handle closed before returning.
        let op = unsafe { (self.api.create_operation)(ptr::null(), ptr::null()) };
        if op.is_null() {
            bail!("HcsCreateProcess: HcsCreateOperation returned null");
        }
        let mut proc_handle: HcsProcess = ptr::null_mut();
        let hr = unsafe {
            (self.api.create_process)(
                self.handle,
                params_w.as_ptr(),
                op,
                ptr::null(),
                &mut proc_handle,
            )
        };
        let mut proc_info = HcsProcessInformation {
            process_id: 0,
            reserved: 0,
            std_input: ptr::null_mut(),
            std_output: ptr::null_mut(),
            std_error: ptr::null_mut(),
        };
        let mut result_doc: *mut u16 = ptr::null_mut();
        let wait_hr = if hr >= 0 {
            unsafe { (self.api.wait_op_proc)(op, 60_000, &mut proc_info, &mut result_doc) }
        } else {
            hr
        };
        unsafe { (self.api.close_operation)(op) };
        let detail = unsafe { take_hcs_string(result_doc) };
        if wait_hr < 0 {
            if !proc_handle.is_null() {
                unsafe { (self.api.close_process)(proc_handle) };
            }
            return Err(ProcessNotStarted {
                hresult: wait_hr as u32,
                detail,
            }
            .into());
        }

        let pipe = |h: HANDLE| {
            // SAFETY: HCS transfers ownership of each pipe handle it made to the caller.
            (!h.is_null() && h != INVALID_HANDLE_VALUE).then(|| unsafe { File::from_raw_handle(h) })
        };
        Ok(StartedProcess {
            process: OwnedProcess {
                api: self.api,
                handle: proc_handle,
            },
            stdin: pipe(proc_info.std_input),
            stdout: pipe(proc_info.std_output),
            stderr: pipe(proc_info.std_error),
        })
    }

    /// `None` while `process` runs; an exit HCS reports without a code
    /// counts as a failure.
    fn process_exit_code(&self, process: &OwnedProcess<'_>) -> Result<Option<i32>> {
        let props = self
            .api
            .run_op("HcsGetProcessProperties", 15_000, |op| unsafe {
                (self.api.get_process_properties)(process.handle, op, ptr::null())
            })?;
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&props) else {
            return Ok(None);
        };
        if doc.get("Exited").and_then(|v| v.as_bool()) != Some(true) {
            return Ok(None);
        }
        Ok(Some(
            doc.get("ExitCode").and_then(|v| v.as_i64()).unwrap_or(1) as i32,
        ))
    }

    /// Tell `process` its stdin has ended: closing the host's end of the
    /// pipe alone does not reach it.
    fn close_process_stdin(&self, process: &OwnedProcess<'_>) {
        let close_req = wide(r#"{"Operation":"CloseHandle","CloseHandle":{"Handle":"StdIn"}}"#);
        let _ = self.api.run_op("HcsModifyProcess", 5_000, |op| unsafe {
            (self.api.modify_process)(process.handle, op, close_req.as_ptr())
        });
    }

    fn terminate_process(&self, process: &OwnedProcess<'_>) {
        let _ = self.api.run_op("HcsTerminateProcess", 10_000, |op| unsafe {
            (self.api.terminate_process)(process.handle, op, ptr::null())
        });
    }

    /// Unpack `tar`, the job's files, into the container's `C:\` before its
    /// process starts. A `tar.exe` started inside the container reads it from
    /// its stdin, so the files reach no host path on the way, and the
    /// container's own sandbox layer, under the boot's DACL, is the only
    /// disk they land on.
    // [spec:ars:req:arrowslit.container.files]
    pub fn unpack_files(&self, tar: &[u8], stop: &AtomicBool) -> Result<()> {
        let params = build_files_process_document().to_string();
        let StartedProcess {
            process,
            stdin,
            stdout,
            stderr,
        } = self
            .start_process(&params)
            .context("starting tar.exe in the container to unpack the job's files")?;
        // Drained while stdin is fed, so neither waits on the other.
        let drain = stdout.map(|mut out| {
            std::thread::spawn(move || {
                let _ = io::copy(&mut out, &mut io::sink());
            })
        });
        let report = stderr.map(|mut err| {
            std::thread::spawn(move || {
                let mut text = Vec::new();
                let _ = (&mut err).take(4096).read_to_end(&mut text);
                let _ = io::copy(&mut err, &mut io::sink());
                text
            })
        });
        if let Some(mut pipe) = stdin {
            // A tar.exe that exits early breaks the pipe; its status says why.
            let _ = pipe.write_all(tar);
        }
        self.close_process_stdin(&process);

        let mut stopped = false;
        let code = loop {
            if let Some(code) = self.process_exit_code(&process)? {
                break code;
            }
            if !stopped && stop.load(Ordering::Acquire) {
                stopped = true;
                self.terminate_process(&process);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if let Some(t) = drain {
            let _ = t.join();
        }
        let report = report.and_then(|t| t.join().ok()).unwrap_or_default();
        ensure!(!stopped, "stopped while unpacking the job's files");
        ensure!(
            code == 0,
            "unpacking the job's files in the container failed: tar.exe exited with {code}: {}",
            String::from_utf8_lossy(&report).trim()
        );
        Ok(())
    }

    /// Launch one process inside a `windows-container` compute system, relay
    /// host stdin/stdout/stderr to the HCS process pipes, honor graceful stop
    /// signals, and return the guest process exit code.
    pub fn run_process_with_stdio(
        &self,
        process_params_json: &str,
        stop: &AtomicBool,
    ) -> Result<i32> {
        let StartedProcess {
            process,
            stdin,
            stdout,
            stderr,
        } = self.start_process(process_params_json)?;

        let stdin_eof = std::sync::Arc::new(AtomicBool::new(false));
        if let Some(mut guest_in) = stdin {
            let eof_flag = stdin_eof.clone();
            std::thread::spawn(move || {
                let mut host_in = io::stdin().lock();
                let _ = io::copy(&mut host_in, &mut guest_in);
                drop(guest_in);
                eof_flag.store(true, Ordering::Release);
            });
        }
        let stdout_pump = stdout.map(|mut guest_out| {
            std::thread::spawn(move || {
                let mut host_out = io::stdout();
                let _ = io::copy(&mut guest_out, &mut host_out);
            })
        });
        let stderr_pump = stderr.map(|mut guest_err| {
            std::thread::spawn(move || {
                let mut host_err = io::stderr();
                let _ = io::copy(&mut guest_err, &mut host_err);
            })
        });

        let mut stdin_closed = false;
        let mut drain_started: Option<Instant> = None;
        let exit_code = loop {
            if !stdin_closed && stdin_eof.load(Ordering::Acquire) {
                stdin_closed = true;
                self.close_process_stdin(&process);
            }
            if let Some(code) = self.process_exit_code(&process)? {
                break code;
            }
            if stop.load(Ordering::Acquire) {
                match drain_started {
                    None => {
                        let sig = wide(r#"{"Signal":0}"#);
                        let _ = self.api.run_op("HcsSignalProcess", 10_000, |op| unsafe {
                            (self.api.signal_process)(process.handle, op, sig.as_ptr())
                        });
                        drain_started = Some(Instant::now());
                    }
                    Some(since) if since.elapsed() >= Duration::from_secs(20) => {
                        self.terminate_process(&process);
                    }
                    Some(_) => {}
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        };

        if let Some(t) = stdout_pump {
            let _ = t.join();
        }
        if let Some(t) = stderr_pump {
            let _ = t.join();
        }
        Ok(exit_code)
    }
}

/// An HCS process handle, closed on drop.
struct OwnedProcess<'a> {
    api: &'a HcsApi,
    handle: HcsProcess,
}

impl Drop for OwnedProcess<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was created by `HcsCreateProcess`.
            unsafe { (self.api.close_process)(self.handle) };
        }
    }
}

/// A process HCS started, with the stdio pipes it was asked to make.
struct StartedProcess<'a> {
    process: OwnedProcess<'a>,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
}

impl Drop for ComputeSystem<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was created by `HcsCreateComputeSystem`.
            unsafe { (self.api.close_system)(self.handle) };
        }
    }
}

/// Create a differencing VHDX parented to an immutable base VHDX via `VirtDisk.dll`.
pub fn create_differencing_vhdx(child: &Path, parent: &Path) -> Result<()> {
    let child_w = wide_path(child);
    let parent_w = wide_path(parent);
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let mut params: CREATE_VIRTUAL_DISK_PARAMETERS = unsafe { std::mem::zeroed() };
    params.Version = CREATE_VIRTUAL_DISK_VERSION_2;
    params.Anonymous = CREATE_VIRTUAL_DISK_PARAMETERS_0 {
        Version2: CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
            UniqueId: unsafe { std::mem::zeroed() },
            MaximumSize: 0,
            BlockSizeInBytes: 0,
            SectorSizeInBytes: 0,
            PhysicalSectorSizeInBytes: 0,
            ParentPath: parent_w.as_ptr(),
            SourcePath: ptr::null(),
            OpenFlags: 0,
            ParentVirtualStorageType: storage_type,
            SourceVirtualStorageType: unsafe { std::mem::zeroed() },
            ResiliencyGuid: unsafe { std::mem::zeroed() },
        },
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: `child_w` and `parent_w` outlive `CreateVirtualDisk`.
    let rc = unsafe {
        CreateVirtualDisk(
            &storage_type,
            child_w.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            ptr::null_mut(),
            CREATE_VIRTUAL_DISK_FLAG_NONE,
            0,
            &params,
            ptr::null(),
            &mut handle,
        )
    };
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
    }
    if rc != ERROR_SUCCESS {
        bail!(
            "CreateVirtualDisk({}, parent {}) failed with Win32 error {rc}",
            child.display(),
            parent.display()
        );
    }
    Ok(())
}

/// Create an empty dynamically expanding VHDX for slot caches or named volumes.
pub fn create_dynamic_vhdx(path: &Path, size_bytes: u64) -> Result<()> {
    let path_w = wide_path(path);
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let mut params: CREATE_VIRTUAL_DISK_PARAMETERS = unsafe { std::mem::zeroed() };
    params.Version = CREATE_VIRTUAL_DISK_VERSION_2;
    params.Anonymous = CREATE_VIRTUAL_DISK_PARAMETERS_0 {
        Version2: CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
            UniqueId: unsafe { std::mem::zeroed() },
            MaximumSize: size_bytes,
            BlockSizeInBytes: 0,
            SectorSizeInBytes: 512,
            PhysicalSectorSizeInBytes: 4096,
            ParentPath: ptr::null(),
            SourcePath: ptr::null(),
            OpenFlags: 0,
            ParentVirtualStorageType: unsafe { std::mem::zeroed() },
            SourceVirtualStorageType: unsafe { std::mem::zeroed() },
            ResiliencyGuid: unsafe { std::mem::zeroed() },
        },
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: `path_w` outlives `CreateVirtualDisk`.
    let rc = unsafe {
        CreateVirtualDisk(
            &storage_type,
            path_w.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            ptr::null_mut(),
            CREATE_VIRTUAL_DISK_FLAG_NONE,
            0,
            &params,
            ptr::null(),
            &mut handle,
        )
    };
    if !handle.is_null() {
        unsafe { CloseHandle(handle) };
    }
    if rc != ERROR_SUCCESS {
        bail!(
            "CreateVirtualDisk({}, {size_bytes} bytes) failed with Win32 error {rc}",
            path.display()
        );
    }
    Ok(())
}

/// Verify HCS host compatibility before booting.
// [spec:ars:req:arrowslit.host.compatibility]
pub fn verify_host_ready() -> Result<()> {
    let _api = HcsApi::load().context("verifying Windows Hyper-V HCS availability")?;
    Ok(())
}

/// HcsCreateProcess failed, so the container's process never started.
#[derive(Debug)]
pub struct ProcessNotStarted {
    hresult: u32,
    detail: String,
}

impl ProcessNotStarted {
    /// The status a shell gives a command it could not run: 127 for one
    /// not found, 126 for one that could not be started.
    // [spec:ars:req:sandbox.run.unreported-exit]
    pub fn status(&self) -> i32 {
        const FILE_NOT_FOUND: u32 = 0x8007_0002;
        const PATH_NOT_FOUND: u32 = 0x8007_0003;
        match self.hresult {
            FILE_NOT_FOUND | PATH_NOT_FOUND => 127,
            _ => 126,
        }
    }
}

impl std::fmt::Display for ProcessNotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HcsCreateProcess failed (HRESULT 0x{:08x}): {}",
            self.hresult, self.detail
        )
    }
}

impl std::error::Error for ProcessNotStarted {}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.run.unreported-exit/test]
    #[test]
    fn unstarted_processes_take_a_shells_status() {
        let failed = |hresult| ProcessNotStarted {
            hresult,
            detail: String::new(),
        };
        assert_eq!(failed(0x8007_0002).status(), 127);
        assert_eq!(failed(0x8007_0003).status(), 127);
        assert_eq!(failed(0x8007_0005).status(), 126);
        assert_eq!(failed(0x8037_0118).status(), 126);
        let err = anyhow::Error::new(failed(0x8007_0002)).context("running the container");
        assert_eq!(
            err.downcast_ref::<ProcessNotStarted>().unwrap().status(),
            127
        );
    }
}
