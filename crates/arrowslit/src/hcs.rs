//! Windows HCS (`computecore.dll`) and Virtual Disk (`virtdisk.dll`) bindings.
//!
//! `computecore.dll` is loaded dynamically at runtime so hosts without the
//! Hyper-V / Containers feature report a clear compatibility error instead of
//! failing at executable load time.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HMODULE, LocalFree};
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
    build_compute_system_document, build_save_state_document, build_scsi_hot_attach_document,
};

type HcsOperation = *mut c_void;
type HcsSystem = *mut c_void;
type HcsProcess = *mut c_void;
type Hresult = i32;

type FnCreateOperation = unsafe extern "system" fn(*const c_void, *const c_void) -> HcsOperation;
type FnCloseOperation = unsafe extern "system" fn(HcsOperation);
type FnWaitOperation = unsafe extern "system" fn(HcsOperation, u32, *mut *mut u16) -> Hresult;
type FnCreateSystem = unsafe extern "system" fn(
    *const u16,
    *const u16,
    HcsOperation,
    *const c_void,
    *mut HcsSystem,
) -> Hresult;
type FnStartSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnShutDownSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnTerminateSystem = unsafe extern "system" fn(HcsSystem, HcsOperation, *const u16) -> Hresult;
type FnModifySystem =
    unsafe extern "system" fn(HcsSystem, *const u16, HcsOperation, *const c_void) -> Hresult;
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
    create_system: FnCreateSystem,
    start_system: FnStartSystem,
    shutdown_system: FnShutDownSystem,
    terminate_system: FnTerminateSystem,
    modify_system: FnModifySystem,
    save_system: FnSaveSystem,
    wait_system: FnWaitSystem,
    close_system: FnCloseSystem,
    create_process: FnCreateProcess,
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
                create_system: sym(module, b"HcsCreateComputeSystem\0")?,
                start_system: sym(module, b"HcsStartComputeSystem\0")?,
                shutdown_system: sym(module, b"HcsShutDownComputeSystem\0")?,
                terminate_system: sym(module, b"HcsTerminateComputeSystem\0")?,
                modify_system: sym(module, b"HcsModifyComputeSystem\0")?,
                save_system: sym(module, b"HcsSaveComputeSystem\0")?,
                wait_system: sym(module, b"HcsWaitForComputeSystemExit\0")?,
                close_system: sym(module, b"HcsCloseComputeSystem\0")?,
                create_process: sym(module, b"HcsCreateProcess\0")?,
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
        let doc = build_compute_system_document(cfg)?;
        if let Some(hv) = &cfg.hyperv {
            apply_boot_dacl(&hv.boot_vhdx, &cfg.vm_id)?;
        }
        if let Some(ctr) = &cfg.container {
            apply_boot_dacl(&ctr.sandbox_folder, &cfg.vm_id)?;
        }
        if let Some(cache) = &cfg.cache_vhdx {
            apply_boot_dacl(cache, &cfg.vm_id)?;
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
        Ok(ComputeSystem { api: self, handle })
    }
}

/// Active HCS compute system handle; closed automatically on drop.
// [spec:ars:req:arrowslit.executor.process]
pub struct ComputeSystem<'a> {
    api: &'a HcsApi,
    handle: HcsSystem,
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
                (self.api.modify_system)(self.handle, payload_w.as_ptr(), op, ptr::null())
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
        // HCS_E_OPERATION_TIMEOUT = 0x80370109
        if hr as u32 == 0x8037_0109 {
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

    /// Launch one process inside a `windows-container` compute system.
    pub fn exec_process(&self, process_params_json: &str) -> Result<()> {
        let params_w = wide(process_params_json);
        let mut proc_handle: HcsProcess = ptr::null_mut();
        self.api.run_op("HcsCreateProcess", 60_000, |op| unsafe {
            (self.api.create_process)(
                self.handle,
                params_w.as_ptr(),
                op,
                ptr::null(),
                &mut proc_handle,
            )
        })?;
        if !proc_handle.is_null() {
            // SAFETY: `proc_handle` was allocated by `HcsCreateProcess`.
            unsafe { (self.api.close_process)(proc_handle) };
        }
        Ok(())
    }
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
