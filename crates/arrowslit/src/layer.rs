//! Windows container layer extraction metadata (privileges, security
//! descriptors, reparse points, symlinks, hardlinks) and `vmcompute.dll`
//! container layer lifecycle (`ProcessBaseImage`, `ProcessUtilityImage`,
//! `ImportLayer`, `CreateSandboxLayer`, `DestroyLayer`).

use std::path::Path;

use anyhow::{Result, ensure};

pub const BACKUP_DATA: u32 = 1;
pub const BACKUP_EA_DATA: u32 = 2;
pub const BACKUP_SECURITY_DATA: u32 = 3;
pub const BACKUP_REPARSE_DATA: u32 = 8;
pub const STREAM_CONTAINS_SECURITY: u32 = 2;

/// Convert an absolute Windows drive path (`C:\...`) into an extended-length
/// `\\?\C:\...` path so Win32 file APIs work past `MAX_PATH` (260 chars), such
/// as `Windows\System32\catroot\{GUID}\*.cat`.
pub fn extended_length_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('/', "\\");
    if normalized.starts_with(r"\\?\") || normalized.starts_with(r"\\.\") {
        normalized
    } else if normalized.len() >= 3
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
        && normalized.as_bytes()[2] == b'\\'
    {
        format!(r"\\?\{normalized}")
    } else {
        normalized
    }
}

/// Encode `(name, value)` NTFS Extended Attribute pairs into a contiguous
/// 4-byte-aligned `FILE_FULL_EA_INFORMATION` buffer for `BackupWrite`.
pub fn encode_ea_buffer(eas: &[(String, Vec<u8>)]) -> Vec<u8> {
    let valid: Vec<(&[u8], &[u8])> = eas
        .iter()
        .filter_map(|(name, value)| {
            let nb = name.as_bytes();
            if nb.is_empty() || nb.len() > u8::MAX as usize || value.len() > u16::MAX as usize {
                None
            } else {
                Some((nb, value.as_slice()))
            }
        })
        .collect();
    let mut ea_buf = Vec::new();
    for (idx, (name_bytes, value)) in valid.iter().enumerate() {
        let is_last = idx + 1 == valid.len();
        let entry_len = 8 + name_bytes.len() + 1 + value.len();
        let padded_len = if is_last {
            entry_len
        } else {
            (entry_len + 3) & !3
        };
        let next_offset = if is_last { 0u32 } else { padded_len as u32 };
        ea_buf.extend_from_slice(&next_offset.to_le_bytes());
        ea_buf.push(0);
        ea_buf.push(name_bytes.len() as u8);
        ea_buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        ea_buf.extend_from_slice(name_bytes);
        ea_buf.push(0);
        ea_buf.extend_from_slice(value);
        ea_buf.resize(ea_buf.len() + (padded_len - entry_len), 0);
    }
    ea_buf
}

/// Wrap `payload` in a 20-byte `WIN32_STREAM_ID` header for `BackupWrite`.
pub fn encode_backup_stream(stream_id: u32, attributes: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20 + payload.len());
    buf.extend_from_slice(&backup_stream_header(
        stream_id,
        attributes,
        payload.len() as u64,
    ));
    buf.extend_from_slice(payload);
    buf
}

/// A `WIN32_STREAM_ID` header alone, for a payload of `size` bytes streamed
/// after it rather than held in memory.
pub fn backup_stream_header(stream_id: u32, attributes: u32, size: u64) -> [u8; 20] {
    let mut header = [0u8; 20];
    header[0..4].copy_from_slice(&stream_id.to_le_bytes());
    header[4..8].copy_from_slice(&attributes.to_le_bytes());
    header[8..16].copy_from_slice(&size.to_le_bytes());
    header
}

/// `IO_REPARSE_TAG_SYMLINK` or `IO_REPARSE_TAG_MOUNT_POINT` data naming
/// `target`, laid out as go-winio's `EncodeReparsePoint` lays out a tar
/// symlink's: a symlink not rooted at a drive, `\\?\` or UNC path is relative.
pub fn encode_link_reparse(target: &str, mount_point: bool) -> Result<Vec<u8>> {
    let target = target.replace('/', "\\");
    let bytes = target.as_bytes();
    let (substitute, relative) = if let Some(rest) = target.strip_prefix(r"\\?\") {
        (format!(r"\??\{rest}"), false)
    } else if let Some(rest) = target.strip_prefix(r"\\") {
        (format!(r"\??\UNC\{rest}"), false)
    } else if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (format!(r"\??\{target}"), false)
    } else {
        (target.clone(), true)
    };
    let wide = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (substitute, print) = (wide(&substitute), wide(&target));
    let (tag, flags): (u32, &[u8]) = if mount_point {
        (0xA000_0003, &[])
    } else {
        (0xA000_000C, if relative { &[1, 0, 0, 0] } else { &[0; 4] })
    };
    let length = 8 + flags.len() + substitute.len() + print.len();
    ensure!(
        8 + length <= 16 * 1024,
        "link target {target:?} is too long for a reparse point"
    );
    let mut buf = Vec::with_capacity(8 + length);
    buf.extend_from_slice(&tag.to_le_bytes());
    for field in [
        length,
        0,
        0,
        substitute.len() - 2,
        substitute.len(),
        print.len() - 2,
    ] {
        buf.extend_from_slice(&(field as u16).to_le_bytes());
    }
    buf.extend_from_slice(flags);
    buf.extend_from_slice(&substitute);
    buf.extend_from_slice(&print);
    Ok(buf)
}

#[cfg(windows)]
mod win {
    use std::ffi::{OsStr, c_void};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use anyhow::{Context, Result, bail, ensure};
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE, LUID, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CreateHardLinkW, CreateSymbolicLinkW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
        FileDispositionInfoEx, OPEN_EXISTING, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE,
        SYMBOLIC_LINK_FLAG_DIRECTORY, SetFileInformationByHandle,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{
        BACKUP_EA_DATA, BACKUP_SECURITY_DATA, STREAM_CONTAINS_SECURITY, encode_backup_stream,
        encode_ea_buffer, extended_length_path,
    };

    type Hresult = i32;

    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    const SDDL_REVISION_1: u32 = 1;
    const DRIVER_FLAVOUR_FILTER: i32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn BackupWrite(
            hfile: HANDLE,
            lpbuffer: *const u8,
            nnumberofbytestowrite: u32,
            lpnumberofbyteswritten: *mut u32,
            babort: i32,
            bprocesssecurity: i32,
            lpcontext: *mut *mut c_void,
        ) -> i32;
    }

    #[repr(C)]
    struct DriverInfo {
        flavour: i32,
        home_dir: *const u16,
    }

    #[repr(C)]
    struct LayerDescriptor {
        layer_id: [u8; 16],
        flags: u32,
        path: *const u16,
    }

    type FnProcessImage = unsafe extern "system" fn(*const u16) -> Hresult;
    type FnImportLayer = unsafe extern "system" fn(
        *const DriverInfo,
        *const u16,
        *const u16,
        *const LayerDescriptor,
        u32,
    ) -> Hresult;
    type FnCreateSandboxLayer = unsafe extern "system" fn(
        *const DriverInfo,
        *const u16,
        *const u16,
        *const LayerDescriptor,
        u32,
    ) -> Hresult;
    /// `DestroyLayer`, `ActivateLayer`, `UnprepareLayer` and `DeactivateLayer`.
    type FnLayerOp = unsafe extern "system" fn(*const DriverInfo, *const u16) -> Hresult;
    type FnPrepareLayer = unsafe extern "system" fn(
        *const DriverInfo,
        *const u16,
        *const LayerDescriptor,
        u32,
    ) -> Hresult;
    type FnGetLayerMountPath =
        unsafe extern "system" fn(*const DriverInfo, *const u16, *mut usize, *mut u16) -> Hresult;

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    struct VmComputeStorage {
        _module: HMODULE,
        process_base: FnProcessImage,
        process_utility: FnProcessImage,
        import_layer: FnImportLayer,
        create_sandbox: FnCreateSandboxLayer,
        destroy_layer: FnLayerOp,
        activate_layer: FnLayerOp,
        prepare_layer: FnPrepareLayer,
        get_layer_mount_path: FnGetLayerMountPath,
        unprepare_layer: FnLayerOp,
        deactivate_layer: FnLayerOp,
    }

    impl VmComputeStorage {
        fn load() -> Result<Self> {
            let dll = wide("vmcompute.dll");
            let module = unsafe { LoadLibraryW(dll.as_ptr()) };
            if module.is_null() {
                bail!(
                    "vmcompute.dll is unavailable (enable Containers Windows feature): {}",
                    io::Error::last_os_error()
                );
            }
            unsafe fn sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
                let p = unsafe { GetProcAddress(module, name.as_ptr()) };
                if p.is_none() {
                    bail!(
                        "vmcompute.dll missing export {}",
                        String::from_utf8_lossy(name)
                    );
                }
                Ok(unsafe { std::mem::transmute_copy(&p) })
            }
            // SAFETY: signatures match Microsoft's `vmcompute.dll` storage exports.
            unsafe {
                Ok(Self {
                    _module: module,
                    process_base: sym(module, b"ProcessBaseImage\0")?,
                    process_utility: sym(module, b"ProcessUtilityImage\0")?,
                    import_layer: sym(module, b"ImportLayer\0")?,
                    create_sandbox: sym(module, b"CreateSandboxLayer\0")?,
                    destroy_layer: sym(module, b"DestroyLayer\0")?,
                    activate_layer: sym(module, b"ActivateLayer\0")?,
                    prepare_layer: sym(module, b"PrepareLayer\0")?,
                    get_layer_mount_path: sym(module, b"GetLayerMountPath\0")?,
                    unprepare_layer: sym(module, b"UnprepareLayer\0")?,
                    deactivate_layer: sym(module, b"DeactivateLayer\0")?,
                })
            }
        }
    }

    /// Enable Windows backup/restore/security privileges on the current process
    /// token so OCI container layer extraction can restore arbitrary ACLs and
    /// ownership (`MSWINDOWS.rawsd`). Best-effort for unprivileged test contexts.
    pub fn enable_backup_restore_privileges() {
        let mut token: HANDLE = ptr::null_mut();
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        };
        if ok == 0 || token.is_null() {
            return;
        }
        for name in [
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeSecurityPrivilege",
            "SeTakeOwnershipPrivilege",
        ] {
            let name_w = wide(name);
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            if unsafe { LookupPrivilegeValueW(ptr::null(), name_w.as_ptr(), &mut luid) } == 0 {
                continue;
            }
            let mut tp: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            unsafe {
                AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut());
            }
        }
        unsafe { CloseHandle(token) };
    }

    pub fn create_symlink(path: &Path, target: &str, is_dir: bool) -> Result<()> {
        let path_w = wide(&extended_length_path(path));
        let target_w = wide(&target.replace('/', "\\"));
        let mut flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
        if is_dir {
            flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
        }
        let ok = unsafe { CreateSymbolicLinkW(path_w.as_ptr(), target_w.as_ptr(), flags) };
        if !ok {
            bail!(
                "CreateSymbolicLinkW({}, {target:?}) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn create_hardlink(path: &Path, existing: &Path) -> Result<()> {
        let path_w = wide(&extended_length_path(path));
        let existing_w = wide(&extended_length_path(existing));
        let ok = unsafe { CreateHardLinkW(path_w.as_ptr(), existing_w.as_ptr(), ptr::null()) };
        if ok == 0 {
            bail!(
                "CreateHardLinkW({}, {}) failed: {}",
                path.display(),
                existing.display(),
                io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn write_backup_stream(
        handle: HANDLE,
        buf: &[u8],
        process_security: bool,
        label: &str,
        path: &Path,
    ) -> Result<()> {
        let mut written: u32 = 0;
        let mut ctx: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            BackupWrite(
                handle,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                0,
                i32::from(process_security),
                &mut ctx,
            )
        };
        let err = (ok == 0).then(io::Error::last_os_error);
        if !ctx.is_null() {
            let mut dummy: u32 = 0;
            unsafe { BackupWrite(handle, ptr::null(), 0, &mut dummy, 1, 0, &mut ctx) };
        }
        if let Some(err) = err {
            bail!("BackupWrite({}, {label}) failed: {err}", path.display());
        }
        Ok(())
    }

    /// Restore a raw self-relative Windows `SECURITY_DESCRIPTOR` (`MSWINDOWS.rawsd`)
    /// onto `path` using `BackupWrite` with `BACKUP_SECURITY_DATA`.
    pub fn apply_raw_security_descriptor(path: &Path, raw_sd: &[u8]) -> Result<()> {
        if raw_sd.is_empty() {
            return Ok(());
        }
        let path_w = wide(&extended_length_path(path));
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        // Try with SACL access first; fall back to DACL+OWNER if SACL privilege is absent.
        let mut handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY,
                share,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    WRITE_DAC | WRITE_OWNER,
                    share,
                    ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    ptr::null_mut(),
                )
            };
        }
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, security) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        let buf = encode_backup_stream(BACKUP_SECURITY_DATA, STREAM_CONTAINS_SECURITY, raw_sd);
        let res = write_backup_stream(handle, &buf, true, "security", path);
        unsafe { CloseHandle(handle) };
        res
    }

    /// The self-relative security descriptor an SDDL string describes.
    pub fn sddl_to_security_descriptor(sddl: &str) -> Result<Vec<u8>> {
        let sddl_w = wide(sddl);
        let mut sd_ptr: *mut c_void = ptr::null_mut();
        let mut sd_len: u32 = 0;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                &mut sd_len,
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            bail!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW({sddl:?}) failed: {}",
                io::Error::last_os_error()
            );
        }
        let raw =
            unsafe { std::slice::from_raw_parts(sd_ptr as *const u8, sd_len as usize).to_vec() };
        unsafe { LocalFree(sd_ptr) };
        Ok(raw)
    }

    /// Deletes the entry at `path` itself, read-only or not, without following
    /// it when it is a reparse point. A directory must be empty.
    pub fn delete_entry(path: &Path) -> Result<()> {
        let path_w = wide(&extended_length_path(path));
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, delete) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfoEx,
                (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        let err = (ok == 0).then(io::Error::last_os_error);
        unsafe { CloseHandle(handle) };
        if let Some(err) = err {
            bail!("deleting {} failed: {err}", path.display());
        }
        Ok(())
    }

    pub fn read_reparse_point(path: &Path) -> Result<Vec<u8>> {
        let path_w = wide(&extended_length_path(path));
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, reparse) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        // MAXIMUM_REPARSE_DATA_BUFFER_SIZE.
        let mut data = vec![0u8; 16 * 1024];
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_REPARSE_POINT,
                ptr::null(),
                0,
                data.as_mut_ptr() as *mut c_void,
                data.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        let err = (ok == 0).then(io::Error::last_os_error);
        unsafe { CloseHandle(handle) };
        if let Some(err) = err {
            bail!("FSCTL_GET_REPARSE_POINT({}) failed: {err}", path.display());
        }
        data.truncate(returned as usize);
        Ok(data)
    }

    pub fn apply_reparse_point(path: &Path, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let path_w = wide(&extended_length_path(path));
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, reparse) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        let err = (ok == 0).then(io::Error::last_os_error);
        unsafe { CloseHandle(handle) };
        if let Some(err) = err {
            bail!("FSCTL_SET_REPARSE_POINT({}) failed: {err}", path.display());
        }
        Ok(())
    }

    /// Restore NTFS Extended Attributes (`MSWINDOWS.xattr.*`, including
    /// `$CI.CATALOGHINT` for Code Integrity) onto `path` via `BackupWrite`.
    pub fn apply_extended_attributes(path: &Path, eas: &[(String, Vec<u8>)]) -> Result<()> {
        let ea_buf = encode_ea_buffer(eas);
        if ea_buf.is_empty() {
            return Ok(());
        }
        let path_w = wide(&extended_length_path(path));
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, ea) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        let buf = encode_backup_stream(BACKUP_EA_DATA, 0, &ea_buf);
        let res = write_backup_stream(handle, &buf, false, "ea", path);
        unsafe { CloseHandle(handle) };
        res
    }

    /// Sets attributes through a handle opened on `path` itself: on a link they
    /// land on the link, never on what it names.
    // [spec:ars:req:arrowslit.images.extraction-confinement]
    pub fn apply_file_attributes(path: &Path, attrs: u32) -> Result<()> {
        let cleaned = attrs & !(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT);
        let value = if cleaned == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleaned
        };
        let path_w = wide(&extended_length_path(path));
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!(
                "CreateFileW({}, attributes) failed: {}",
                path.display(),
                io::Error::last_os_error()
            );
        }
        // Zero timestamps leave the existing ones in place.
        let info = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: value,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&info as *const FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        let err = (ok == 0).then(io::Error::last_os_error);
        unsafe { CloseHandle(handle) };
        if let Some(err) = err {
            bail!(
                "SetFileInformationByHandle({}, 0x{value:x}) failed: {err}",
                path.display()
            );
        }
        Ok(())
    }

    fn build_layer_descriptors(paths: &[PathBuf]) -> (Vec<Vec<u16>>, Vec<LayerDescriptor>) {
        let mut wide_paths = Vec::with_capacity(paths.len());
        let mut guids = Vec::with_capacity(paths.len());
        for p in paths {
            wide_paths.push(wide_path(p));
            guids.push(crate::hcs_schema::layer_guid_bytes(p));
        }
        let descs = wide_paths
            .iter()
            .zip(guids)
            .map(|(w, guid)| LayerDescriptor {
                layer_id: guid,
                flags: 0,
                path: w.as_ptr(),
            })
            .collect();
        (wide_paths, descs)
    }

    /// Finalize an extracted Windows OCI base OS layer (`Hives\*_BASE`,
    /// `blank*.vhdx`, `layout`) and its `UtilityVM` image (`SystemTemplate*.vhdx`)
    /// via `vmcompute.dll`.
    pub fn process_base_layer(layer_dir: &Path) -> Result<()> {
        let api = VmComputeStorage::load()?;
        let layer_w = wide_path(layer_dir);
        let hr = unsafe { (api.process_base)(layer_w.as_ptr()) };
        if hr < 0 {
            bail!(
                "ProcessBaseImage({}) failed (HRESULT 0x{:08x})",
                layer_dir.display(),
                hr as u32
            );
        }
        let uvm_dir = layer_dir.join("UtilityVM");
        if uvm_dir.is_dir() {
            process_utility_image(&uvm_dir)?;
        }
        Ok(())
    }

    /// Finalize the utility VM image at `uvm_dir` (`SystemTemplate*.vhdx`
    /// from its `Files`) via `vmcompute.dll`.
    pub fn process_utility_image(uvm_dir: &Path) -> Result<()> {
        let api = VmComputeStorage::load()?;
        let uvm_w = wide_path(uvm_dir);
        let hr = unsafe { (api.process_utility)(uvm_w.as_ptr()) };
        if hr < 0 {
            bail!(
                "ProcessUtilityImage({}) failed (HRESULT 0x{:08x})",
                uvm_dir.display(),
                hr as u32
            );
        }
        Ok(())
    }

    /// Import a Windows OCI child/delta layer from `source_dir` into
    /// `home_dir\layer_name` on top of `parent_layers` (ordered top-to-base).
    pub fn import_child_layer(
        home_dir: &Path,
        layer_name: &str,
        source_dir: &Path,
        parent_layers: &[PathBuf],
    ) -> Result<()> {
        let api = VmComputeStorage::load()?;
        let home_w = wide_path(home_dir);
        let name_w = wide(layer_name);
        let src_w = wide_path(source_dir);
        let (_keep, descs) = build_layer_descriptors(parent_layers);
        let di = DriverInfo {
            flavour: DRIVER_FLAVOUR_FILTER,
            home_dir: home_w.as_ptr(),
        };
        let hr = unsafe {
            (api.import_layer)(
                &di,
                name_w.as_ptr(),
                src_w.as_ptr(),
                descs.as_ptr(),
                descs.len() as u32,
            )
        };
        if hr < 0 {
            bail!(
                "ImportLayer({}\\{layer_name}) failed (HRESULT 0x{:08x})",
                home_dir.display(),
                hr as u32
            );
        }
        Ok(())
    }

    /// Create a per-boot writable container sandbox folder (`home_dir\sandbox_name`
    /// with `sandbox.vhdx`) on top of `parent_layers` (ordered top-to-base).
    pub fn create_sandbox_layer(
        home_dir: &Path,
        sandbox_name: &str,
        parent_layers: &[PathBuf],
    ) -> Result<()> {
        let api = VmComputeStorage::load()?;
        let parent = parent_layers
            .first()
            .context("create_sandbox_layer requires at least one parent layer")?;
        let home_w = wide_path(home_dir);
        let name_w = wide(sandbox_name);
        let parent_w = wide_path(parent);
        let (_keep, descs) = build_layer_descriptors(parent_layers);
        let di = DriverInfo {
            flavour: DRIVER_FLAVOUR_FILTER,
            home_dir: home_w.as_ptr(),
        };
        let hr = unsafe {
            (api.create_sandbox)(
                &di,
                name_w.as_ptr(),
                parent_w.as_ptr(),
                descs.as_ptr(),
                descs.len() as u32,
            )
        };
        if hr < 0 {
            bail!(
                "CreateSandboxLayer({}\\{sandbox_name}) failed (HRESULT 0x{:08x})",
                home_dir.display(),
                hr as u32
            );
        }
        Ok(())
    }

    /// A sandbox layer activated and prepared over its parents, as hcsshim
    /// mounts a process-isolated container's layers: its volume is the
    /// container's root. Dropping it unprepares and deactivates the layer, so
    /// it must outlive the compute system.
    pub struct LayerMount {
        api: VmComputeStorage,
        home_w: Vec<u16>,
        name_w: Vec<u16>,
        prepared: bool,
        volume: String,
    }

    impl LayerMount {
        /// The `\\?\Volume{GUID}\` path the layers are mounted at.
        pub fn volume_path(&self) -> &str {
            &self.volume
        }

        fn driver_info(&self) -> DriverInfo {
            DriverInfo {
                flavour: DRIVER_FLAVOUR_FILTER,
                home_dir: self.home_w.as_ptr(),
            }
        }

        fn mount_path(&self) -> Result<String> {
            let di = self.driver_info();
            let get = self.api.get_layer_mount_path;
            let mut len = 0usize;
            let hr = unsafe { get(&di, self.name_w.as_ptr(), &mut len, ptr::null_mut()) };
            ensure!(
                hr >= 0 && len > 0,
                "GetLayerMountPath failed (HRESULT 0x{:08x})",
                hr as u32
            );
            let mut buf = vec![0u16; len];
            let hr = unsafe { get(&di, self.name_w.as_ptr(), &mut len, buf.as_mut_ptr()) };
            ensure!(
                hr >= 0,
                "GetLayerMountPath failed (HRESULT 0x{:08x})",
                hr as u32
            );
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Ok(String::from_utf16_lossy(&buf[..end]))
        }
    }

    impl Drop for LayerMount {
        fn drop(&mut self) {
            let di = self.driver_info();
            unsafe {
                if self.prepared {
                    (self.api.unprepare_layer)(&di, self.name_w.as_ptr());
                }
                (self.api.deactivate_layer)(&di, self.name_w.as_ptr());
            }
        }
    }

    /// Mounts a process-isolated container's root: the sandbox layer
    /// `sandbox_folder` over `parent_layers` (top first), whose IDs must be
    /// the ones the layers were imported against.
    pub fn mount_layers(sandbox_folder: &Path, parent_layers: &[PathBuf]) -> Result<LayerMount> {
        let (home, name) = sandbox_folder
            .parent()
            .zip(sandbox_folder.file_name())
            .with_context(|| format!("{} is not a layer folder", sandbox_folder.display()))?;
        let api = VmComputeStorage::load()?;
        let (home_w, name_w) = (wide_path(home), wide_path(Path::new(name)));
        let di = DriverInfo {
            flavour: DRIVER_FLAVOUR_FILTER,
            home_dir: home_w.as_ptr(),
        };
        let hr = unsafe { (api.activate_layer)(&di, name_w.as_ptr()) };
        if hr < 0 {
            bail!(
                "ActivateLayer({}) failed (HRESULT 0x{:08x})",
                sandbox_folder.display(),
                hr as u32
            );
        }
        let mut mount = LayerMount {
            api,
            home_w,
            name_w,
            prepared: false,
            volume: String::new(),
        };
        let (_keep, descs) = build_layer_descriptors(parent_layers);
        let di = mount.driver_info();
        let hr = unsafe {
            (mount.api.prepare_layer)(
                &di,
                mount.name_w.as_ptr(),
                descs.as_ptr(),
                descs.len() as u32,
            )
        };
        if hr < 0 {
            bail!(
                "PrepareLayer({}) failed (HRESULT 0x{:08x})",
                sandbox_folder.display(),
                hr as u32
            );
        }
        mount.prepared = true;
        mount.volume = mount.mount_path()?;
        Ok(mount)
    }

    pub fn destroy_layer(home_dir: &Path, layer_name: &str) -> Result<()> {
        let api = VmComputeStorage::load()?;
        let home_w = wide_path(home_dir);
        let name_w = wide(layer_name);
        let di = DriverInfo {
            flavour: DRIVER_FLAVOUR_FILTER,
            home_dir: home_w.as_ptr(),
        };
        let hr = unsafe { (api.destroy_layer)(&di, name_w.as_ptr()) };
        if hr < 0 {
            bail!(
                "DestroyLayer({}\\{layer_name}) failed (HRESULT 0x{:08x})",
                home_dir.display(),
                hr as u32
            );
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::{
    LayerMount, apply_extended_attributes, apply_file_attributes, apply_raw_security_descriptor,
    apply_reparse_point, create_hardlink, create_sandbox_layer, create_symlink, delete_entry,
    destroy_layer, enable_backup_restore_privileges, import_child_layer, mount_layers,
    process_base_layer, process_utility_image, read_reparse_point, sddl_to_security_descriptor,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_length_path_prefixes_drive_paths_only() {
        assert_eq!(
            extended_length_path(Path::new(r"C:\ProgramData\a\b.cat")),
            r"\\?\C:\ProgramData\a\b.cat"
        );
        assert_eq!(
            extended_length_path(Path::new("C:/ProgramData/a/b.cat")),
            r"\\?\C:\ProgramData\a\b.cat"
        );
        assert_eq!(
            extended_length_path(Path::new(r"\\?\C:\already\prefixed")),
            r"\\?\C:\already\prefixed"
        );
        assert_eq!(
            extended_length_path(Path::new(r"\\.\pipe\arsonist")),
            r"\\.\pipe\arsonist"
        );
        assert_eq!(
            extended_length_path(Path::new("relative/layer/file")),
            r"relative\layer\file"
        );
    }

    #[test]
    fn encode_ea_buffer_aligns_chained_entries() {
        assert!(encode_ea_buffer(&[]).is_empty());
        assert!(encode_ea_buffer(&[("".into(), vec![1])]).is_empty());

        let eas = vec![
            ("$CI.CATALOGHINT".into(), b"abc".to_vec()),
            ("K".into(), b"xy".to_vec()),
        ];
        let buf = encode_ea_buffer(&eas);
        // First entry: 8 + 15 + 1 + 3 = 27 -> padded to 28.
        let next0 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        assert_eq!(next0, 28);
        assert_eq!(buf[4], 0);
        assert_eq!(buf[5], 15);
        assert_eq!(u16::from_le_bytes(buf[6..8].try_into().unwrap()), 3);
        assert_eq!(&buf[8..23], b"$CI.CATALOGHINT");
        assert_eq!(buf[23], 0);
        assert_eq!(&buf[24..27], b"abc");
        assert_eq!(buf[27], 0);

        // Second (last) entry: NextEntryOffset == 0, 8 + 1 + 1 + 2 = 12 bytes.
        let second = &buf[28..];
        assert_eq!(second.len(), 12);
        assert_eq!(u32::from_le_bytes(second[0..4].try_into().unwrap()), 0);
        assert_eq!(second[5], 1);
        assert_eq!(u16::from_le_bytes(second[6..8].try_into().unwrap()), 2);
        assert_eq!(&second[8..10], b"K\0");
        assert_eq!(&second[10..12], b"xy");
    }

    #[test]
    fn link_reparse_data_matches_go_winio_layout() {
        let wide = |text: &str| -> Vec<u8> {
            text.encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let field = |buf: &[u8], at: usize| u16::from_le_bytes([buf[at], buf[at + 1]]);
        for (target, mount_point, tag, flags, substitute, print) in [
            (
                "../a.dll",
                false,
                0xA000_000Cu32,
                Some(1u32),
                r"..\a.dll",
                r"..\a.dll",
            ),
            (r"C:\x", false, 0xA000_000C, Some(0), r"\??\C:\x", r"C:\x"),
            (
                r"\\srv\share",
                false,
                0xA000_000C,
                Some(0),
                r"\??\UNC\srv\share",
                r"\\srv\share",
            ),
            (r"C:\x", true, 0xA000_0003, None, r"\??\C:\x", r"C:\x"),
        ] {
            let buf = encode_link_reparse(target, mount_point).unwrap();
            let (substitute, print) = (wide(substitute), wide(print));
            let names = 16 + flags.map_or(0, |_| 4);
            assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), tag);
            assert_eq!(usize::from(field(&buf, 4)), buf.len() - 8, "{target}");
            assert_eq!(field(&buf, 6), 0);
            assert_eq!(usize::from(field(&buf, 8)), 0);
            assert_eq!(usize::from(field(&buf, 10)), substitute.len() - 2);
            assert_eq!(usize::from(field(&buf, 12)), substitute.len());
            assert_eq!(usize::from(field(&buf, 14)), print.len() - 2);
            if let Some(flags) = flags {
                assert_eq!(u32::from_le_bytes(buf[16..20].try_into().unwrap()), flags);
            }
            assert_eq!(
                buf[names..names + substitute.len()],
                substitute[..],
                "{target}"
            );
            assert_eq!(buf[names + substitute.len()..], print[..], "{target}");
        }
        assert!(encode_link_reparse(&"x".repeat(9000), false).is_err());
    }

    #[test]
    fn encode_backup_stream_writes_twenty_byte_header() {
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let frame = encode_backup_stream(BACKUP_SECURITY_DATA, STREAM_CONTAINS_SECURITY, &payload);
        assert_eq!(frame.len(), 24);
        assert_eq!(
            u32::from_le_bytes(frame[0..4].try_into().unwrap()),
            BACKUP_SECURITY_DATA
        );
        assert_eq!(
            u32::from_le_bytes(frame[4..8].try_into().unwrap()),
            STREAM_CONTAINS_SECURITY
        );
        assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(frame[16..20].try_into().unwrap()), 0);
        assert_eq!(&frame[20..24], &payload);

        let ea_frame = encode_backup_stream(BACKUP_EA_DATA, 0, b"12345");
        assert_eq!(
            u32::from_le_bytes(ea_frame[0..4].try_into().unwrap()),
            BACKUP_EA_DATA
        );
        assert_eq!(i64::from_le_bytes(ea_frame[8..16].try_into().unwrap()), 5);
        assert_eq!(&ea_frame[20..], b"12345");
    }
}
