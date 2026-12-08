//! Per-VM identity and NTFS DACL confinement for Arrowslit boots.
//!
//! Hyper-V isolates every compute system inside `vmwp.exe` under the virtual
//! account `NT VIRTUAL MACHINE\<VM-GUID>` whose SID is deterministically
//! derived from the VM GUID (`S-1-5-83-1-<d1>-<d2>-<d3>-<d4>`).

use anyhow::Result;

use crate::validate_uuid;

pub fn vm_account_name(vm_id: &str) -> String {
    format!(r"NT VIRTUAL MACHINE\{vm_id}")
}

/// Derive the Windows virtual-machine SID (`S-1-5-83-1-…`) from a VM GUID.
// [spec:ars:req:arrowslit.confinement.identity]
pub fn vm_sid_string(vm_id: &str) -> Result<String> {
    validate_uuid(vm_id)?;
    let hex: String = vm_id.chars().filter(|c| *c != '-').collect();
    let d1 = u32::from_str_radix(&hex[0..8], 16)?;
    let d2 = u32::from_str_radix(&hex[8..16], 16)?;
    let d3 = u32::from_str_radix(&hex[16..24], 16)?;
    let d4 = u32::from_str_radix(&hex[24..32], 16)?;
    Ok(format!("S-1-5-83-1-{d1}-{d2}-{d3}-{d4}"))
}

/// Protected NTFS DACL granting full control only to SYSTEM, Administrators,
/// and the specific boot's `NT VIRTUAL MACHINE\<VM-GUID>` SID.
// [spec:ars:req:arrowslit.confinement.identity]
pub fn boot_path_sddl(vm_id: &str) -> Result<String> {
    let sid = vm_sid_string(vm_id)?;
    Ok(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
    ))
}

/// Apply the per-boot NTFS DACL to a file or directory on Windows.
// [spec:ars:req:arrowslit.confinement.identity]
#[cfg(windows)]
pub fn apply_boot_dacl(path: &std::path::Path, vm_id: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use anyhow::{Context, bail};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let sddl = boot_path_sddl(vm_id)?;
    let sddl_w: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `sd` is freed via `LocalFree`.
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
            std::io::Error::last_os_error()
        );
    }

    let result = (|| -> Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor allocated by Windows.
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
            bail!(
                "GetSecurityDescriptorDacl failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: `path_w` is NUL-terminated UTF-16 and `dacl` is owned by `sd`.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            bail!(
                "SetNamedSecurityInfoW({}) failed with Win32 error {status}",
                path.display()
            );
        }
        Ok(())
    })()
    .with_context(|| format!("applying VM DACL to {}", path.display()));

    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe { LocalFree(sd) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.confinement.identity/test]
    #[test]
    fn per_vm_sid_scopes_protected_dacl() {
        let vm_a = "11111111-2222-4333-8444-555555555555";
        let vm_b = "99999999-2222-4333-8444-555555555555";
        let sid_a = vm_sid_string(vm_a).unwrap();
        let sid_b = vm_sid_string(vm_b).unwrap();
        assert!(sid_a.starts_with("S-1-5-83-1-"));
        assert_ne!(sid_a, sid_b);
        assert_eq!(vm_account_name(vm_a), format!(r"NT VIRTUAL MACHINE\{vm_a}"));

        let dacl = boot_path_sddl(vm_a).unwrap();
        assert!(dacl.starts_with("D:P("));
        assert!(dacl.contains(&format!("(A;OICI;FA;;;{sid_a})")));
        assert!(!dacl.contains("WD"));
        assert!(!dacl.contains(&sid_b));
        assert!(boot_path_sddl("invalid").is_err());
    }
}
