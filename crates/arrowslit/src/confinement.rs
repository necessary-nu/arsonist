//! Per-VM identity and NTFS DACL confinement for Arrowslit boots.
//!
//! Hyper-V isolates every compute system inside `vmwp.exe` under the virtual
//! account `NT VIRTUAL MACHINE\<VM-GUID>` whose SID is deterministically
//! derived from the four little-endian `u32` words of the binary Windows GUID
//! (`S-1-5-83-1-<s1>-<s2>-<s3>-<s4>`).

use anyhow::Result;

use crate::parse_guid_bytes;

/// Well-known group SID for `NT VIRTUAL MACHINE\Virtual Machines`.
pub const VIRTUAL_MACHINES_GROUP_SID: &str = "S-1-5-83-0";

pub fn vm_account_name(vm_id: &str) -> String {
    format!(r"NT VIRTUAL MACHINE\{vm_id}")
}

/// Derive the Windows virtual-machine SID (`S-1-5-83-1-…`) from a VM GUID.
// [spec:ars:req:arrowslit.confinement.identity+1]
pub fn vm_sid_string(vm_id: &str) -> Result<String> {
    let g = parse_guid_bytes(vm_id)?;
    let s1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let s2 = u32::from_le_bytes([g[4], g[5], g[6], g[7]]);
    let s3 = u32::from_le_bytes([g[8], g[9], g[10], g[11]]);
    let s4 = u32::from_le_bytes([g[12], g[13], g[14], g[15]]);
    Ok(format!("S-1-5-83-1-{s1}-{s2}-{s3}-{s4}"))
}

/// Protected NTFS DACL granting full control only to SYSTEM, Administrators,
/// and the specific boot's `NT VIRTUAL MACHINE\<VM-GUID>` SID.
// [spec:ars:req:arrowslit.confinement.identity+1]
pub fn boot_path_sddl(vm_id: &str) -> Result<String> {
    let sid = vm_sid_string(vm_id)?;
    Ok(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
    ))
}

/// Protected NTFS DACL for immutable base/snapshot VHDXs: full control for
/// SYSTEM and Administrators, read-only for `NT VIRTUAL MACHINE\Virtual Machines`.
pub fn readonly_base_sddl() -> &'static str {
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;S-1-5-83-0)"
}

/// Apply the per-boot NTFS DACL to a file or directory on Windows.
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn apply_boot_dacl(path: &std::path::Path, vm_id: &str) -> Result<()> {
    let sddl = boot_path_sddl(vm_id)?;
    apply_sddl_dacl(path, &sddl)
}

/// Apply the read-only base-image NTFS DACL so Hyper-V differencing VHDXs can
/// open their immutable parent without granting write access.
#[cfg(windows)]
pub fn apply_readonly_base_dacl(path: &std::path::Path) -> Result<()> {
    apply_sddl_dacl(path, readonly_base_sddl())
}

/// Make a boot's directory with the boot's DACL already on it, refusing a
/// path anything stands at: nothing in it is ever made under a DACL inherited
/// from the state directory, and no one else made it.
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn create_boot_dir(path: &std::path::Path, vm_id: &str) -> Result<()> {
    use anyhow::Context;

    create_dir_with(path, &boot_path_sddl(vm_id)?)
        .with_context(|| format!("creating boot dir {}", path.display()))
}

/// Make the directory `path` with the security descriptor `sddl` describes,
/// refusing a path anything already stands at.
#[cfg(windows)]
pub(crate) fn create_dir_with(path: &std::path::Path, sddl: &str) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let sd = SecurityDescriptor::from_sddl(sddl).map_err(std::io::Error::other)?;
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: `path_w` is NUL-terminated UTF-16 and `sd` outlives the call.
    if unsafe { CreateDirectoryW(path_w.as_ptr(), &attrs) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A security descriptor Windows allocated with `LocalAlloc`, freed on drop.
#[cfg(windows)]
pub(crate) struct SecurityDescriptor(pub(crate) windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };

        let sddl_w: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
        let mut sd = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` is freed on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            anyhow::bail!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Self(sd))
    }
}

#[cfg(windows)]
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
    }
}

#[cfg(windows)]
fn apply_sddl_dacl(path: &std::path::Path, sddl: &str) -> Result<()> {
    apply_sddl(path, sddl, false)
}

/// Give `path` the protected DACL `sddl` describes, and its owner too when
/// `owner` is set. Windows passes the DACL's inheritable entries on to
/// everything below that inherits, stopping at protected DACLs and links.
#[cfg(windows)]
pub(crate) fn apply_sddl(path: &std::path::Path, sddl: &str, owner: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use anyhow::{Context, bail};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let sd = SecurityDescriptor::from_sddl(sddl)?;

    (|| -> Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor allocated by Windows.
        if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0
        {
            bail!(
                "GetSecurityDescriptorDacl failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let mut owner_sid = ptr::null_mut();
        if owner {
            // SAFETY: `owner_sid` points into `sd`, which outlives the call below.
            if unsafe { GetSecurityDescriptorOwner(sd.0, &mut owner_sid, &mut defaulted) } == 0 {
                bail!(
                    "GetSecurityDescriptorOwner failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            info |= OWNER_SECURITY_INFORMATION;
        }
        // SAFETY: `path_w` is NUL-terminated UTF-16; `dacl` and `owner_sid`
        // are owned by `sd`.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                info,
                owner_sid,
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
    .with_context(|| format!("applying DACL to {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.confinement.identity+1/test]
    #[test]
    fn per_vm_sid_scopes_protected_dacl() {
        // Verified against Windows 11 Hyper-V `NT VIRTUAL MACHINE\<GUID>` translation.
        assert_eq!(
            vm_sid_string("c66f56d2-be43-4241-b03e-c07d82e453a0").unwrap(),
            "S-1-5-83-1-3329185490-1111604803-2109750960-2689852546"
        );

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
        assert!(readonly_base_sddl().contains(VIRTUAL_MACHINES_GROUP_SID));
        assert!(boot_path_sddl("invalid").is_err());
    }
}
