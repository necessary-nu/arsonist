//! The security of the directories Arsonist keeps on a Windows host: its
//! state directory and, at the default path, its configuration directory.
//!
//! A directory made under `C:\ProgramData` inherits an ACL that lets every
//! local user read everything in it and make files and directories in it,
//! which they then own. These directories instead get [`HOST_DIR_SDDL`].

/// `SYSTEM`, which Arsonist's Windows services run as.
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// `NT SERVICE\TrustedInstaller`, which owns most of a Windows image's files.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Owned by Administrators, with a protected DACL granting full control only
/// to SYSTEM and Administrators, which everything made inside inherits
/// unless it is given a DACL of its own.
// [spec:ars:req:arrowslit.confinement.identity+1]
pub const HOST_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ace {
    Allow(String),
    Deny(String),
    /// Any other type, such as an object or a callback entry.
    Other(u8),
}

/// What a file or directory is, and what its security says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub owner: String,
    /// `None`: no DACL, which lets everyone do anything.
    pub dacl: Option<Vec<Ace>>,
    /// The DACL inherits nothing from the parent.
    pub protected: bool,
    pub directory: bool,
    /// A reparse point: a junction, mount point or symbolic link.
    pub link: bool,
    /// How many names (hard links) the file has.
    pub names: u32,
    /// The volume's serial number and the file's index on it, which
    /// identify it whatever path reaches it.
    pub id: (u32, u64),
}

impl Entry {
    /// Why this directory lets accounts other than SYSTEM and Administrators
    /// in, or `None` when it keeps them out.
    // [spec:ars:req:arrowslit.confinement.identity+1]
    pub fn host_dir_exposure(&self) -> Option<String> {
        let admin = |sid: &str| matches!(sid, SYSTEM_SID | ADMINISTRATORS_SID);
        if self.link {
            return Some("it is a link".into());
        }
        if !admin(&self.owner) {
            return Some(format!("{} owns it", self.owner));
        }
        let Some(dacl) = &self.dacl else {
            return Some("it has no DACL".into());
        };
        if !self.protected {
            return Some("its DACL inherits its parent's".into());
        }
        dacl.iter().find_map(|ace| match ace {
            Ace::Allow(sid) if !admin(sid) => Some(format!("its DACL lets {sid} in")),
            Ace::Other(kind) => Some(format!("its DACL holds an entry of type {kind}")),
            _ => None,
        })
    }
}

/// Make the directory `path` with [`HOST_DIR_SDDL`], refusing a path
/// anything already stands at.
#[cfg(windows)]
pub fn create(path: &std::path::Path) -> std::io::Result<()> {
    crate::confinement::create_dir_with(path, HOST_DIR_SDDL)
}

/// Give the directory `path` [`HOST_DIR_SDDL`]'s owner and DACL. Windows
/// passes the DACL on to everything below that inherits its parent's, and
/// stops at protected DACLs and at links, which it does not follow.
#[cfg(windows)]
pub fn protect(path: &std::path::Path) -> anyhow::Result<()> {
    crate::confinement::apply_sddl(path, HOST_DIR_SDDL, true)
}

/// Read `path`'s owner, DACL and kind without following it if it is a link.
#[cfg(windows)]
pub fn inspect(path: &std::path::Path) -> std::io::Result<Entry> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
    };

    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `path_w` is NUL-terminated UTF-16; the handle is closed below.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let read = || -> std::io::Result<Entry> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is open and `info` is a valid out pointer.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (mut owner, mut dacl, mut sd) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        // SAFETY: `handle` was opened with READ_CONTROL; `sd` is freed on drop.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let sd = crate::confinement::SecurityDescriptor(sd);
        let (mut control, mut revision) = (0u16, 0u32);
        // SAFETY: GetSecurityInfo filled `sd`, which lives to the closure's end.
        unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) };
        let attributes = info.dwFileAttributes;
        Ok(Entry {
            owner: sid_string(owner)?,
            // SAFETY: `dacl`, when set, points into `sd`.
            dacl: (!dacl.is_null())
                .then(|| unsafe { aces(dacl) })
                .transpose()?,
            protected: control & SE_DACL_PROTECTED != 0,
            directory: attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            link: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            names: info.nNumberOfLinks,
            id: (
                info.dwVolumeSerialNumber,
                (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            ),
        })
    };
    let entry = read();
    // SAFETY: `handle` is open and closed once.
    unsafe { CloseHandle(handle) };
    entry
}

/// Whether `sid` is SYSTEM, Administrators, or an account Windows counts
/// in Administrators, directly or through other groups.
#[cfg(windows)]
pub fn is_administrator(sid: &str) -> bool {
    use std::ptr;

    use windows_sys::Win32::Foundation::{LUID, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        AUTHZ_RM_FLAG_NO_AUDIT, AuthzContextInfoGroupsSids, AuthzFreeContext,
        AuthzFreeResourceManager, AuthzGetInformationFromContext, AuthzInitializeContextFromSid,
        AuthzInitializeResourceManager, ConvertStringSidToSidW,
    };
    use windows_sys::Win32::Security::TOKEN_GROUPS;

    if matches!(sid, SYSTEM_SID | ADMINISTRATORS_SID) {
        return true;
    }
    let sid_w: Vec<u16> = sid.encode_utf16().chain(Some(0)).collect();
    let mut psid = ptr::null_mut();
    // SAFETY: `sid_w` is NUL-terminated UTF-16; `psid` is freed below.
    if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
        return false;
    }
    let mut admin = false;
    let mut rm = ptr::null_mut();
    // SAFETY: every out pointer is valid; each handle is freed once below.
    unsafe {
        if AuthzInitializeResourceManager(
            AUTHZ_RM_FLAG_NO_AUDIT,
            None,
            None,
            None,
            ptr::null(),
            &mut rm,
        ) != 0
        {
            let mut ctx = ptr::null_mut();
            let none = LUID::default();
            if AuthzInitializeContextFromSid(0, psid, rm, ptr::null(), none, ptr::null(), &mut ctx)
                != 0
            {
                let mut size = 0;
                AuthzGetInformationFromContext(
                    ctx,
                    AuthzContextInfoGroupsSids,
                    0,
                    &mut size,
                    ptr::null_mut(),
                );
                let mut buf = vec![0u64; (size as usize).div_ceil(8)];
                if AuthzGetInformationFromContext(
                    ctx,
                    AuthzContextInfoGroupsSids,
                    size,
                    &mut size,
                    buf.as_mut_ptr().cast(),
                ) != 0
                {
                    let groups = buf.as_ptr().cast::<TOKEN_GROUPS>();
                    let first = (*groups).Groups.as_ptr();
                    admin = (0..(*groups).GroupCount as usize).any(|i| {
                        sid_string((*first.add(i)).Sid).is_ok_and(|s| s == ADMINISTRATORS_SID)
                    });
                }
                AuthzFreeContext(ctx);
            }
            AuthzFreeResourceManager(rm);
        }
        LocalFree(psid);
    }
    admin
}

/// `DOMAIN\name` for `sid`, when Windows knows the account.
#[cfg(windows)]
pub fn account_name(sid: &str) -> Option<String> {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::LookupAccountSidW;

    let sid_w: Vec<u16> = sid.encode_utf16().chain(Some(0)).collect();
    let mut psid = ptr::null_mut();
    // SAFETY: `sid_w` is NUL-terminated UTF-16; `psid` is freed below.
    if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
        return None;
    }
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut name_len, mut domain_len, mut kind) = (256u32, 256u32, 0);
    // SAFETY: the buffers' lengths are passed; `psid` is a valid SID.
    let ok = unsafe {
        let ok = LookupAccountSidW(
            ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        );
        LocalFree(psid);
        ok != 0
    };
    ok.then(|| {
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        match domain_len {
            0 => name,
            n => format!(
                "{}\\{name}",
                String::from_utf16_lossy(&domain[..n as usize])
            ),
        }
    })
}

/// # Safety
/// `dacl` must point to a valid ACL.
#[cfg(windows)]
unsafe fn aces(dacl: *const windows_sys::Win32::Security::ACL) -> std::io::Result<Vec<Ace>> {
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACE_HEADER, GetAce};

    // SAFETY: the caller passes a valid ACL.
    let count = unsafe { (*dacl).AceCount };
    (0..u32::from(count))
        .map(|i| {
            let mut ace = std::ptr::null_mut();
            // SAFETY: `i` is below the ACL's entry count.
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: every ACE starts with a header; allow and deny entries
            // share ACCESS_ALLOWED_ACE's layout, the SID at `SidStart`.
            let kind = unsafe { (*ace.cast::<ACE_HEADER>()).AceType };
            let sid = || {
                sid_string(unsafe { &raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart }.cast())
            };
            Ok(match kind {
                0 => Ace::Allow(sid()?),
                1 => Ace::Deny(sid()?),
                other => Ace::Other(other),
            })
        })
        .collect()
}

#[cfg(windows)]
fn sid_string(sid: windows_sys::Win32::Security::PSID) -> std::io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = std::ptr::null_mut();
    // SAFETY: `sid` is a valid SID; `text` is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Windows returned a NUL-terminated UTF-16 string.
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: `len` UTF-16 units precede the terminator.
    let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(text.cast()) };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(owner: &str, protected: bool, dacl: Option<Vec<Ace>>) -> Entry {
        Entry {
            owner: owner.into(),
            dacl,
            protected,
            directory: true,
            link: false,
            names: 1,
            id: (1, 2),
        }
    }

    // [spec:ars:req:arrowslit.confinement.identity+1/test]
    #[test]
    fn host_dirs_admit_only_system_and_administrators() {
        assert!(HOST_DIR_SDDL.starts_with("O:BAD:P("));
        assert_eq!(HOST_DIR_SDDL.matches("(A;OICI;FA;;;").count(), 2);
        let ours = || {
            Some(vec![
                Ace::Allow(SYSTEM_SID.into()),
                Ace::Allow(ADMINISTRATORS_SID.into()),
                Ace::Deny("S-1-5-32-545".into()),
            ])
        };
        assert_eq!(
            entry(ADMINISTRATORS_SID, true, ours()).host_dir_exposure(),
            None
        );
        assert_eq!(entry(SYSTEM_SID, true, ours()).host_dir_exposure(), None);

        let user = "S-1-5-21-1-2-3-1001";
        let mut link = entry(SYSTEM_SID, true, ours());
        link.link = true;
        let mut users = ours().unwrap();
        users.push(Ace::Allow("S-1-5-32-545".into()));
        for (exposed, why) in [
            (link, "it is a link"),
            (entry(user, true, ours()), "S-1-5-21-1-2-3-1001 owns it"),
            (
                entry(SYSTEM_SID, false, ours()),
                "its DACL inherits its parent's",
            ),
            (entry(SYSTEM_SID, true, None), "it has no DACL"),
            (
                entry(SYSTEM_SID, true, Some(users)),
                "its DACL lets S-1-5-32-545 in",
            ),
            (
                entry(SYSTEM_SID, true, Some(vec![Ace::Other(9)])),
                "its DACL holds an entry of type 9",
            ),
        ] {
            assert_eq!(exposed.host_dir_exposure().as_deref(), Some(why));
        }
    }
}
