use std::{path::Path, process::Child, ptr::NonNull};

use anyhow::{Context, Result, ensure};
use objc2_core_foundation::{
    CFBoolean, CFData, CFDictionary, CFNumber, CFRetained, CFString, CFType, CFURL, ConcreteType,
    Type,
};
use objc2_security::{
    SecCSFlags, SecCode, SecCodeSignatureFlags, SecRequirement, SecStaticCode,
    kSecCSCheckAllArchitectures, kSecCSCheckNestedCode, kSecCSRequirementInformation,
    kSecCSSigningInformation, kSecCSStrictValidate, kSecCodeInfoEntitlementsDict,
    kSecCodeInfoFlags, kSecCodeInfoIdentifier, kSecCodeInfoUnique, kSecGuestAttributePid,
};

pub(in crate::apple) struct Signature(CFRetained<SecRequirement>);

impl Signature {
    pub fn inspect(path: &Path) -> Result<Self> {
        Self::inspect_as(path, "nu.necessary.arsonist.crabapple")
    }

    pub fn inspect_as(path: &Path, expected_identifier: &str) -> Result<Self> {
        let url = CFURL::from_file_path(path).context("invalid executor path")?;
        let mut code = std::ptr::null();
        // SAFETY: The URL and output storage remain valid; Create returns an owned reference.
        let code = unsafe {
            let status =
                SecStaticCode::create_with_path(&url, SecCSFlags(0), NonNull::from(&mut code));
            owned(status, code, "reading executor signature")?
        };
        let mut information = std::ptr::null();
        // SAFETY: Copy returns an owned CF dictionary into valid output storage.
        let information = unsafe {
            let status = SecCode::copy_signing_information(
                &code,
                SecCSFlags(kSecCSSigningInformation | kSecCSRequirementInformation),
                NonNull::from(&mut information),
            );
            owned(status, information, "reading executor signing policy")?
        };
        // SAFETY: The retained static code is valid and no optional requirement is supplied.
        let status = unsafe {
            code.check_validity(
                SecCSFlags(
                    kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate,
                ),
                None,
            )
        };
        ensure!(status == 0, "invalid executor signature: OSStatus {status}");
        // SAFETY: These Security.framework constants are immutable CFString references.
        let (identifier, flags, entitlements, hash) = unsafe {
            (
                field::<CFString>(&information, kSecCodeInfoIdentifier)?,
                field::<CFNumber>(&information, kSecCodeInfoFlags)?,
                field::<CFDictionary>(&information, kSecCodeInfoEntitlementsDict)?,
                field::<CFData>(&information, kSecCodeInfoUnique)?,
            )
        };
        ensure!(
            identifier.to_string() == expected_identifier,
            "executor has an unexpected signing identifier"
        );
        let flags = flags.as_i64().context("invalid executor signing flags")?;
        ensure!(
            flags & i64::from(SecCodeSignatureFlags::Runtime.bits()) != 0,
            "executor must enable hardened runtime"
        );
        ensure!(
            entitlements.len() == 2,
            "executor has unapproved entitlements"
        );
        for key in [
            "com.apple.security.app-sandbox",
            "com.apple.security.virtualization",
        ] {
            ensure!(
                field::<CFBoolean>(&entitlements, &CFString::from_str(key))?.as_bool(),
                "executor requires entitlement {key}"
            );
        }
        ensure!(hash.len() == 20, "invalid executor code directory hash");
        let hash: String = hash
            .to_vec()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = CFString::from_str(&format!("cdhash H\"{hash}\""));
        let mut requirement = std::ptr::null_mut();
        // SAFETY: Create returns an owned requirement into valid output storage.
        let requirement = unsafe {
            let status = SecRequirement::create_with_string(
                &text,
                SecCSFlags(0),
                NonNull::from(&mut requirement),
            );
            owned(status, requirement, "pinning executor code identity")?
        };
        Ok(Self(requirement))
    }

    pub fn check_copy(&self, path: &Path) -> Result<()> {
        let url = CFURL::from_file_path(path).context("invalid copied executor path")?;
        let mut code = std::ptr::null();
        // SAFETY: Create returns an owned code reference into live output storage.
        let code = unsafe {
            let status =
                SecStaticCode::create_with_path(&url, SecCSFlags(0), NonNull::from(&mut code));
            owned(status, code, "reading copied executor signature")?
        };
        // SAFETY: The retained code and the template's pinned hash requirement remain live.
        let status = unsafe {
            code.check_validity(
                SecCSFlags(
                    kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate,
                ),
                Some(&self.0),
            )
        };
        ensure!(
            status == 0,
            "copied executor differs from its validated template: OSStatus {status}"
        );
        Ok(())
    }

    pub fn check_process(&self, child: &Child, uid: u32, gid: u32) -> Result<()> {
        let pid: i32 = child.id().try_into()?;
        let mut identity = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: The owned unreaped child cannot have its PID reused; the buffer is correctly sized.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                identity.as_mut_ptr().cast(),
                size,
            )
        };
        ensure!(
            written == size,
            "cannot establish executor process identity"
        );
        // SAFETY: proc_pidinfo initialized the complete structure above.
        let identity = unsafe { identity.assume_init() };
        require_identity(&identity, uid, gid)?;
        let pid = CFNumber::new_i32(pid);
        // SAFETY: The constant is an immutable CFString; dictionary values are CF numbers.
        let attributes = unsafe { CFDictionary::from_slices(&[kSecGuestAttributePid], &[&*pid]) };
        let mut code = std::ptr::null_mut();
        // SAFETY: The dictionary contains the documented PID attribute and output storage is valid.
        let code = unsafe {
            let status = SecCode::copy_guest_with_attributes(
                None,
                Some(attributes.as_opaque()),
                SecCSFlags(0),
                NonNull::from(&mut code),
            );
            owned(status, code, "identifying the running executor")?
        };
        // The dynamic check binds the running process to the code validated before spawn,
        // including its entitlements, even if the executable path was replaced meanwhile.
        // SAFETY: Both retained objects are valid for the duration of validation.
        let status = unsafe { code.check_validity(SecCSFlags(0), Some(&self.0)) };
        ensure!(
            status == 0,
            "running executor failed signature validation: OSStatus {status}"
        );
        Ok(())
    }
}

fn require_identity(identity: &libc::proc_bsdinfo, uid: u32, gid: u32) -> Result<()> {
    ensure!(
        uid > 0
            && gid > 0
            && identity.pbi_uid == uid
            && identity.pbi_ruid == uid
            && identity.pbi_svuid == uid
            && identity.pbi_gid == gid
            && identity.pbi_rgid == gid
            && identity.pbi_svgid == gid,
        "executor real, effective and saved credentials must match its slot account"
    );
    Ok(())
}

fn field<T: ConcreteType>(dictionary: &CFDictionary, key: &CFString) -> Result<CFRetained<T>> {
    // SAFETY: Only Security.framework signing/entitlement dictionaries reach this helper;
    // their keys and values are retained CF objects. Each value's concrete type is checked below.
    let dictionary = unsafe { dictionary.cast_unchecked::<CFType, CFType>() };
    dictionary
        .get(key)
        .and_then(|value| value.downcast::<T>().ok())
        .with_context(|| format!("missing or invalid signing field {key}"))
}

// SAFETY: On success, pointer must be an owned reference returned by a CF Create/Copy API.
unsafe fn owned<T: Type>(status: i32, pointer: *const T, operation: &str) -> Result<CFRetained<T>> {
    ensure!(status == 0, "{operation}: OSStatus {status}");
    let pointer =
        NonNull::new(pointer.cast_mut()).with_context(|| format!("{operation}: null result"))?;
    // SAFETY: The caller transfers the API's owned reference exactly once.
    Ok(unsafe { CFRetained::from_raw(pointer) })
}

#[cfg(test)]
mod tests;
