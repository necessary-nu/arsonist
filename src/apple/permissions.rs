use std::{
    fs::{File, Metadata},
    io,
    os::{fd::AsRawFd, macos::fs::MetadataExt as _, unix::fs::MetadataExt as _},
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    device: u64,
    inode: u64,
    birth_seconds: i64,
    birth_nanoseconds: i64,
}

impl Identity {
    pub fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            birth_seconds: metadata.st_birthtime(),
            birth_nanoseconds: metadata.st_birthtime_nsec(),
        }
    }
}

pub(super) fn require_no_acl(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() || metadata.is_dir(),
        "ACL check requires a regular file or directory"
    );
    // Darwin omits ATTR_CMN_EXTENDED_SECURITY for an absent ACL as well as an unsupported one.
    // Require extended-security support before interpreting the descriptor's attribute result.
    // SAFETY: fpathconf only queries the live descriptor's filesystem capabilities.
    ensure!(
        unsafe { libc::fpathconf(file.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) } == 1,
        "filesystem cannot establish extended-security support"
    );
    let requested = libc::ATTR_CMN_RETURNED_ATTRS | libc::ATTR_CMN_EXTENDED_SECURITY;
    let mut attributes = libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: requested,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // Darwin sys/attr.h and sys/kauth.h: length, attribute_set_t, attrreference_t,
    // then a 44-byte kauth_filesec header. Any ACE requires a larger result.
    let mut result = [0u32; 19];
    // SAFETY: The live descriptor is queried without mutation; both buffers are correctly sized.
    let status = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&mut attributes as *mut libc::attrlist).cast(),
            result.as_mut_ptr().cast(),
            std::mem::size_of_val(&result),
            libc::FSOPT_REPORT_FULLSIZE,
        )
    };
    ensure!(
        status == 0,
        "reading filesystem ACL: {}",
        io::Error::last_os_error()
    );
    let absent =
        result[0] == 32 && result[1] == libc::ATTR_CMN_RETURNED_ATTRS && result[6..8] == [0; 2];
    let empty = result[0] as usize == std::mem::size_of_val(&result)
        && result[1] == requested
        && result[6] == 8
        && result[7] == 44
        && result[8] == 0x012c_c16d
        && matches!(result[17], 0 | u32::MAX)
        // KAUTH_ACL_DEFER_INHERIT can acquire parent entries on a later rename.
        && result[18] & (1 << 16) == 0;
    ensure!(
        result[2..6] == [0; 4] && (absent || empty),
        "filesystem object has ACL entries or cannot establish their absence"
    );
    Ok(())
}
