//! Who is at the other end of a named pipe, from its token or the pipe's
//! owner.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenGroups, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::OverlappedPipe;

impl OverlappedPipe {
    /// Identify the client of a server pipe by impersonating it. The client
    /// must have written to the pipe first.
    pub fn client_identity(&self) -> io::Result<PeerIdentity> {
        if unsafe { ImpersonateNamedPipeClient(self.inner.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let (sid, local_system) = token_user(&token)?;
        Ok(PeerIdentity {
            sid,
            system: local_system || is_member(&token, WinBuiltinAdministratorsSid)?,
        })
    }

    /// Identify the server of a client pipe, which should be done before
    /// writing anything to it.
    // [spec:ars:req:sandbox.daemon.server-identity]
    pub fn server_identity(&self) -> io::Result<ServerIdentity> {
        let mut pid = 0u32;
        if unsafe { GetNamedPipeServerProcessId(self.inner.0, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let (owner, owner_system) = pipe_owner(self.inner.0)?;
        let process = match process_token(pid) {
            Ok(token) => Some(process_identity(&token)?),
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => None,
            Err(err) => return Err(err),
        };
        Ok(ServerIdentity {
            pid,
            owner,
            owner_system,
            process,
        })
    }
}

/// Who is on the other end of a pipe, from its token.
pub struct PeerIdentity {
    /// The token's user SID, as `S-1-...`.
    pub sid: String,
    /// LocalSystem, or an elevated member of BUILTIN\Administrators.
    pub system: bool,
}

/// Who serves a pipe this process opened as a client.
// [spec:ars:req:sandbox.daemon.server-identity]
pub struct ServerIdentity {
    pub pid: u32,
    /// The pipe's owner SID, as `S-1-...`: its creator's default owner,
    /// unless the creator named another.
    pub owner: String,
    /// Whether the owner is LocalSystem or Administrators, as only
    /// LocalSystem or an elevated administrator can make it.
    pub owner_system: bool,
    /// The server process's token, or `None` when this process may not read
    /// it: one that is not an elevated administrator may not read
    /// LocalSystem's or an elevated administrator's.
    pub process: Option<PeerIdentity>,
}

impl ServerIdentity {
    /// Whether LocalSystem or an elevated administrator serves the pipe:
    /// one of them made it, and the server process, where this process
    /// may read its token, runs as one of them. The owner settles it on its
    /// own when the token is out of reach, and the process ID alone could
    /// name a process that took the ID of a server that has gone.
    // [spec:ars:req:sandbox.daemon.server-identity]
    pub fn system(&self) -> bool {
        self.owner_system && self.process.as_ref().is_none_or(|p| p.system)
    }
}

pub(super) struct Revert;

impl Drop for Revert {
    fn drop(&mut self) {
        // A thread left impersonating would go on acting as the client.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// A process or token handle, closed when dropped.
pub(super) struct Handle(pub(super) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// One class of a token's information, in u64s, which keep its struct and
/// the SIDs that point into it aligned.
fn token_info(token: &Handle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    unsafe { GetTokenInformation(token.0, class, ptr::null_mut(), 0, &mut len) };
    let mut info = vec![0u64; (len as usize).div_ceil(8).max(1)];
    if unsafe { GetTokenInformation(token.0, class, info.as_mut_ptr().cast(), len, &mut len) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// A token's user SID, and whether it is LocalSystem.
fn token_user(token: &Handle) -> io::Result<(String, bool)> {
    let user = token_info(token, TokenUser)?;
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let local_system = unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0;
    Ok((sid_string(sid)?, local_system))
}

fn process_token(pid: u32) -> io::Result<Handle> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Handle(process);
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(token))
}

/// Who a process runs as, from its primary token.
fn process_identity(token: &Handle) -> io::Result<PeerIdentity> {
    let (sid, local_system) = token_user(token)?;
    let elevation = token_info(token, TokenElevation)?;
    let elevated = unsafe { (*elevation.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated } != 0;
    Ok(PeerIdentity {
        sid,
        system: local_system || (elevated && holds_enabled(token, WinBuiltinAdministratorsSid)?),
    })
}

/// windows-sys has it only under its Win32_System_SystemServices feature.
const SE_GROUP_ENABLED: u32 = 0x4;

/// Whether a primary token holds `group` enabled; a filtered
/// administrator's deny-only membership is not. CheckTokenMembership would
/// need an impersonation token, and so a handle that may duplicate this one.
fn holds_enabled(token: &Handle, group: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let info = token_info(token, TokenGroups)?;
    let groups = info.as_ptr().cast::<TOKEN_GROUPS>();
    let count = unsafe { (*groups).GroupCount } as usize;
    let first = unsafe { &raw const (*groups).Groups }.cast::<SID_AND_ATTRIBUTES>();
    Ok((0..count).any(|i| {
        let held = unsafe { &*first.add(i) };
        held.Attributes & SE_GROUP_ENABLED != 0 && unsafe { IsWellKnownSid(held.Sid, group) } != 0
    }))
}

/// The owner of the pipe behind `handle`, and whether it is LocalSystem or
/// Administrators.
fn pipe_owner(handle: HANDLE) -> io::Result<(String, bool)> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    // `owner` points into it.
    let _sd = super::SecurityDescriptor(sd);
    let system = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    };
    Ok((sid_string(owner)?, system))
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

/// Whether an impersonation token holds `group` enabled; a filtered
/// administrator's deny-only membership does not count.
fn is_member(token: &Handle, group: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let mut buf = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut len = SECURITY_MAX_SID_SIZE;
    let sid: PSID = buf.as_mut_ptr().cast();
    if unsafe { CreateWellKnownSid(group, ptr::null_mut(), sid, &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    if unsafe { CheckTokenMembership(token.0, sid, &mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::super::tests::{finished, serve, unique_pipe};
    use super::super::{PipeListener, open_pipe};
    use super::*;

    fn me() -> PeerIdentity {
        process_identity(&process_token(std::process::id()).unwrap()).unwrap()
    }

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[test]
    fn clients_identify_the_server_before_writing() {
        let me = me();
        let (client, server) = serve(|mut pipe| pipe.read(&mut [0u8; 1]).unwrap());
        let server_id = client.server_identity().unwrap();
        drop(client);
        assert_eq!(finished(server), 0, "the server was sent something");
        assert_eq!(server_id.pid, std::process::id());
        assert_eq!(server_id.process.as_ref().unwrap().sid, me.sid);
        // An elevated process's pipes are owned by Administrators,
        // LocalSystem's by LocalSystem, and anyone else's by their user.
        assert_eq!(server_id.owner_system, me.system);
        assert_eq!(server_id.system(), me.system);
        if !me.system {
            assert_eq!(server_id.owner, me.sid);
        }
    }

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[test]
    fn pipes_their_user_owns_are_not_trusted() {
        let me = me();
        let path = unique_pipe();
        let sddl = format!("O:{}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)", me.sid);
        let _listener = PipeListener::bind(&path, &sddl).unwrap();
        let server_id = open_pipe(&path, 1_000).unwrap().server_identity().unwrap();
        assert_eq!(server_id.owner, me.sid);
        assert!(!server_id.owner_system);
        assert!(!server_id.system());
    }

    // [spec:ars:req:sandbox.daemon.server-identity/test]
    #[test]
    fn servers_need_a_system_owner_and_token() {
        let server = |owner_system, process: Option<bool>| ServerIdentity {
            pid: 4,
            owner: "S-1-5-18".into(),
            owner_system,
            process: process.map(|system| PeerIdentity {
                sid: "S-1-5-18".into(),
                system,
            }),
        };
        assert!(server(true, Some(true)).system());
        assert!(server(true, None).system());
        assert!(!server(true, Some(false)).system());
        assert!(!server(false, Some(true)).system());
        assert!(!server(false, None).system());
    }
}
