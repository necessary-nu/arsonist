//! The host UIDs VM processes run as, and the ones they must stay off.

use std::ops::Range;

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, bail};

use super::Config;

impl Config {
    /// Each range with the field that places it and what runs there.
    // [spec:ars:req:host.config.uid-accounts]
    fn vm_uids(&self) -> Vec<(&'static str, &'static str, Range<u64>)> {
        let sandbox = self.sandbox.as_ref().map_or(0, |s| s.max_concurrent);
        let first = u64::from(self.uid_base);
        let slots = first..first + self.slots.len() as u64 + u64::from(sandbox);
        let mut uids = vec![("uid_base", "slots and sandbox runs", slots)];
        if let Some(stacks) = &self.stacks {
            uids.push(("stacks.uid_base", "stack units", stacks.uids()));
        }
        uids
    }

    // [spec:ars:req:host.config.uid-accounts]
    pub(super) fn refuse_root_uid(&self) -> Result<()> {
        match self
            .vm_uids()
            .into_iter()
            .find(|(_, _, uids)| uids.contains(&0))
        {
            Some((field, what, _)) => bail!("{field}: 0 would run {what} as root"),
            None => Ok(()),
        }
    }

    /// A VM process running as a host account's UID could reach whatever
    /// that account owns and signal its processes.
    // [spec:ars:req:host.config.uid-accounts]
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn refuse_account_uids(&self, accounts: &[(String, u32)]) -> Result<()> {
        for (field, what, uids) in self.vm_uids() {
            let named = accounts
                .iter()
                .find(|(_, uid)| uids.contains(&u64::from(*uid)));
            if let Some((name, uid)) = named {
                bail!(
                    "{field}: {what} take uids {}..={}, but uid {uid} is the host account {name:?}",
                    uids.start,
                    uids.end - 1
                );
            }
        }
        Ok(())
    }
}

impl Config {
    /// Refuses VM UIDs that name an account in this host's user database.
    /// `Config::load` runs it; a caller that builds its configuration with
    /// `Config::parse` instead owes the same check, which
    /// `SandboxManager::new` makes for it.
    // [spec:ars:req:host.config.uid-accounts]
    #[cfg(target_os = "linux")]
    pub fn check_host_accounts(&self) -> Result<()> {
        self.refuse_account_uids(&host_accounts()?)
    }
}

/// Every account getpwent lists: the NSS sources with glibc, but only
/// /etc/passwd with musl, which has no NSS. A read that fails part way is an
/// error, not a shorter list.
// [spec:ars:req:host.config.uid-accounts]
#[cfg(target_os = "linux")]
pub(super) fn host_accounts() -> Result<Vec<(String, u32)>> {
    use nix::errno::Errno;
    // getpwent's cursor and the entry it returns are process-wide.
    static CURSOR: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = CURSOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut accounts = vec![];
    // SAFETY: CURSOR keeps enumerations in this process apart, and each
    // entry is copied before the next getpwent call reuses its storage.
    let end = unsafe {
        libc::setpwent();
        let end = loop {
            Errno::clear();
            let entry = libc::getpwent();
            if entry.is_null() {
                break Errno::last_raw();
            }
            let name = std::ffi::CStr::from_ptr((*entry).pw_name);
            accounts.push((name.to_string_lossy().into_owned(), (*entry).pw_uid));
        };
        libc::endpwent();
        end
    };
    // glibc may report the end of the database as ENOENT.
    if end != 0 && end != libc::ENOENT {
        return Err(std::io::Error::from_raw_os_error(end))
            .context("reading the host's user database");
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new("c.toml"), 16)
    }

    // [spec:ars:req:host.config.uid-accounts/test]
    #[cfg(target_os = "linux")]
    #[test]
    fn in_process_managers_refuse_host_account_uids() {
        use crate::sandbox::runtime::SandboxManager;
        use std::sync::Arc;
        let uid = nix::unistd::getuid();
        if uid.is_root() || nix::unistd::User::from_uid(uid).ok().flatten().is_none() {
            // No named account other than root to collide with.
            return;
        }
        let config = |uid_base: u32| {
            let text = format!(
                "uid_base = {uid_base}\n[sandbox]\n[pools.linux]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n"
            );
            Arc::new(parse(&text).unwrap())
        };
        let err = SandboxManager::new(config(uid.as_raw()))
            .err()
            .expect("refused");
        assert!(format!("{err:#}").contains("host account"), "{err:#}");
        assert!(SandboxManager::new(config(900_000)).is_ok());
    }

    const POOLS: &str = r#"
[pools.linux]
image = "x"
count = 2
memory = "1G"

[pools.linux-large]
image = "x"
count = 1
memory = "1G"
"#;

    fn stacks() -> String {
        format!("[stacks]\nkernel = \"k@sha256:{}\"\n", "0".repeat(64))
    }

    // [spec:ars:req:host.config.uid-accounts/test]
    #[test]
    fn no_vm_process_runs_as_root() {
        let stacks = stacks();
        let sandbox_only = POOLS
            .replace("count = 2", "count = 0")
            .replace("count = 1", "count = 0")
            + "[sandbox]\nmax_concurrent = 1\n";
        for (text, expected) in [
            (
                format!("uid_base = 0\n{POOLS}"),
                "uid_base: 0 would run slots and sandbox runs as root",
            ),
            (
                format!("uid_base = 0\n{sandbox_only}"),
                "uid_base: 0 would run slots and sandbox runs as root",
            ),
            (
                format!("{stacks}uid_base = 0\n"),
                "stacks.uid_base: 0 would run stack units as root",
            ),
        ] {
            let e = format!("{:#}", parse(&text).unwrap_err());
            assert!(e.contains(expected), "{text}: {e}");
        }
        // A uid_base no slot or sandbox run takes runs nothing as root.
        let no_slots = parse(&format!("uid_base = 0\n{stacks}")).unwrap();
        assert_eq!(no_slots.vm_uids()[0].2, 0..0);
    }

    // [spec:ars:req:host.config.uid-accounts/test]
    #[test]
    fn vm_uids_name_no_host_account() {
        let config = parse(&format!(
            "{POOLS}[sandbox]\nmax_concurrent = 2\n{}",
            stacks()
        ))
        .unwrap();
        let refuse = |uid| {
            config
                .refuse_account_uids(&[("svc".into(), 1), ("svc".into(), uid)])
                .map_err(|e| format!("{e:#}"))
        };
        for free in [899_999, 900_005, 799_999, 800_064] {
            refuse(free).unwrap();
        }
        for (uid, field) in [
            (
                900_000,
                "uid_base: slots and sandbox runs take uids 900000..=900004",
            ),
            (
                900_004,
                "uid_base: slots and sandbox runs take uids 900000..=900004",
            ),
            (
                800_000,
                "stacks.uid_base: stack units take uids 800000..=800063",
            ),
            (
                800_063,
                "stacks.uid_base: stack units take uids 800000..=800063",
            ),
        ] {
            let e = refuse(uid).unwrap_err();
            assert!(e.contains(field), "{e}");
            assert!(
                e.contains(&format!("uid {uid} is the host account \"svc\"")),
                "{e}"
            );
        }
    }

    // [spec:ars:req:host.config.uid-accounts/test]
    #[cfg(target_os = "linux")]
    #[test]
    fn the_host_user_database_lists_root() {
        let accounts = host_accounts().unwrap();
        assert!(accounts.iter().any(|(_, uid)| *uid == 0), "{accounts:?}");
    }
}
