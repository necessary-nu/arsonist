//! `[sandbox] socket_group`: the group that owns `arsonist serve`'s socket.

use anyhow::{Result, bail};
use serde::Deserialize;

/// A host group, by name (a TOML string) or by gid (a TOML integer).
// [spec:ars:req:sandbox.daemon.socket-group]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged, expecting = "a group name or a numeric gid")]
pub enum SocketGroup {
    Name(String),
    Gid(u32),
}

/// Refuses an empty group name, and any socket group on Windows: its daemon
/// listens on a named pipe that `allowed_sids` governs, and a group that
/// silently owned nothing would mislead whoever set it.
// [spec:ars:req:sandbox.daemon.socket-group]
pub(super) fn validate(group: Option<&SocketGroup>, unix: bool) -> Result<()> {
    match group {
        Some(_) if !unix => bail!(
            "sandbox.socket_group: Windows has no daemon socket; allowed_sids admits the named pipe's clients"
        ),
        Some(SocketGroup::Name(name)) if name.is_empty() => {
            bail!("sandbox.socket_group: a group name or a numeric gid, not \"\"")
        }
        _ => Ok(()),
    }
}

#[cfg(unix)]
impl SocketGroup {
    /// The group this names in the host's group database; an error when
    /// there is none.
    // [spec:ars:req:sandbox.daemon.socket-group]
    pub fn resolve(&self) -> Result<nix::unistd::Group> {
        use anyhow::Context;
        use nix::unistd::{Gid, Group};
        let found = match self {
            SocketGroup::Name(name) => {
                Group::from_name(name).with_context(|| format!("looking up group {name:?}"))?
            }
            SocketGroup::Gid(gid) => Group::from_gid(Gid::from_raw(*gid))
                .with_context(|| format!("looking up gid {gid}"))?,
        };
        found.with_context(|| match self {
            SocketGroup::Name(name) => {
                format!("sandbox.socket_group: no group named {name:?} on this host")
            }
            SocketGroup::Gid(gid) => {
                format!("sandbox.socket_group: no group has gid {gid} on this host")
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn sandbox_group(line: &str) -> Result<Option<SocketGroup>> {
        let text = format!(
            "[pools.linux]\nimage = \"ghcr.io/example/runner:latest\"\ncount = 1\nmemory = \"2G\"\n\n[sandbox]\n{line}\n"
        );
        let config = crate::config::Config::parse(&text, std::path::Path::new("c.toml"), 4)?;
        Ok(config.sandbox.unwrap().socket_group)
    }

    // [spec:ars:req:sandbox.daemon.socket-group/test]
    #[cfg(unix)]
    #[test]
    fn socket_group_parses_a_name_or_gid() {
        assert_eq!(sandbox_group("").unwrap(), None);
        assert_eq!(
            sandbox_group("socket_group = \"cicada\"").unwrap(),
            Some(SocketGroup::Name("cicada".into()))
        );
        assert_eq!(
            sandbox_group("socket_group = 4242").unwrap(),
            Some(SocketGroup::Gid(4242))
        );
        for wrong in ["-1", "4294967296", "true", "[\"cicada\"]"] {
            let err = sandbox_group(&format!("socket_group = {wrong}")).unwrap_err();
            assert!(
                format!("{err:#}").contains("a group name or a numeric gid"),
                "{wrong}: {err:#}"
            );
        }
        let err = sandbox_group("socket_group = \"\"").unwrap_err();
        assert!(
            format!("{err:#}").contains("sandbox.socket_group"),
            "{err:#}"
        );
        assert!(sandbox_group("socket_grup = \"cicada\"").is_err());
    }

    // [spec:ars:req:sandbox.daemon.socket-group/test]
    #[test]
    fn windows_refuses_a_socket_group() {
        let group = SocketGroup::Name("cicada".into());
        assert!(validate(Some(&group), true).is_ok());
        let err = validate(Some(&group), false).unwrap_err().to_string();
        assert!(err.contains("Windows has no daemon socket"), "{err}");
        assert!(validate(None, false).is_ok());
    }

    // [spec:ars:req:sandbox.daemon.socket-group/test]
    #[cfg(unix)]
    #[test]
    fn unknown_socket_groups_do_not_resolve() {
        use nix::unistd::{Gid, Group, getegid};
        let missing = SocketGroup::Name("arsonist-no-such-group".into());
        let err = missing.resolve().unwrap_err().to_string();
        assert!(
            err.contains("no group named \"arsonist-no-such-group\""),
            "{err}"
        );
        let unused = (3_000_000_000u32..)
            .find(|gid| Group::from_gid(Gid::from_raw(*gid)).unwrap().is_none())
            .unwrap();
        let err = SocketGroup::Gid(unused).resolve().unwrap_err().to_string();
        assert!(err.contains(&format!("no group has gid {unused}")), "{err}");
        let egid = getegid();
        if let Some(mine) = Group::from_gid(egid).unwrap() {
            assert_eq!(SocketGroup::Gid(egid.as_raw()).resolve().unwrap().gid, egid);
            assert_eq!(SocketGroup::Name(mine.name).resolve().unwrap().gid, egid);
        }
    }
}
