//! What the host tells a guest: written into each boot's initramfs by the
//! host, read by the same binary running as the guest's init. Both ends are
//! always one build, so this needs no versioning.

use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::sandbox::{io::GuestEndpoint, volumes::GuestVolume};

/// Where the initramfs holds the config and the shared files.
pub const INITRAMFS_DIR: &str = "arsonist";
pub const INITRAMFS_CONFIG: &str = "arsonist/config.json";

/// The ext4 labels the guest finds its writable drives by. The image is the
/// one erofs drive. Labels rather than /dev/vdX, so nothing depends on the
/// order Firecracker attaches drives in.
pub const SCRATCH_LABEL: &str = "arsonist-scratch";
pub const CACHE_LABEL: &str = "arsonist-cache";

/// Where the guest leaves [`VmInfo`] for jobs to read.
pub const VM_INFO_PATH: &str = "/run/arsonist/vm.json";

/// The ssh agent's socket in the guest, which init bridges to the host's
/// agent on vsock port [`SSH_AGENT_PORT`].
pub const SSH_AUTH_SOCK: &str = "/run/arsonist/ssh-agent.sock";
pub const SSH_AGENT_PORT: u32 = 1022;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuestConfig {
    pub hostname: String,
    pub dns: Vec<Ipv4Addr>,
    /// In order; a later entry overrides an earlier one with the same name.
    pub env: Vec<(String, String)>,
    /// The agent's whole argv.
    pub agent: Vec<String>,
    /// Guest paths bound from the cache disk.
    pub cache_paths: Vec<String>,
    /// Whether a cache block device is attached to this VM.
    #[serde(default = "default_true")]
    pub cache_drive: bool,
    /// File `i` is at `arsonist/files/<i>` in the initramfs.
    pub files: Vec<String>,
    /// Mount the scratch and cache disks with `discard`.
    pub discard: bool,
    /// The host answers as an ssh agent on vsock port [`SSH_AGENT_PORT`].
    pub ssh_agent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<GuestEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<GuestVolume>,
    pub info: VmInfo,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIdentity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub home: Option<String>,
}

/// Resolve an OCI `USER` spec (`user`, `uid`, `user:group`, `uid:gid`, …)
/// against the guest's `/etc/passwd` and `/etc/group`.
// [spec:ars:req:runtime.guest.oci-config]
pub fn resolve_user(spec: &str, passwd: &str, group: &str) -> Result<GuestIdentity> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("empty OCI user specification");
    }
    let (user_part, group_part) = match spec.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim()).filter(|g| !g.is_empty())),
        None => (spec, None),
    };
    if user_part.is_empty() {
        bail!("missing user in OCI user specification {spec:?}");
    }

    let entry = if let Ok(uid) = user_part.parse::<u32>() {
        find_passwd(passwd, |_, u| u == uid)
    } else {
        let Some(found) = find_passwd(passwd, |name, _| name == user_part) else {
            bail!("OCI user {user_part:?} not found in /etc/passwd");
        };
        Some(found)
    };

    let (uid, default_gid, username, home) = match entry {
        Some((name, uid, gid, home)) => (uid, gid, Some(name), (!home.is_empty()).then_some(home)),
        None => (user_part.parse::<u32>()?, 0, None, None),
    };

    let (gid, groups) = match group_part {
        Some(g) => {
            let gid = if let Ok(n) = g.parse::<u32>() {
                n
            } else {
                find_group_gid(group, g)
                    .ok_or_else(|| anyhow::anyhow!("OCI group {g:?} not found in /etc/group"))?
            };
            (gid, vec![gid])
        }
        None => {
            let mut groups = vec![default_gid];
            if let Some(name) = username.as_deref() {
                for gid in supplementary_groups(group, name) {
                    if !groups.contains(&gid) {
                        groups.push(gid);
                    }
                }
            }
            (default_gid, groups)
        }
    };

    Ok(GuestIdentity {
        uid,
        gid,
        groups,
        home,
    })
}

fn find_passwd(
    passwd: &str,
    matches: impl Fn(&str, u32) -> bool,
) -> Option<(String, u32, u32, String)> {
    for line in passwd.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let Ok(uid) = fields.next()?.parse::<u32>() else {
            continue;
        };
        let Ok(gid) = fields.next()?.parse::<u32>() else {
            continue;
        };
        let _gecos = fields.next()?;
        let home = fields.next()?;
        if matches(name, uid) {
            return Some((name.to_owned(), uid, gid, home.to_owned()));
        }
    }
    None
}

fn find_group_gid(group: &str, wanted: &str) -> Option<u32> {
    for line in group.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let Ok(gid) = fields.next()?.parse::<u32>() else {
            continue;
        };
        if name == wanted {
            return Some(gid);
        }
    }
    None
}

fn supplementary_groups(group: &str, username: &str) -> Vec<u32> {
    let mut gids = vec![];
    for line in group.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(_name) = fields.next() else { continue };
        let Some(_pw) = fields.next() else { continue };
        let Some(Ok(gid)) = fields.next().map(str::parse::<u32>) else {
            continue;
        };
        let Some(members) = fields.next() else {
            continue;
        };
        if members.split(',').any(|member| member.trim() == username) {
            gids.push(gid);
        }
    }
    gids
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmInfo {
    pub slot: String,
    pub host: String,
    /// The pinned image ref the root filesystem is.
    pub image: String,
    pub kernel: String,
    pub arsonist: String,
}

/// `/a/b` → `a/b`, the place a guest path's data lives on the cache disk.
pub fn cache_subdir(guest_path: &str) -> &str {
    guest_path.trim_start_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
node:x:1000:1000:Node:/home/node:/bin/bash
";
    const GROUP: &str = "\
root:x:0:
node:x:1000:
docker:x:999:node,other
staff:x:50:node
";

    // [spec:ars:req:runtime.guest.oci-config/test]
    #[test]
    fn oci_user_resolves_names_uids_and_groups() {
        assert_eq!(
            resolve_user("node", PASSWD, GROUP).unwrap(),
            GuestIdentity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000, 999, 50],
                home: Some("/home/node".into()),
            }
        );
        assert_eq!(
            resolve_user("node:docker", PASSWD, GROUP).unwrap(),
            GuestIdentity {
                uid: 1000,
                gid: 999,
                groups: vec![999],
                home: Some("/home/node".into()),
            }
        );
        assert_eq!(
            resolve_user("1000", PASSWD, GROUP).unwrap().home.as_deref(),
            Some("/home/node")
        );
        assert_eq!(
            resolve_user("2000:2001", PASSWD, GROUP).unwrap(),
            GuestIdentity {
                uid: 2000,
                gid: 2001,
                groups: vec![2001],
                home: None,
            }
        );
        assert!(resolve_user("ghost", PASSWD, GROUP).is_err());
        assert!(resolve_user("node:nope", PASSWD, GROUP).is_err());
        assert!(resolve_user("", PASSWD, GROUP).is_err());
    }
}
