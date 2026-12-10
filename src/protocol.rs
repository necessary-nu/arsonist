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

/// Init connects here and writes [`READY_MESSAGE`] once a unit's ready
/// command has exited zero. Readiness travels over vsock so that the
/// command needs no network path to the host.
pub const READY_VSOCK_PORT: u32 = 1021;
pub const READY_MESSAGE: &[u8] = b"ready\n";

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
    pub files: Vec<GuestFile>,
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
    /// Set only for a stack unit, which init then runs as one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<UnitGuest>,
}

fn default_true() -> bool {
    true
}

/// Which stack unit a boot is, and the names that resolve in it.
// [spec:ars:def:stack.identity]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitGuest {
    pub stack: String,
    pub unit: String,
    /// The unit's own guest address, which its hostname resolves to.
    pub address: Ipv4Addr,
    pub links: Vec<HostsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<ReadyCommand>,
}

/// What init runs, as the unit's user, every `interval_secs` until it
/// exits zero, killing an attempt still running after `attempt_secs`.
// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.ready.attempt]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyCommand {
    pub command: Vec<String>,
    pub interval_secs: u64,
    pub attempt_secs: u64,
}

/// An `/etc/hosts` line: names that resolve to `address`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntry {
    pub address: Ipv4Addr,
    pub names: Vec<String>,
}

/// Where one of the boot's files goes in the guest, and how init leaves it.
/// Slots and sandbox runs set only `path`, so their files stay root's with
/// the archive's permission bits and are bound writable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "GuestFileRepr", into = "GuestFileRepr")]
pub struct GuestFile {
    pub path: String,
    /// Owns every copied entry, symbolic links included.
    pub owner: Option<FileOwner>,
    /// Replaces the permission bits of the copy's top entry only.
    pub mode: Option<u32>,
    pub read_only: bool,
}

impl From<String> for GuestFile {
    fn from(path: String) -> Self {
        GuestFile {
            path,
            owner: None,
            mode: None,
            read_only: false,
        }
    }
}

/// A file with nothing but a path is a bare string, so a config without
/// file settings keeps the form it has always had.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum GuestFileRepr {
    Path(String),
    Full {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<FileOwner>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        read_only: bool,
    },
}

impl From<GuestFileRepr> for GuestFile {
    fn from(repr: GuestFileRepr) -> Self {
        match repr {
            GuestFileRepr::Path(path) => path.into(),
            GuestFileRepr::Full {
                path,
                owner,
                mode,
                read_only,
            } => GuestFile {
                path,
                owner,
                mode,
                read_only,
            },
        }
    }
}

impl From<GuestFile> for GuestFileRepr {
    fn from(file: GuestFile) -> Self {
        if file == GuestFile::from(file.path.clone()) {
            return GuestFileRepr::Path(file.path);
        }
        GuestFileRepr::Full {
            path: file.path,
            owner: file.owner,
            mode: file.mode,
            read_only: file.read_only,
        }
    }
}

/// A numeric owner, written `UID:GID`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FileOwner {
    pub uid: u32,
    pub gid: u32,
}

impl std::str::FromStr for FileOwner {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let parsed = s
            .split_once(':')
            .and_then(|(uid, gid)| Some((owner_id(uid)?, owner_id(gid)?)));
        match parsed {
            Some((uid, gid)) => Ok(FileOwner { uid, gid }),
            None => bail!(
                "owner {s:?} is not UID:GID, each decimal and below {}",
                u32::MAX
            ),
        }
    }
}

/// u32's parser also takes a leading `+`, and chown reads u32::MAX, its -1,
/// as "leave this one unchanged".
fn owner_id(id: &str) -> Option<u32> {
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok().filter(|id| *id != u32::MAX)
}

impl TryFrom<String> for FileOwner {
    type Error = anyhow::Error;

    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl From<FileOwner> for String {
    fn from(owner: FileOwner) -> Self {
        owner.to_string()
    }
}

impl std::fmt::Display for FileOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.uid, self.gid)
    }
}

/// How init leaves a stack volume's root directory at every boot.
// [spec:ars:req:stack.volumes]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeRoot {
    pub owner: VolumeOwner,
    pub mode: u32,
}

/// Written `image` for the image's OCI user and group, or `UID:GID`.
// [spec:ars:req:stack.volumes]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum VolumeOwner {
    ImageUser,
    Id(FileOwner),
}

impl VolumeOwner {
    /// The ids to chown the root to; `user` is the image's resolved OCI
    /// user, None when the image names none and so runs as root.
    // [spec:ars:req:stack.volumes]
    pub fn ids(self, user: Option<&GuestIdentity>) -> Result<FileOwner> {
        let owner = match self {
            VolumeOwner::Id(owner) => owner,
            VolumeOwner::ImageUser => user.map_or(FileOwner::default(), |u| FileOwner {
                uid: u.uid,
                gid: u.gid,
            }),
        };
        // chown(2) reads an id of u32::MAX as "leave unchanged".
        if owner.uid == u32::MAX || owner.gid == u32::MAX {
            bail!("{owner} cannot own a volume; ids go up to {}", u32::MAX - 1);
        }
        Ok(owner)
    }
}

impl std::str::FromStr for VolumeOwner {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if s == "image" {
            return Ok(VolumeOwner::ImageUser);
        }
        let owner = VolumeOwner::Id(s.parse()?);
        owner.ids(None)?;
        Ok(owner)
    }
}

impl TryFrom<String> for VolumeOwner {
    type Error = anyhow::Error;

    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl From<VolumeOwner> for String {
    fn from(owner: VolumeOwner) -> Self {
        match owner {
            VolumeOwner::ImageUser => "image".into(),
            VolumeOwner::Id(owner) => owner.to_string(),
        }
    }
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

    // [spec:ars:req:stack.files/test]
    #[test]
    fn files_without_settings_stay_bare_paths() {
        let plain: GuestFile = serde_json::from_str(r#""/buildkite/hooks""#).unwrap();
        assert_eq!(plain, GuestFile::from("/buildkite/hooks".to_string()));
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#""/buildkite/hooks""#
        );

        let unit = GuestFile {
            path: "/run/secrets/admin_token".into(),
            owner: Some(FileOwner {
                uid: 10001,
                gid: 10002,
            }),
            mode: Some(0o400),
            read_only: true,
        };
        let json = serde_json::to_string(&unit).unwrap();
        assert_eq!(
            json,
            r#"{"path":"/run/secrets/admin_token","owner":"10001:10002","mode":256,"read_only":true}"#
        );
        assert_eq!(serde_json::from_str::<GuestFile>(&json).unwrap(), unit);
        assert_eq!(
            serde_json::from_str::<GuestFile>(r#"{"path":"/etc/x"}"#).unwrap(),
            GuestFile::from("/etc/x".to_string())
        );
        assert!(serde_json::from_str::<GuestFile>(r#"{"path":"/etc/x","owner":"root"}"#).is_err());
    }

    // [spec:ars:req:stack.files/test]
    #[test]
    fn owners_are_numeric_uid_and_gid() {
        assert_eq!(
            "10001:10002".parse::<FileOwner>().unwrap(),
            FileOwner {
                uid: 10001,
                gid: 10002
            }
        );
        assert_eq!(FileOwner::default().to_string(), "0:0");
        assert_eq!(
            "4294967294:0".parse::<FileOwner>().unwrap().uid,
            u32::MAX - 1
        );
        for bad in [
            "",
            "10001",
            "root:root",
            "1:",
            ":1",
            "1:2:3",
            "-1:0",
            "+1:0",
            "1:+0",
            " 1:0",
            "4294967295:0",
            "0:4294967295",
            "4294967296:0",
        ] {
            assert!(bad.parse::<FileOwner>().is_err(), "{bad}");
        }
    }

    // [spec:ars:req:stack.volumes/test]
    #[test]
    fn volume_roots_default_to_the_image_user() {
        let node = resolve_user("node", PASSWD, GROUP).unwrap();
        let app = FileOwner {
            uid: 10001,
            gid: 10002,
        };
        let node_ids = FileOwner {
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(VolumeOwner::ImageUser.ids(Some(&node)).unwrap(), node_ids);
        assert_eq!(
            VolumeOwner::ImageUser.ids(None).unwrap(),
            FileOwner::default()
        );
        assert_eq!(VolumeOwner::Id(app).ids(Some(&node)).unwrap(), app);
        let max = GuestIdentity {
            uid: u32::MAX,
            ..node
        };
        assert!(VolumeOwner::ImageUser.ids(Some(&max)).is_err());
        for bad in ["4294967295:0", "0:4294967295", "root", "images"] {
            assert!(bad.parse::<VolumeOwner>().is_err(), "{bad}");
        }
    }

    // [spec:ars:def:stack.identity/test]
    #[test]
    fn slot_configs_serialize_without_a_unit() {
        let json = r#"{"hostname":"h","dns":[],"env":[],"agent":["a"],"cache_paths":[],"files":[],"discard":false,"ssh_agent":false,"info":{"slot":"s","host":"h","image":"i","kernel":"k","arsonist":"0"}}"#;
        let slot: GuestConfig = serde_json::from_str(json).unwrap();
        assert_eq!(slot.unit, None);
        assert!(!serde_json::to_string(&slot).unwrap().contains(r#""unit""#));

        let unit = GuestConfig {
            unit: Some(UnitGuest {
                stack: "cicada".into(),
                unit: "ui".into(),
                address: Ipv4Addr::new(172, 31, 0, 14),
                links: vec![HostsEntry {
                    address: Ipv4Addr::new(172, 31, 0, 10),
                    names: vec!["server".into(), "ci.example.org".into()],
                }],
                ready: None,
            }),
            ..slot
        };
        let json = serde_json::to_string(&unit).unwrap();
        assert!(json.contains(r#""unit":{"stack":"cicada","unit":"ui","address":"172.31.0.14","links":[{"address":"172.31.0.10","names":["server","ci.example.org"]}]}"#), "{json}");
        assert_eq!(serde_json::from_str::<GuestConfig>(&json).unwrap(), unit);
    }

    // [spec:ars:req:stack.volumes/test]
    #[test]
    fn sandbox_volumes_serialize_without_a_root() {
        let volume = GuestVolume {
            label: "av-0123456789abc".into(),
            guest_path: "/var/lib/cicada".into(),
            root: None,
        };
        let json = serde_json::to_string(&volume).unwrap();
        assert_eq!(
            json,
            r#"{"label":"av-0123456789abc","guest_path":"/var/lib/cicada"}"#
        );
        assert_eq!(serde_json::from_str::<GuestVolume>(&json).unwrap(), volume);
        let app = VolumeOwner::Id(FileOwner {
            uid: 10001,
            gid: 10002,
        });
        for (owner, text) in [(VolumeOwner::ImageUser, "image"), (app, "10001:10002")] {
            let volume = GuestVolume {
                root: Some(VolumeRoot { owner, mode: 0o700 }),
                ..volume.clone()
            };
            let json = serde_json::to_string(&volume).unwrap();
            assert!(json.ends_with(&format!(r#""root":{{"owner":"{text}","mode":448}}}}"#)));
            assert_eq!(serde_json::from_str::<GuestVolume>(&json).unwrap(), volume);
        }
    }
}
