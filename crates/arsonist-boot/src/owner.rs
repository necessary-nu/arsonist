//! Who owns what init places in the guest: the boot's files and the roots
//! of stack volumes.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Why an owner string or id pair cannot own a guest file or volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerError(String);

impl fmt::Display for OwnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OwnerError {}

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
    type Err = OwnerError;

    fn from_str(s: &str) -> Result<Self, OwnerError> {
        let parsed = s
            .split_once(':')
            .and_then(|(uid, gid)| Some((owner_id(uid)?, owner_id(gid)?)));
        match parsed {
            Some((uid, gid)) => Ok(FileOwner { uid, gid }),
            None => Err(OwnerError(format!(
                "owner {s:?} is not UID:GID, each decimal and below {}",
                u32::MAX
            ))),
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
    type Error = OwnerError;

    fn try_from(s: String) -> Result<Self, OwnerError> {
        s.parse()
    }
}

impl From<FileOwner> for String {
    fn from(owner: FileOwner) -> Self {
        owner.to_string()
    }
}

impl fmt::Display for FileOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
    /// The ids to chown the root to; `image_user` is the uid and primary gid
    /// of the image's resolved OCI user, None when the image names none and
    /// so runs as root.
    // [spec:ars:req:stack.volumes]
    pub fn ids(self, image_user: Option<FileOwner>) -> Result<FileOwner, OwnerError> {
        let owner = match self {
            VolumeOwner::Id(owner) => owner,
            VolumeOwner::ImageUser => image_user.unwrap_or_default(),
        };
        // chown(2) reads an id of u32::MAX as "leave unchanged".
        if owner.uid == u32::MAX || owner.gid == u32::MAX {
            return Err(OwnerError(format!(
                "{owner} cannot own a volume; ids go up to {}",
                u32::MAX - 1
            )));
        }
        Ok(owner)
    }
}

impl std::str::FromStr for VolumeOwner {
    type Err = OwnerError;

    fn from_str(s: &str) -> Result<Self, OwnerError> {
        if s == "image" {
            return Ok(VolumeOwner::ImageUser);
        }
        let owner = VolumeOwner::Id(s.parse()?);
        owner.ids(None)?;
        Ok(owner)
    }
}

impl TryFrom<String> for VolumeOwner {
    type Error = OwnerError;

    fn try_from(s: String) -> Result<Self, OwnerError> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let node = FileOwner {
            uid: 1000,
            gid: 1000,
        };
        let app = FileOwner {
            uid: 10001,
            gid: 10002,
        };
        assert_eq!(VolumeOwner::ImageUser.ids(Some(node)).unwrap(), node);
        assert_eq!(
            VolumeOwner::ImageUser.ids(None).unwrap(),
            FileOwner::default()
        );
        assert_eq!(VolumeOwner::Id(app).ids(Some(node)).unwrap(), app);
        let max = FileOwner {
            uid: u32::MAX,
            ..node
        };
        assert!(VolumeOwner::ImageUser.ids(Some(max)).is_err());
        for bad in ["4294967295:0", "0:4294967295", "root", "images"] {
            assert!(bad.parse::<VolumeOwner>().is_err(), "{bad}");
        }
    }
}
