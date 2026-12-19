//! The setup file: what a deployment wants of Garage, the same file on
//! every host of a cluster. It lists the cluster's nodes, the S3 keys, and
//! the buckets with each key's rights on them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::admin::{Rights, Role};
use crate::secret::{read_plain, read_private};

/// Garage refuses a smaller capacity.
pub const MIN_CAPACITY: u64 = 1024;

/// The longest name a network's names table holds, as for a pool.
const MAX_NAME: usize = 32;

/// One of the cluster's nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The name the network maps to the node's member.
    pub name: String,
    pub id: String,
    pub zone: String,
    pub capacity: u64,
}

/// An S3 key, as Garage keeps it under its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub name: String,
    pub id: String,
    pub secret: String,
}

/// A bucket and the rights each key the file lists holds on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    pub name: String,
    /// By key name, in name order.
    pub grants: Vec<(String, Rights)>,
}

/// A setup file with its keys read.
#[derive(Debug, Clone)]
pub struct Setup {
    /// A cluster's nodes, the first of which sets the cluster up; none for
    /// a single node.
    pub nodes: Vec<Node>,
    pub keys: Vec<Key>,
    pub buckets: Vec<Bucket>,
}

/// A key as the file gives it, before its files are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFiles {
    pub name: String,
    pub id_file: PathBuf,
    pub secret_file: PathBuf,
}

/// A setup file as written, its key files not yet read.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub nodes: Vec<Node>,
    pub keys: Vec<KeyFiles>,
    pub buckets: Vec<Bucket>,
}

// [spec:ars:syn:garage.setup.file]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    node: Vec<NodeEntry>,
    #[serde(default)]
    keys: BTreeMap<String, KeyEntry>,
    #[serde(default)]
    buckets: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeEntry {
    name: String,
    id: String,
    zone: String,
    capacity: Capacity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    id_file: PathBuf,
    secret_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Capacity {
    Bytes(u64),
    Text(String),
}

impl Setup {
    /// The setup file at `path`, with every key's ID and secret read from
    /// its files, relative ones beside the setup file.
    // [spec:ars:req:garage.setup.file]
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        let parsed = Parsed::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut keys: Vec<Key> = Vec::new();
        for files in parsed.keys {
            let id = read_plain(&dir.join(&files.id_file))?;
            let secret = read_private(&dir.join(&files.secret_file))?;
            if let Some(other) = keys.iter().find(|key| key.id == id) {
                return Err(format!(
                    "{}: keys {} and {} have one key ID, {id}",
                    path.display(),
                    other.name,
                    files.name
                ));
            }
            keys.push(Key {
                name: files.name,
                id,
                secret,
            });
        }
        Ok(Self {
            nodes: parsed.nodes,
            keys,
            buckets: parsed.buckets,
        })
    }

    pub fn key(&self, name: &str) -> Option<&Key> {
        self.keys.iter().find(|key| key.name == name)
    }

    pub fn node_by_id(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.id == id)
    }

    /// The layout the file asks for.
    pub fn roles(&self) -> Vec<Role> {
        self.nodes
            .iter()
            .map(|node| Role {
                id: node.id.clone(),
                zone: node.zone.clone(),
                capacity: Some(node.capacity),
            })
            .collect()
    }
}

impl Parsed {
    /// The file's nodes, keys and buckets, or the first reason it is not
    /// one the setup can follow.
    // [spec:ars:req:garage.setup.file]
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: File = toml::from_str(text).map_err(|e| e.message().to_string())?;
        let mut nodes: Vec<Node> = Vec::new();
        for entry in file.node {
            let node = node(entry)?;
            if let Some(other) = nodes
                .iter()
                .find(|n| n.name == node.name || n.id == node.id)
            {
                return Err(format!(
                    "node {}: its name or ID is node {}'s too",
                    node.name, other.name
                ));
            }
            nodes.push(node);
        }
        let mut keys = Vec::new();
        for (name, entry) in file.keys {
            if !pool_name(&name) {
                return Err(format!(
                    "key {name:?}: a key's name is lowercase letters and digits, joined by \
                     single hyphens, at most {MAX_NAME} long"
                ));
            }
            keys.push(KeyFiles {
                name,
                id_file: entry.id_file,
                secret_file: entry.secret_file,
            });
        }
        let mut buckets = Vec::new();
        for (name, grants) in file.buckets {
            if !bucket_name(&name) {
                return Err(format!(
                    "bucket {name:?}: a bucket's name is 3 to 63 lowercase letters, digits and \
                     hyphens, beginning and ending with a letter or digit"
                ));
            }
            let mut rights = Vec::new();
            for (key, names) in grants {
                if !keys.iter().any(|k: &KeyFiles| k.name == key) {
                    return Err(format!(
                        "bucket {name}: key {key} has no [keys.{key}] table"
                    ));
                }
                let held =
                    parse_rights(&names).map_err(|e| format!("bucket {name}: key {key}: {e}"))?;
                rights.push((key, held));
            }
            buckets.push(Bucket {
                name,
                grants: rights,
            });
        }
        Ok(Self {
            nodes,
            keys,
            buckets,
        })
    }
}

fn node(entry: NodeEntry) -> Result<Node, String> {
    let name = entry.name;
    if !pool_name(&name) {
        return Err(format!(
            "node {name:?}: a node's name is the name the network maps to its member: \
             lowercase letters and digits, joined by single hyphens, at most {MAX_NAME} long"
        ));
    }
    let hex = entry
        .id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if entry.id.len() != 64 || !hex {
        return Err(format!(
            "node {name}: id {:?} is not a node ID, 64 lowercase hex digits",
            entry.id
        ));
    }
    if entry.zone.trim().is_empty() || entry.zone.chars().any(char::is_control) {
        return Err(format!("node {name}: zone {:?} names no zone", entry.zone));
    }
    let capacity = match entry.capacity {
        Capacity::Bytes(bytes) => bytes,
        Capacity::Text(text) => bytes(&text).map_err(|e| format!("node {name}: {e}"))?,
    };
    if capacity < MIN_CAPACITY {
        return Err(format!(
            "node {name}: capacity {capacity} is under Garage's least, {MIN_CAPACITY} bytes"
        ));
    }
    Ok(Node {
        name,
        id: entry.id,
        zone: entry.zone,
        capacity,
    })
}

fn parse_rights(names: &[String]) -> Result<Rights, String> {
    let mut rights = Rights::NONE;
    for name in names {
        match name.as_str() {
            "read" => rights.read = true,
            "write" => rights.write = true,
            "owner" => rights.owner = true,
            _ => return Err(format!("{name:?} is not a right: read, write or owner")),
        }
    }
    if rights.any() {
        Ok(rights)
    } else {
        Err("no right is given: list read, write or owner, or leave the key out".into())
    }
}

/// The pool name syntax, which a network's names follow.
fn pool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn bucket_name(name: &str) -> bool {
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && edge(name.bytes().next())
        && edge(name.bytes().last())
}

/// A capacity written as bytes, or as a whole number with a decimal (K, M,
/// G, T) or binary (Ki, Mi, Gi, Ti) unit, each with or without B.
// [spec:ars:syn:garage.setup.file]
fn bytes(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("capacity {text:?} is not a number of bytes"))?;
    let scale: u64 = match unit.trim().strip_suffix('B').unwrap_or(unit.trim()) {
        "" => 1,
        "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        _ => {
            return Err(format!(
                "capacity {text:?} has a unit Garage's sizes do not"
            ));
        }
    };
    number
        .checked_mul(scale)
        .ok_or_else(|| format!("capacity {text:?} is too large"))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::fake::{holds, scratch};

    const SECRET: &str = "the-control-planes-secret";

    fn id(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn nodes_text() -> String {
        let mut text = String::new();
        for n in 1..=3 {
            writeln!(
                text,
                "[[node]]\nname = \"garage-{n}\"\nid = \"{}\"\nzone = \"dc{n}\"\ncapacity = \"{n}G\"\n",
                id(n)
            )
            .unwrap_or_default();
        }
        text
    }

    const KEYS: &str = "[keys.cicada]\nid_file = \"keys/cicada.id\"\nsecret_file = \"keys/cicada.secret\"\n\n\
                        [keys.fdb-backup]\nid_file = \"keys/fdb-backup.id\"\nsecret_file = \"/abs/fdb-backup.secret\"\n\n\
                        [buckets.cicada]\ncicada = [\"read\", \"write\", \"owner\"]\n\n\
                        [buckets.cicada-fdb-backup]\nfdb-backup = [\"read\", \"write\"]\n";

    // A setup file lists each node once by a network name, a node ID, a
    // zone and a capacity of at least Garage's least, each key by a name
    // with its files, and each bucket with the rights of keys it names.
    // Anything else is refused.
    // [spec:ars:syn:garage.setup.file/test]
    // [spec:ars:req:garage.setup.file/test]
    #[test]
    fn each_node_key_and_bucket_is_named_once() -> Result<(), String> {
        struct Parsing {
            cluster: Result<Parsed, String>,
            single: Result<Parsed, String>,
            example: Result<Parsed, String>,
            capacities: Vec<(&'static str, Result<u64, String>)>,
            refused: Vec<(&'static str, Result<Parsed, String>)>,
        }
        fn parse() -> Parsing {
            let one = |name: &str, node_id: &str, zone: &str, capacity: &str| {
                format!(
                    "[[node]]\nname = \"{name}\"\nid = \"{node_id}\"\nzone = \"{zone}\"\ncapacity = {capacity}\n"
                )
            };
            let key = "[keys.k]\nid_file = \"k.id\"\nsecret_file = \"k.secret\"\n";
            let bucket =
                |name: &str, grants: &str| format!("{key}[buckets.\"{name}\"]\n{grants}\n");
            let refused = [
                ("node = []\nkind = 1".to_string(), "unknown field"),
                (one("Garage-1", &id(1), "dc1", "\"1G\""), "lowercase"),
                (one("garage--1", &id(1), "dc1", "\"1G\""), "single hyphens"),
                (one("garage-1", "abc", "dc1", "\"1G\""), "not a node ID"),
                (
                    one("garage-1", &id(10).to_uppercase(), "dc1", "\"1G\""),
                    "not a node ID",
                ),
                (one("garage-1", &id(1), " ", "\"1G\""), "names no zone"),
                (
                    one("garage-1", &id(1), "dc\\u0007", "\"1G\""),
                    "names no zone",
                ),
                (one("garage-1", &id(1), "dc1", "\"1Q\""), "unit"),
                (
                    one("garage-1", &id(1), "dc1", "\"1K\""),
                    "under Garage's least",
                ),
                (
                    format!(
                        "{}{}",
                        one("garage-1", &id(1), "dc1", "\"1G\""),
                        one("garage-1", &id(2), "dc2", "\"1G\"")
                    ),
                    "node garage-1's too",
                ),
                (
                    format!(
                        "{}{}",
                        one("garage-1", &id(1), "dc1", "\"1G\""),
                        one("garage-2", &id(1), "dc2", "\"1G\"")
                    ),
                    "node garage-1's too",
                ),
                (
                    format!("{}tags = []\n", one("garage-1", &id(1), "dc1", "\"1G\"")),
                    "unknown field",
                ),
                (
                    "[keys.Cicada]\nid_file = \"a\"\nsecret_file = \"b\"\n".to_string(),
                    "a key's name",
                ),
                ("[keys.k]\nid_file = \"a\"\n".to_string(), "missing field"),
                (bucket("ab", "k = [\"read\"]"), "a bucket's name"),
                (bucket("-abc", "k = [\"read\"]"), "a bucket's name"),
                (bucket("abc-", "k = [\"read\"]"), "a bucket's name"),
                (bucket("a.bc", "k = [\"read\"]"), "a bucket's name"),
                (bucket("abc", "k = []"), "no right is given"),
                (
                    bucket("abc", "k = [\"delete\"]"),
                    "\"delete\" is not a right",
                ),
                (
                    bucket("abc", "other = [\"read\"]"),
                    "key other has no [keys.other]",
                ),
            ];
            Parsing {
                cluster: Parsed::parse(&format!("{}{KEYS}", nodes_text())),
                single: Parsed::parse(KEYS),
                example: Parsed::parse(include_str!("../../../stacks/garage/setup.example.toml")),
                capacities: ["100G", "100GB", "4Gi", "4GiB", "1T", "2048", "2048B"]
                    .into_iter()
                    .map(|text| (text, bytes(text)))
                    .collect(),
                refused: refused
                    .into_iter()
                    .map(|(text, says)| (says, Parsed::parse(&text)))
                    .collect(),
            }
        }
        fn named_once(
            Parsing {
                cluster,
                single,
                example,
                capacities,
                refused,
            }: Parsing,
        ) -> Result<(), String> {
            let cluster = cluster?;
            let names: Vec<&str> = cluster.nodes.iter().map(|n| n.name.as_str()).collect();
            holds(
                names == ["garage-1", "garage-2", "garage-3"]
                    && cluster.nodes[2].capacity == 3_000_000_000
                    && cluster.nodes[0].id == id(1),
                format!("{:?}", cluster.nodes),
            )?;
            let keys: Vec<(&str, &str, &str)> = cluster
                .keys
                .iter()
                .map(|k| {
                    (
                        k.name.as_str(),
                        k.id_file.to_str().unwrap_or_default(),
                        k.secret_file.to_str().unwrap_or_default(),
                    )
                })
                .collect();
            holds(
                keys == [
                    ("cicada", "keys/cicada.id", "keys/cicada.secret"),
                    ("fdb-backup", "keys/fdb-backup.id", "/abs/fdb-backup.secret"),
                ],
                format!("{keys:?}"),
            )?;
            let all = Rights {
                read: true,
                write: true,
                owner: true,
            };
            let read_write = Rights {
                owner: false,
                ..all
            };
            holds(
                cluster.buckets
                    == [
                        Bucket {
                            name: "cicada".into(),
                            grants: vec![("cicada".into(), all)],
                        },
                        Bucket {
                            name: "cicada-fdb-backup".into(),
                            grants: vec![("fdb-backup".into(), read_write)],
                        },
                    ],
                format!("{:?}", cluster.buckets),
            )?;
            let single = single?;
            holds(
                single.nodes.is_empty() && single.keys.len() == 2 && single.buckets.len() == 2,
                format!("a single node: {single:?}"),
            )?;
            let example = example?;
            holds(
                example.nodes.len() == 3 && example.keys.len() == 2 && example.buckets.len() == 2,
                format!("the shipped example: {example:?}"),
            )?;
            let want: [u64; 7] = [
                100_000_000_000,
                100_000_000_000,
                4 << 30,
                4 << 30,
                1_000_000_000_000,
                2048,
                2048,
            ];
            for ((text, found), want) in capacities.into_iter().zip(want) {
                holds(found.as_ref() == Ok(&want), format!("{text}: {found:?}"))?;
            }
            for (says, found) in refused {
                let error = found.err().unwrap_or_default();
                holds(error.contains(says), format!("{says}: {error:?}"))?;
            }
            Ok(())
        }
        named_once(parse())
    }

    // Each key's ID and secret come from its files, relative ones beside
    // the setup file. A secret file others may read, an empty ID file and
    // two keys with one ID are refused, and no refusal carries a secret.
    // [spec:ars:req:garage.setup.file/test]
    #[test]
    fn keys_are_read_from_their_files() -> Result<(), String> {
        struct Reading {
            read: Result<Setup, String>,
            readable: Result<Setup, String>,
            empty_id: Result<Setup, String>,
            one_id: Result<Setup, String>,
        }
        fn read_cases() -> Reading {
            let dir = scratch("setup-file");
            let write = |name: &str, text: &str, mode: u32| {
                let path = dir.join(name);
                std::fs::create_dir_all(path.parent().unwrap_or(&dir)).ok();
                std::fs::write(&path, text).ok();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).ok();
            };
            let file = |text: &str| {
                write("setup.toml", text, 0o644);
                Setup::read(&dir.join("setup.toml"))
            };
            write("keys/a.id", "GK000000000000000000000001\n", 0o644);
            write("keys/a.secret", &format!("{SECRET}\n"), 0o400);
            write("keys/b.id", "GK000000000000000000000002", 0o644);
            let secret_b = dir.join("b.secret");
            write("b.secret", SECRET, 0o600);
            let both = format!(
                "[keys.a]\nid_file = \"keys/a.id\"\nsecret_file = \"keys/a.secret\"\n\
                 [keys.b]\nid_file = \"keys/b.id\"\nsecret_file = {:?}\n",
                secret_b.display().to_string()
            );
            let read = file(&both);
            write("keys/a.secret", SECRET, 0o640);
            let readable = file(&both);
            write("keys/a.secret", SECRET, 0o400);
            write("keys/a.id", " \n", 0o644);
            let empty_id = file(&both);
            write("keys/a.id", "GK000000000000000000000002", 0o644);
            let one_id = file(&both);
            std::fs::remove_dir_all(&dir).ok();
            Reading {
                read,
                readable,
                empty_id,
                one_id,
            }
        }
        fn read_from_files(
            Reading {
                read,
                readable,
                empty_id,
                one_id,
            }: Reading,
        ) -> Result<(), String> {
            let read = read?;
            let keys: Vec<(&str, &str, &str)> = read
                .keys
                .iter()
                .map(|k| (k.name.as_str(), k.id.as_str(), k.secret.as_str()))
                .collect();
            holds(
                keys == [
                    ("a", "GK000000000000000000000001", SECRET),
                    ("b", "GK000000000000000000000002", SECRET),
                ],
                format!("{:?}", read.keys.iter().map(|k| &k.id).collect::<Vec<_>>()),
            )?;
            for (refused, says) in [
                (readable, "has mode 640"),
                (empty_id, "is empty"),
                (one_id, "keys a and b have one key ID"),
            ] {
                let error = refused.err().unwrap_or_default();
                holds(error.contains(says), format!("{says}: {error:?}"))?;
                holds(!error.contains(SECRET), format!("a secret in {error:?}"))?;
            }
            Ok(())
        }
        read_from_files(read_cases())
    }
}
