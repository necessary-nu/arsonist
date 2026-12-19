//! A Garage in memory for the setup's tests: keys with their secrets and
//! create-bucket rights, keys it deleted once, buckets by global name,
//! per-bucket rights, one node's layout and health, and the peers it cannot
//! reach. Records every write and every dial.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use crate::admin::{
    Admin, BucketInfo, BucketKey, Health, KeyBucket, KeyInfo, KeyPermissions, Layout, Rights, Role,
    StagedRole,
};

pub const ALL: Rights = Rights {
    read: true,
    write: true,
    owner: true,
};

pub const READ_WRITE: Rights = Rights {
    read: true,
    write: true,
    owner: false,
};

#[derive(Default)]
pub struct FakeGarage {
    pub keys: RefCell<BTreeMap<String, (String, bool)>>,
    /// IDs Garage deleted once, which it never takes again.
    pub deleted: RefCell<BTreeSet<String>>,
    buckets: RefCell<BTreeMap<String, String>>,
    rights: RefCell<BTreeMap<(String, String), Rights>>,
    pub writes: RefCell<Vec<String>>,
    id: String,
    pub layout: RefCell<Layout>,
    /// A layout that reaches the node once `layout` has been asked for so
    /// many more times.
    arriving: RefCell<Option<(usize, Layout)>>,
    health: RefCell<Option<Health>>,
    /// The names of the peers a dial does not reach.
    pub unreachable: RefCell<BTreeSet<String>>,
}

impl FakeGarage {
    /// A fresh node, with no layout and no keys.
    pub fn node(id: &str) -> Self {
        Self {
            id: id.to_string(),
            ..Self::default()
        }
    }

    pub fn health_is(&self, health: Health) {
        *self.health.borrow_mut() = Some(health);
    }

    /// `layout` reaches the node after `asked` more questions for it.
    pub fn layout_after(&self, asked: usize, layout: Layout) {
        *self.arriving.borrow_mut() = Some((asked, layout));
    }

    pub fn hold(&self, id: &str, secret: &str, create_bucket: bool) {
        self.keys
            .borrow_mut()
            .insert(id.into(), (secret.into(), create_bucket));
    }

    pub fn bucket_id(&self, name: &str) -> Option<String> {
        self.buckets.borrow().get(name).cloned()
    }

    pub fn add_bucket(&self, name: &str) -> String {
        let id = format!("id-{name}");
        self.buckets.borrow_mut().insert(name.into(), id.clone());
        id
    }

    pub fn set(&self, bucket: &str, key: &str, rights: Rights) {
        self.rights
            .borrow_mut()
            .insert((bucket.into(), key.into()), rights);
    }

    pub fn rights_of(&self, bucket: &str, key: &str) -> Rights {
        self.rights
            .borrow()
            .get(&(bucket.to_string(), key.to_string()))
            .copied()
            .unwrap_or_default()
    }

    pub fn creates_buckets(&self, key: &str) -> bool {
        self.keys.borrow().get(key).is_some_and(|k| k.1)
    }
}

impl Admin for FakeGarage {
    fn node_id(&self) -> Result<String, String> {
        Ok(self.id.clone())
    }

    fn connect(&self, peers: &[String]) -> Result<Vec<Option<String>>, String> {
        self.writes
            .borrow_mut()
            .push(format!("connect {}", peers.join(" ")));
        let unreachable = self.unreachable.borrow();
        Ok(peers
            .iter()
            .map(|peer| {
                let name = peer
                    .split_once('@')
                    .and_then(|(_, at)| at.split_once(':'))
                    .map_or("", |(name, _)| name);
                unreachable
                    .contains(name)
                    .then(|| format!("connect to {name} timed out"))
            })
            .collect())
    }

    fn layout(&self) -> Result<Layout, String> {
        let mut arriving = self.arriving.borrow_mut();
        if let Some((asked, layout)) = arriving.as_mut() {
            if *asked == 0 {
                *self.layout.borrow_mut() = layout.clone();
                *arriving = None;
            } else {
                *asked -= 1;
            }
        }
        Ok(self.layout.borrow().clone())
    }

    fn stage(&self, roles: &[Role]) -> Result<Layout, String> {
        let staged: Vec<String> = roles
            .iter()
            .map(|r| format!("{}/{}/{}", r.id, r.zone, r.capacity.unwrap_or_default()))
            .collect();
        self.writes
            .borrow_mut()
            .push(format!("stage {}", staged.join(" ")));
        let mut layout = self.layout.borrow_mut();
        for role in roles {
            layout.staged_role_changes.retain(|s| s.id != role.id);
            layout.staged_role_changes.push(StagedRole {
                id: role.id.clone(),
                zone: Some(role.zone.clone()),
                capacity: role.capacity,
                remove: false,
            });
        }
        Ok(layout.clone())
    }

    fn apply(&self, version: u64) -> Result<Layout, String> {
        let mut layout = self.layout.borrow_mut();
        if version != layout.version + 1 {
            return Err("ApplyClusterLayout: Invalid new layout version".into());
        }
        self.writes.borrow_mut().push(format!("apply {version}"));
        for staged in std::mem::take(&mut layout.staged_role_changes) {
            layout.roles.retain(|r| r.id != staged.id);
            if !staged.remove {
                layout.roles.push(Role {
                    id: staged.id,
                    zone: staged.zone.unwrap_or_default(),
                    capacity: staged.capacity,
                });
            }
        }
        layout.version = version;
        Ok(layout.clone())
    }

    fn health(&self) -> Result<Health, String> {
        Ok(self.health.borrow().clone().unwrap_or(Health {
            status: "unavailable".into(),
            storage_nodes: 0,
            storage_nodes_up: 0,
            partitions: 256,
            partitions_quorum: 0,
        }))
    }

    fn key(&self, id: &str) -> Result<Option<KeyInfo>, String> {
        let keys = self.keys.borrow();
        let Some((secret, create_bucket)) = keys.get(id) else {
            return Ok(None);
        };
        let names: BTreeMap<String, String> = self
            .buckets
            .borrow()
            .iter()
            .map(|(name, id)| (id.clone(), name.clone()))
            .collect();
        let buckets = self
            .rights
            .borrow()
            .iter()
            .filter(|((_, key), rights)| key == id && rights.any())
            .map(|((bucket, _), rights)| KeyBucket {
                id: bucket.clone(),
                global_aliases: names.get(bucket).cloned().into_iter().collect(),
                local_aliases: Vec::new(),
                permissions: *rights,
            })
            .collect();
        Ok(Some(KeyInfo {
            secret_access_key: Some(secret.clone()),
            permissions: KeyPermissions {
                create_bucket: *create_bucket,
            },
            buckets,
        }))
    }

    fn import_key(&self, id: &str, secret: &str, name: &str) -> Result<(), String> {
        if self.deleted.borrow().contains(id) {
            return Err(format!(
                "Garage deleted key {id} ({name}) once and never takes its ID again: make a new key"
            ));
        }
        self.writes
            .borrow_mut()
            .push(format!("import {id} as {name}"));
        self.hold(id, secret, false);
        Ok(())
    }

    fn deny_create_bucket(&self, id: &str) -> Result<(), String> {
        self.writes
            .borrow_mut()
            .push(format!("deny-create-bucket {id}"));
        if let Some(key) = self.keys.borrow_mut().get_mut(id) {
            key.1 = false;
        }
        Ok(())
    }

    fn bucket(&self, name: &str) -> Result<Option<BucketInfo>, String> {
        Ok(self.bucket_id(name).map(|id| BucketInfo {
            keys: self
                .rights
                .borrow()
                .iter()
                .filter(|((bucket, _), _)| *bucket == id)
                .map(|((_, key), rights)| BucketKey {
                    access_key_id: key.clone(),
                    permissions: *rights,
                })
                .collect(),
            id,
        }))
    }

    fn create_bucket(&self, name: &str) -> Result<BucketInfo, String> {
        self.writes.borrow_mut().push(format!("create {name}"));
        Ok(BucketInfo {
            id: self.add_bucket(name),
            keys: Vec::new(),
        })
    }

    fn allow(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String> {
        self.writes
            .borrow_mut()
            .push(format!("allow {bucket} {key} {:?}", rights.names()));
        let held = self.rights_of(bucket, key);
        self.set(
            bucket,
            key,
            Rights {
                read: held.read || rights.read,
                write: held.write || rights.write,
                owner: held.owner || rights.owner,
            },
        );
        Ok(())
    }

    fn deny(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String> {
        self.writes
            .borrow_mut()
            .push(format!("deny {bucket} {key} {:?}", rights.names()));
        self.set(bucket, key, self.rights_of(bucket, key).without(rights));
        Ok(())
    }
}

/// `Ok` when `holds`, or `what` as the failure.
pub fn holds(holds: bool, what: impl std::fmt::Display) -> Result<(), String> {
    if holds { Ok(()) } else { Err(what.to_string()) }
}

/// A new empty directory for one test.
pub fn scratch(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "garage-setup-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    dir
}
