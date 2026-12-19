//! The keys and buckets a setup file names, brought to what it asks for.
//!
//! The file is the whole truth about the keys and buckets it names: each
//! bucket's keys and their rights, and every key's secret. A key it names
//! that holds a right on some other bucket serves something the file does
//! not know of, so the run stops before it writes rather than guess. Keys
//! and buckets the file does not name are left alone.

use crate::admin::{Admin, BucketInfo, KeyInfo, Rights};
use crate::setup_file::{Key, Setup};

/// What a run changed in Garage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    ImportedKey {
        name: String,
        id: String,
    },
    MayNotCreateBuckets {
        id: String,
    },
    CreatedBucket {
        bucket: String,
    },
    Granted {
        bucket: String,
        key: String,
        rights: Rights,
    },
    Revoked {
        bucket: String,
        key: String,
        rights: Rights,
    },
}

impl Change {
    pub fn line(&self) -> String {
        match self {
            Self::ImportedKey { name, id } => format!("imported key {id} as {name}"),
            Self::MayNotCreateBuckets { id } => {
                format!("took from key {id} the right to create buckets")
            }
            Self::CreatedBucket { bucket } => format!("created bucket {bucket}"),
            Self::Granted {
                bucket,
                key,
                rights,
            } => format!(
                "granted {} on {bucket} to key {key}",
                rights.names().join(", ")
            ),
            Self::Revoked {
                bucket,
                key,
                rights,
            } => format!(
                "revoked {} on {bucket} from key {key}",
                rights.names().join(", ")
            ),
        }
    }
}

/// Brings Garage's keys and buckets to what `setup` asks for, writing only
/// what is missing. Every refusal comes before the first write.
// [spec:ars:req:garage.setup.keys]
pub fn ensure(admin: &impl Admin, setup: &Setup) -> Result<Vec<Change>, String> {
    let mut found = Vec::new();
    for bucket in &setup.buckets {
        found.push(admin.bucket(&bucket.name)?);
    }
    let mut held = Vec::new();
    for key in &setup.keys {
        let info = admin.key(&key.id)?;
        if let Some(info) = &info {
            check_held(info, key, &found)?;
        }
        held.push(info);
    }

    let mut changes = Vec::new();
    for (key, info) in setup.keys.iter().zip(&held) {
        match info {
            None => {
                admin.import_key(&key.id, &key.secret, &key.name)?;
                changes.push(Change::ImportedKey {
                    name: key.name.clone(),
                    id: key.id.clone(),
                });
            }
            Some(info) if info.permissions.create_bucket => {
                admin.deny_create_bucket(&key.id)?;
                changes.push(Change::MayNotCreateBuckets { id: key.id.clone() });
            }
            Some(_) => {}
        }
    }
    for (bucket, found) in setup.buckets.iter().zip(found) {
        let info = if let Some(info) = found {
            info
        } else {
            changes.push(Change::CreatedBucket {
                bucket: bucket.name.clone(),
            });
            admin.create_bucket(&bucket.name)?
        };
        let wanted: Vec<(&str, Rights)> = bucket
            .grants
            .iter()
            .filter_map(|(name, rights)| setup.key(name).map(|key| (key.id.as_str(), *rights)))
            .collect();
        converge_bucket(admin, &bucket.name, &info, &wanted, &mut changes)?;
    }
    Ok(changes)
}

/// Takes every right on the bucket from the keys `wanted` does not list,
/// then gives each listed key what it lacks and takes what it should not
/// hold.
fn converge_bucket(
    admin: &impl Admin,
    name: &str,
    info: &BucketInfo,
    wanted: &[(&str, Rights)],
    changes: &mut Vec<Change>,
) -> Result<(), String> {
    for holder in &info.keys {
        let listed = wanted.iter().any(|(id, _)| *id == holder.access_key_id);
        if !listed && holder.permissions.any() {
            admin.deny(&info.id, &holder.access_key_id, holder.permissions)?;
            changes.push(Change::Revoked {
                bucket: name.to_string(),
                key: holder.access_key_id.clone(),
                rights: holder.permissions,
            });
        }
    }
    for (id, rights) in wanted {
        let held = info
            .keys
            .iter()
            .find(|holder| holder.access_key_id == *id)
            .map_or(Rights::NONE, |holder| holder.permissions);
        let lacking = rights.without(held);
        if lacking.any() {
            admin.allow(&info.id, id, lacking)?;
            changes.push(Change::Granted {
                bucket: name.to_string(),
                key: (*id).to_string(),
                rights: lacking,
            });
        }
        let extra = held.without(*rights);
        if extra.any() {
            admin.deny(&info.id, id, extra)?;
            changes.push(Change::Revoked {
                bucket: name.to_string(),
                key: (*id).to_string(),
                rights: extra,
            });
        }
    }
    Ok(())
}

/// A key Garage already holds must have the file's secret, and may hold
/// rights only on the buckets the file names. No refusal carries a secret.
// [spec:ars:req:garage.setup.keys]
fn check_held(held: &KeyInfo, key: &Key, found: &[Option<BucketInfo>]) -> Result<(), String> {
    if held.secret_access_key.as_deref() != Some(key.secret.as_str()) {
        return Err(format!(
            "Garage holds key {} ({}) with another secret than the file's, and never takes \
             another secret for a key ID it holds: make a new key",
            key.id, key.name
        ));
    }
    let named = |id: &str| found.iter().flatten().any(|bucket| bucket.id == id);
    if let Some(other) = held
        .buckets
        .iter()
        .find(|bucket| bucket.permissions.any() && !named(&bucket.id))
    {
        let bucket = other
            .global_aliases
            .iter()
            .chain(&other.local_aliases)
            .next()
            .unwrap_or(&other.id);
        return Err(format!(
            "key {} ({}) holds {} on bucket {bucket}, which the setup file does not name: \
             it serves something the file does not know of",
            key.id,
            key.name,
            other.permissions.names().join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{ALL, FakeGarage, READ_WRITE, holds};
    use crate::setup_file::Bucket;

    /// A case's name, outcome and the writes it made.
    type Case = (&'static str, Result<Vec<Change>, String>, Vec<String>);

    const SERVER: &str = "GK00000000000000000000beef";
    const BACKUP: &str = "GK0000000000000000000ba0c0";
    const NEXT: &str = "GK0000000000000000000ba0c1";
    const SECRET: &str = "ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c0ba0c";

    fn key(name: &str, id: &str) -> Key {
        Key {
            name: name.into(),
            id: id.into(),
            secret: SECRET.into(),
        }
    }

    /// The control plane's key owning its bucket, and the backups' keys
    /// reading and writing theirs.
    fn setup(backups: &[(&str, &str)]) -> Setup {
        let mut keys = vec![key("cicada", SERVER)];
        keys.extend(backups.iter().map(|(name, id)| key(name, id)));
        Setup {
            nodes: Vec::new(),
            keys,
            buckets: vec![
                Bucket {
                    name: "cicada".into(),
                    grants: vec![("cicada".into(), ALL)],
                },
                Bucket {
                    name: "cicada-fdb-backup".into(),
                    grants: backups
                        .iter()
                        .map(|(name, _)| ((*name).to_string(), READ_WRITE))
                        .collect(),
                },
            ],
        }
    }

    // A first run imports every key, creates every bucket and grants each
    // key its rights and no more; a second run writes nothing.
    // [spec:ars:req:garage.setup.keys/test]
    #[test]
    fn keys_and_buckets_are_set_up_once() -> Result<(), String> {
        struct SetUp {
            first: Result<Vec<Change>, String>,
            server: Rights,
            backup: Rights,
            across: (Rights, Rights),
            creates_buckets: (bool, bool),
            again: Result<Vec<Change>, String>,
            again_writes: usize,
        }
        fn set_up_twice() -> SetUp {
            let garage = FakeGarage::node("n");
            let wanted = setup(&[("fdb-backup", BACKUP)]);
            let first = ensure(&garage, &wanted);
            let writes = garage.writes.borrow().len();
            let ours = garage.bucket_id("cicada").unwrap_or_default();
            let backups = garage.bucket_id("cicada-fdb-backup").unwrap_or_default();
            let again = ensure(&garage, &wanted);
            SetUp {
                first,
                server: garage.rights_of(&ours, SERVER),
                backup: garage.rights_of(&backups, BACKUP),
                across: (
                    garage.rights_of(&backups, SERVER),
                    garage.rights_of(&ours, BACKUP),
                ),
                creates_buckets: (
                    garage.creates_buckets(SERVER),
                    garage.creates_buckets(BACKUP),
                ),
                again,
                again_writes: garage.writes.borrow().len() - writes,
            }
        }
        fn set_up_once(
            SetUp {
                first,
                server,
                backup,
                across,
                creates_buckets,
                again,
                again_writes,
            }: SetUp,
        ) -> Result<(), String> {
            let first = first?;
            let want = [
                Change::ImportedKey {
                    name: "cicada".into(),
                    id: SERVER.into(),
                },
                Change::ImportedKey {
                    name: "fdb-backup".into(),
                    id: BACKUP.into(),
                },
                Change::CreatedBucket {
                    bucket: "cicada".into(),
                },
                Change::Granted {
                    bucket: "cicada".into(),
                    key: SERVER.into(),
                    rights: ALL,
                },
                Change::CreatedBucket {
                    bucket: "cicada-fdb-backup".into(),
                },
                Change::Granted {
                    bucket: "cicada-fdb-backup".into(),
                    key: BACKUP.into(),
                    rights: READ_WRITE,
                },
            ];
            holds(first == want, format!("the first run: {first:?}"))?;
            holds(
                server == ALL && backup == READ_WRITE,
                format!("{server:?} {backup:?}"),
            )?;
            holds(
                across == (Rights::NONE, Rights::NONE),
                format!("across: {across:?}"),
            )?;
            holds(
                creates_buckets == (false, false),
                format!("creates buckets: {creates_buckets:?}"),
            )?;
            let again = again?;
            holds(
                again.is_empty() && again_writes == 0,
                format!("the rerun: {again:?}, {again_writes} writes"),
            )
        }
        set_up_once(set_up_twice())
    }

    // On a bucket the file names, every other key loses its rights and each
    // listed key ends with exactly its own, and a key the file names loses
    // the right to create buckets. While the backups move to a new key both
    // keep read and write; once the file lists the new key alone the old
    // one loses them.
    // [spec:ars:req:garage.setup.keys/test]
    #[test]
    fn only_the_files_keys_keep_rights() -> Result<(), String> {
        struct Converged {
            changes: Result<Vec<Change>, String>,
            stranger: Rights,
            backup: Rights,
            server_creates_buckets: bool,
            moving: (Rights, Rights),
            moved: (Rights, Rights),
        }
        fn converge() -> Converged {
            let garage = FakeGarage::node("n");
            garage.hold(SERVER, SECRET, true);
            garage.hold(BACKUP, SECRET, false);
            let ours = garage.add_bucket("cicada");
            let backups = garage.add_bucket("cicada-fdb-backup");
            garage.set(&ours, SERVER, ALL);
            garage.set(&backups, "GKstranger", ALL);
            garage.set(&backups, BACKUP, ALL);
            let changes = ensure(&garage, &setup(&[("fdb-backup", BACKUP)]));
            let stranger = garage.rights_of(&backups, "GKstranger");
            let backup = garage.rights_of(&backups, BACKUP);
            let server_creates_buckets = garage.creates_buckets(SERVER);
            let both = setup(&[("fdb-backup", BACKUP), ("fdb-backup-next", NEXT)]);
            ensure(&garage, &both).ok();
            let moving = (
                garage.rights_of(&backups, BACKUP),
                garage.rights_of(&backups, NEXT),
            );
            ensure(&garage, &setup(&[("fdb-backup-next", NEXT)])).ok();
            let moved = (
                garage.rights_of(&backups, BACKUP),
                garage.rights_of(&backups, NEXT),
            );
            Converged {
                changes,
                stranger,
                backup,
                server_creates_buckets,
                moving,
                moved,
            }
        }
        fn converged(
            Converged {
                changes,
                stranger,
                backup,
                server_creates_buckets,
                moving,
                moved,
            }: Converged,
        ) -> Result<(), String> {
            let changes = changes?;
            let owner = Rights {
                owner: true,
                ..Rights::NONE
            };
            let want = [
                Change::MayNotCreateBuckets { id: SERVER.into() },
                Change::Revoked {
                    bucket: "cicada-fdb-backup".into(),
                    key: "GKstranger".into(),
                    rights: ALL,
                },
                Change::Revoked {
                    bucket: "cicada-fdb-backup".into(),
                    key: BACKUP.into(),
                    rights: owner,
                },
            ];
            holds(changes == want, format!("{changes:?}"))?;
            holds(
                stranger == Rights::NONE && backup == READ_WRITE && !server_creates_buckets,
                format!("{stranger:?} {backup:?} {server_creates_buckets}"),
            )?;
            holds(
                moving == (READ_WRITE, READ_WRITE),
                format!("while moving: {moving:?}"),
            )?;
            holds(
                moved == (Rights::NONE, READ_WRITE),
                format!("moved: {moved:?}"),
            )
        }
        converged(converge())
    }

    // A key Garage holds with another secret, a key the file names that
    // holds a right on a bucket the file does not name, and a key Garage
    // deleted once are each refused, before any write, and no refusal
    // carries a secret.
    // [spec:ars:req:garage.setup.keys/test]
    #[test]
    fn foreign_keys_are_refused_unchanged() -> Result<(), String> {
        struct Refused {
            cases: Vec<Case>,
        }
        fn refuse() -> Refused {
            let other_secret = FakeGarage::node("n");
            other_secret.hold(BACKUP, "another", false);
            let elsewhere = FakeGarage::node("n");
            elsewhere.hold(BACKUP, SECRET, false);
            let theirs = elsewhere.add_bucket("theirs");
            elsewhere.set(&theirs, BACKUP, READ_WRITE);
            let deleted = FakeGarage::node("n");
            deleted.deleted.borrow_mut().insert(SERVER.into());
            let wanted = setup(&[("fdb-backup", BACKUP)]);
            let mut cases = Vec::new();
            for (says, garage) in [
                ("with another secret", &other_secret),
                ("holds read, write on bucket theirs", &elsewhere),
                (
                    "deleted key GK00000000000000000000beef (cicada) once",
                    &deleted,
                ),
            ] {
                let outcome = ensure(garage, &wanted);
                cases.push((says, outcome, garage.writes.borrow().clone()));
            }
            Refused { cases }
        }
        fn refused_unchanged(Refused { cases }: Refused) -> Result<(), String> {
            for (says, outcome, writes) in cases {
                let error = outcome.err().unwrap_or_default();
                holds(error.contains(says), format!("{says}: {error:?}"))?;
                holds(!error.contains(SECRET), format!("a secret in {error:?}"))?;
                holds(writes.is_empty(), format!("{says}: wrote {writes:?}"))?;
            }
            Ok(())
        }
        refused_unchanged(refuse())
    }
}
