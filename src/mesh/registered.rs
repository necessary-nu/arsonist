//! This host's members, as the mesh announces them: every membership a
//! registered stack declares whose address its unit holds in this host's
//! block, whether or not the unit has booted.
//!
//! `stack up` and `stack down` run in processes of their own, and change
//! the registrations and the addresses members hold under the stacks
//! lock. The mesh follows them by looking at those files once a second: a
//! write replaces a file with a new one, so a new inode or modification
//! time shows that something changed, and only then does the mesh take the
//! lock and read them. Stack commands need not know the mesh is running,
//! and nothing but root can change what it announces. Two writes within
//! one tick of the file system's clock could leave a recycled inode and
//! the same time, size and name behind, so the mesh also reads them every
//! [`REREAD_INTERVAL`] in any case.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use arsonist_mesh::announce::{Announcement, Entry};
use arsonist_mesh::directory::Directory;
use tokio::sync::watch;

use crate::net::Subnet;
use crate::stack::address::{ADDRESSES_FILE, Assignments};
use crate::stack::member_address::check_member_address;
use crate::stack::members::MemberName;
use crate::stack::registration::{self, REGISTRATION_FILE};
use crate::stack::{StacksLock, stacks_dir};
use crate::warn;

const FOLLOW_INTERVAL: Duration = Duration::from_secs(1);
const REREAD_INTERVAL: Duration = Duration::from_secs(30);

/// What this host announces, once known.
pub type Local = watch::Sender<Option<Arc<Announcement>>>;

/// This host's members under the stacks lock: on each network that lists
/// the host, by `blocks`, each member whose address its unit holds in the
/// host's block.
// [spec:ars:req:network.directory]
pub fn registered(
    host: &str,
    blocks: &BTreeMap<String, Subnet>,
    lock: &StacksLock,
) -> Result<Announcement> {
    let stacks = registration::load_all(lock)?;
    let assignments = Assignments::load(lock)?;
    let mut announcement = Announcement::new();
    for stack in &stacks {
        for joined in stack.memberships() {
            let Some(block) = blocks.get(joined.network) else {
                continue;
            };
            let held = assignments
                .members()
                .get(joined.network, joined.member())
                .filter(|held| held.stack == stack.name && held.unit == joined.unit)
                .filter(|held| check_member_address(*block, held.address).is_ok());
            let Some(held) = held else {
                continue;
            };
            let name = MemberName {
                member: joined.member().to_string(),
                host: host.to_string(),
            };
            let entry = Entry {
                address: held.address,
                serve: joined.membership.serve.clone(),
            };
            announcement
                .entry(joined.network.to_string())
                .or_default()
                .insert(name, entry);
        }
    }
    Ok(announcement)
}

/// What the registrations and the addresses members hold were written
/// as: each file's name, inode, modification time and size.
pub fn fingerprint(stacks: &Path) -> Vec<(String, u64, i64, i64, u64)> {
    let mut files = vec![ADDRESSES_FILE.to_string()];
    if let Ok(entries) = fs::read_dir(stacks) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.push(format!("{name}/{REGISTRATION_FILE}"));
        }
    }
    let mut seen: Vec<_> = files
        .into_iter()
        .filter_map(|file| {
            let m = fs::metadata(stacks.join(&file)).ok()?;
            Some((file, m.ino(), m.mtime(), m.mtime_nsec(), m.size()))
        })
        .collect();
    seen.sort();
    seen
}

/// Follows this host's registrations into `local` until `directory`
/// stops. A read that fails keeps the last announcement.
// [spec:ars:req:network.directory]
pub fn follow(
    state_dir: &Path,
    host: &str,
    blocks: &BTreeMap<String, Subnet>,
    local: &Local,
    directory: &Directory,
) {
    let stacks = stacks_dir(state_dir);
    let mut last = None;
    let mut failed = String::new();
    let mut read_at = Instant::now();
    loop {
        if last.as_ref() != Some(&fingerprint(&stacks)) || read_at.elapsed() >= REREAD_INTERVAL {
            read_at = Instant::now();
            let read = StacksLock::acquire(state_dir).and_then(|lock| {
                let seen = fingerprint(&stacks);
                Ok((seen, registered(host, blocks, &lock)?))
            });
            match read {
                Ok((seen, announcement)) => {
                    last = Some(seen);
                    failed.clear();
                    local.send_if_modified(|current| {
                        let changed = current.as_deref() != Some(&announcement);
                        if changed {
                            *current = Some(Arc::new(announcement));
                        }
                        changed
                    });
                }
                Err(e) if format!("{e:#}") != failed => {
                    failed = format!("{e:#}");
                    warn!("mesh: reading this host's members: {failed}");
                }
                Err(_) => {}
            }
        }
        if directory.stopped_within(FOLLOW_INTERVAL) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use super::*;
    use crate::config::Config;
    use crate::mesh::run::table_of;
    use crate::stack::Stack;
    use crate::stack::testing::{DIGEST, network_host, temp_dir};
    use arsonist_mesh::directory::Saved;

    fn stack() -> Stack {
        Stack::parse(
            &format!(
                "name = \"app\"\n\
                 [services.fdb]\nimage = \"x@{DIGEST}\"\n\
                 networks.fdb = {{ serve = [\"4500/tcp\", \"4500/udp\"] }}\n\
                 networks.spare = {{ name = \"db\", address = \"10.79.0.5\" }}\n\
                 [services.client]\nimage = \"x@{DIGEST}\"\n\
                 networks.fdb = {{ links = {{ \"fdb.arson-1\" = [\"4500/tcp\"] }} }}\n\
                 [services.plain]\nimage = \"x@{DIGEST}\"\n"
            ),
            Path::new("/srv/app/stack.toml"),
        )
        .unwrap()
    }

    fn up(config: &Config, lock: &StacksLock, stack: &Stack) {
        registration::save(lock, stack).unwrap();
        let mut assignments = Assignments::load(lock).unwrap();
        assignments
            .register(stack, config.stacks().unwrap().subnet)
            .unwrap();
        assignments
            .register_members(stack, &config.network_blocks())
            .unwrap();
        assignments.save(lock).unwrap();
    }

    fn down(lock: &StacksLock, stack: &str) {
        registration::remove(lock, stack).unwrap();
        let mut assignments = Assignments::load(lock).unwrap();
        assignments.release(stack);
        assignments.save(lock).unwrap();
    }

    fn lines(announcement: &Announcement) -> Vec<String> {
        announcement
            .iter()
            .flat_map(|(network, members)| {
                members.iter().map(move |(name, e)| {
                    let serve: Vec<String> = e.serve.iter().map(|p| p.to_string()).collect();
                    format!("{network} {name} {} {}", e.address, serve.join(" "))
                })
            })
            .map(|line| line.trim_end().to_string())
            .collect()
    }

    // [spec:ars:req:network.directory/test]
    #[test]
    fn registered_members_are_announced_with_ports() {
        let state = temp_dir("mesh-registered");
        let config = network_host("");
        let blocks = config.network_blocks();
        let lock = StacksLock::acquire(&state).unwrap();
        assert!(registered("arson-1", &blocks, &lock).unwrap().is_empty());
        up(&config, &lock, &stack());
        assert_eq!(
            lines(&registered("arson-1", &blocks, &lock).unwrap()),
            [
                "fdb client.arson-1 10.77.0.1",
                "fdb fdb.arson-1 10.77.0.2 4500/tcp 4500/udp",
                "spare db.arson-1 10.79.0.5",
            ]
        );
        let fdb_only: BTreeMap<String, Subnet> = blocks
            .iter()
            .filter(|(n, _)| *n == "fdb")
            .map(|(n, b)| (n.clone(), *b))
            .collect();
        assert_eq!(registered("arson-1", &fdb_only, &lock).unwrap().len(), 1);
        down(&lock, "app");
        assert!(registered("arson-1", &blocks, &lock).unwrap().is_empty());
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn every_write_changes_the_fingerprint() {
        let state = temp_dir("mesh-fingerprint");
        let config = network_host("");
        let stacks = stacks_dir(&state);
        assert!(fingerprint(&stacks).is_empty());
        let lock = StacksLock::acquire(&state).unwrap();
        assert!(
            fingerprint(&stacks).is_empty(),
            "the lock is not a registration"
        );
        up(&config, &lock, &stack());
        let first = fingerprint(&stacks);
        let files: Vec<&str> = first.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(files, ["addresses.json", "app/stack.json"]);
        assert_eq!(fingerprint(&stacks), first);
        // The same contents again: each write is a new file.
        Assignments::load(&lock).unwrap().save(&lock).unwrap();
        let second = fingerprint(&stacks);
        assert_ne!(second, first);
        fs::write(lock.dir().join("directory.json"), "{}").unwrap();
        assert_eq!(
            fingerprint(&stacks),
            second,
            "the directory is not followed"
        );
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }

    fn wait_for(
        rx: &mut watch::Receiver<Option<Arc<Announcement>>>,
        what: impl Fn(&Announcement) -> bool,
    ) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if rx.borrow_and_update().as_deref().is_some_and(&what) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    // [spec:ars:req:network.directory/test]
    #[test]
    fn stack_up_and_down_reach_the_announcement() {
        let state = temp_dir("mesh-follow");
        let config = network_host("");
        let blocks = config.network_blocks();
        let table = Arc::new(table_of(&config).unwrap());
        let directory = Directory::new(table, Saved::new());
        let (local, mut rx) = watch::channel(None);
        std::thread::scope(|s| {
            s.spawn(|| follow(&state, "arson-1", &blocks, &local, &directory));
            assert!(
                wait_for(&mut rx, |a| a.is_empty()),
                "known with nothing registered"
            );
            let lock = StacksLock::acquire(&state).unwrap();
            up(&config, &lock, &stack());
            drop(lock);
            assert!(wait_for(&mut rx, |a| lines(a).len() == 3), "after stack up");
            let lock = StacksLock::acquire(&state).unwrap();
            down(&lock, "app");
            drop(lock);
            assert!(wait_for(&mut rx, |a| a.is_empty()), "after stack down");
            directory.stop();
        });
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:network.directory/test]
    #[test]
    fn members_without_their_address_are_not_announced() {
        let state = temp_dir("mesh-unheld");
        let config = network_host("");
        let blocks = config.network_blocks();
        let lock = StacksLock::acquire(&state).unwrap();
        registration::save(&lock, &stack()).unwrap();
        // fdb's address is held for another stack, client's lies outside
        // arson-1's block, and db holds none.
        let held = |address: &str, stack: &str, unit: &str| {
            format!(r#"{{ "address": "{address}", "stack": "{stack}", "unit": "{unit}" }}"#)
        };
        fs::write(
            lock.dir().join(ADDRESSES_FILE),
            format!(
                r#"{{ "stacks": {{ "app": {{ "fdb": 0, "client": 1, "plain": 2 }} }},
                    "members": {{ "fdb": {{ "fdb": {}, "client": {} }} }} }}"#,
                held("10.77.0.2", "other", "fdb"),
                held("10.77.0.20", "app", "client"),
            ),
        )
        .unwrap();
        assert!(registered("arson-1", &blocks, &lock).unwrap().is_empty());
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }
}
