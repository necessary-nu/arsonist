//! The stacks' files that say which addresses names and members have here.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::warn_once;
use crate::stack::address::{ADDRESSES_FILE, Assignments};
use crate::stack::networks::{DIRECTORY_FILE, RemoteMembers};
use crate::stack::read_replaced;

/// How often the stacks' files are read however they look: two writes
/// within one tick of the file system's clock can look like one.
const REREAD: Duration = Duration::from_secs(5);

/// What the stacks' files say: the addresses this host gives names and its
/// own members, and those of other hosts' members the firewall was given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Files {
    pub(super) assignments: Assignments,
    pub(super) remote: RemoteMembers,
}

/// The stacks' files, read again once they change.
#[derive(Default)]
pub(super) struct Follow {
    pub(super) read: Files,
    seen: Option<(Instant, Vec<Stamp>)>,
    pub(super) failed: String,
}

/// A file's inode, modification time and size: a write replaces the file.
type Stamp = Option<(u64, i64, i64, u64)>;

impl Follow {
    /// Files that do not read leave what the last ones said.
    pub(super) fn look(&mut self, stacks: &Path) {
        let stamp = |file: &str| {
            let m = fs::metadata(stacks.join(file)).ok()?;
            Some((m.ino(), m.mtime(), m.mtime_nsec(), m.size()))
        };
        let now = [ADDRESSES_FILE, DIRECTORY_FILE].map(stamp).to_vec();
        if let Some((at, seen)) = &self.seen
            && *seen == now
            && at.elapsed() < REREAD
        {
            return;
        }
        let read = read_replaced(&stacks.join(ADDRESSES_FILE)).and_then(|assignments| {
            let remote = read_replaced(&stacks.join(DIRECTORY_FILE))?;
            Ok(Files {
                assignments,
                remote,
            })
        });
        match read {
            Ok(files) => {
                self.read = files;
                self.seen = Some((Instant::now(), now));
                self.failed.clear();
            }
            Err(e) => warn_once(&mut self.failed, &e),
        }
    }
}
