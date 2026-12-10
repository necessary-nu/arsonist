//! Whether anything already runs under a unit's UID: a Firecracker left
//! from an earlier boot, or a slot or sandbox run of another Arsonist whose
//! configuration overlaps this one's.

use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// A process that exits during the scan is not running under the UID.
fn gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Whether a `/proc/<pid>/status` names `id` as any of its real,
/// effective, saved or filesystem UIDs or GIDs. Units run as UID and GID
/// `id` alike.
// [spec:ars:req:stack.lifecycle]
fn status_uses(status: &str, id: u32) -> bool {
    status.lines().any(|line| {
        let ids = line
            .strip_prefix("Uid:")
            .or_else(|| line.strip_prefix("Gid:"));
        ids.is_some_and(|ids| ids.split_whitespace().any(|v| v.parse() == Ok(id)))
    })
}

/// The processes under `proc` with a thread whose credentials use `id`.
/// Credentials belong to threads, so each thread is checked, not only the
/// process's first.
// [spec:ars:req:stack.lifecycle]
pub(super) fn processes_using(proc: &Path, id: u32) -> Result<Vec<u32>> {
    let mut found = vec![];
    for entry in fs::read_dir(proc).with_context(|| format!("listing {}", proc.display()))? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let tasks = match fs::read_dir(entry.path().join("task")) {
            Ok(tasks) => tasks,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(e).with_context(|| format!("listing {pid}'s threads")),
        };
        for task in tasks {
            let status = match task.and_then(|t| fs::read_to_string(t.path().join("status"))) {
                Ok(status) => status,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(e).with_context(|| format!("reading {pid}'s status")),
            };
            if status_uses(&status, id) {
                found.push(pid);
                break;
            }
        }
    }
    found.sort_unstable();
    Ok(found)
}

// [spec:ars:req:stack.lifecycle]
pub(super) fn refuse_if_in_use(id: u32) -> Result<()> {
    let pids = processes_using(Path::new("/proc"), id)?;
    if !pids.is_empty() {
        let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
        bail!(
            "uid {id} is in use by process {}; a unit does not boot while anything runs under its uid",
            pids.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::testing::temp_dir;

    fn status(uid: [u32; 4], gid: [u32; 4]) -> String {
        let row = |ids: [u32; 4]| ids.map(|i| i.to_string()).join("\t");
        format!(
            "Name:\tfirecracker\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t7\nPid:\t7\nUid:\t{}\nGid:\t{}\nGroups:\t800001\n",
            row(uid),
            row(gid)
        )
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn any_uid_or_gid_slot_counts() {
        let id = 800_001;
        assert!(!status_uses(&status([0; 4], [0; 4]), id));
        for slot in 0..4 {
            let mut ids = [0; 4];
            ids[slot] = id;
            assert!(status_uses(&status(ids, [0; 4]), id), "uid {slot}");
            assert!(status_uses(&status([0; 4], ids), id), "gid {slot}");
        }
        assert!(!status_uses(&status([8_000_011; 4], [80_000; 4]), id));
        assert!(
            !status_uses(&status([0; 4], [0; 4]), 800_001),
            "supplementary groups are not credentials it runs under"
        );
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn the_scan_checks_every_thread() {
        let proc = temp_dir("procs");
        let task = |pid: &str, tid: &str, text: String| {
            let dir = proc.join(pid).join("task").join(tid);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("status"), text).unwrap();
        };
        let id = 800_002;
        task("1", "1", status([0; 4], [0; 4]));
        task("40", "40", status([id; 4], [id; 4]));
        task("41", "41", status([0; 4], [0; 4]));
        task("41", "45", status([0, id, 0, 0], [0; 4]));
        task("42", "42", status([800_003; 4], [800_003; 4]));
        // Exited between listing and reading: no task directory, or no
        // status in it.
        fs::create_dir_all(proc.join("43")).unwrap();
        fs::create_dir_all(proc.join("44/task/44")).unwrap();
        fs::create_dir_all(proc.join("self")).unwrap();
        fs::write(proc.join("uptime"), "1 1\n").unwrap();
        assert_eq!(processes_using(&proc, id).unwrap(), [40, 41]);
        assert_eq!(processes_using(&proc, 800_003).unwrap(), [42]);
        assert!(processes_using(&proc, 800_004).unwrap().is_empty());
        assert!(processes_using(&proc.join("missing"), id).is_err());
        fs::remove_dir_all(&proc).unwrap();
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn the_live_proc_shows_this_process() {
        let uid = nix::unistd::getuid().as_raw();
        assert!(
            processes_using(Path::new("/proc"), uid)
                .unwrap()
                .contains(&std::process::id())
        );
        let e = format!("{:#}", refuse_if_in_use(uid).unwrap_err());
        assert!(e.contains(&format!("uid {uid} is in use")), "{e}");
    }
}
