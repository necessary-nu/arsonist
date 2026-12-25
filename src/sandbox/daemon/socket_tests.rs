//! The socket's group, mode and directories, and peer admission behind them.

use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Result, bail};
use nix::unistd::{Gid, Group, geteuid};

use super::socket::{bind_socket, check_reachable, searchable};
use super::{Client, Limits, SandboxBackend, serve_grouped};
use crate::{
    config::DaemonTrust,
    sandbox::{
        runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest, Started},
        trust::{Access, Peer, Scope},
        volumes::VolumeInfo,
    },
};

/// Serves health and nothing else.
struct Idle;

impl SandboxBackend for Idle {
    fn run(
        &self,
        _: &Peer,
        _: &RunRequest,
        _: RunIo,
        _: Box<dyn FnOnce(&Started) + Send>,
    ) -> Result<RunOutcome> {
        bail!("no runs here")
    }
    fn cancel(&self, _: &Scope, _: &str, _: bool) -> bool {
        false
    }
    fn cancel_all(&self, _: bool) {}
    fn list_runs(&self, _: &Scope) -> Vec<ActiveRunInfo> {
        Vec::new()
    }
    fn list_volumes(&self, _: &Scope) -> Result<Vec<VolumeInfo>> {
        Ok(Vec::new())
    }
    fn delete_volume(&self, _: &Scope, _: &str) -> Result<bool> {
        Ok(false)
    }
}

/// A fresh directory every group may search.
fn open_dir(name: &str) -> PathBuf {
    let dir = nix::unistd::mkdtemp(&*format!("/tmp/arsonist-{name}-XXXXXX")).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// `gid`'s group, named after its gid where the host has no entry for it.
fn group(gid: Gid) -> Group {
    Group::from_gid(gid).unwrap().unwrap_or_else(|| Group {
        name: format!("gid-{gid}"),
        passwd: Default::default(),
        gid,
        mem: Vec::new(),
    })
}

/// A group this process is in, other than its effective group where it is
/// in another, so that giving the socket to it changes the socket's group.
fn my_group() -> Group {
    let egid = nix::unistd::getegid();
    #[cfg(not(target_vendor = "apple"))]
    let gid = nix::unistd::getgroups()
        .unwrap()
        .into_iter()
        .find(|g| *g != egid)
        .unwrap_or(egid);
    #[cfg(target_vendor = "apple")]
    let gid = egid;
    group(gid)
}

/// Nothing but `socket` is in `dir`: no staging directory is left behind.
fn only_entry(dir: &Path, socket: Option<&str>) {
    let names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        socket.into_iter().map(String::from).collect::<Vec<_>>()
    );
}

// [spec:ars:req:sandbox.daemon.socket-group/test]
#[test]
fn only_group_or_other_search_bits_count() {
    assert!(searchable(0o755, 0, 27));
    assert!(!searchable(0o750, 0, 27));
    assert!(searchable(0o750, 27, 27));
    assert!(!searchable(0o705, 27, 27), "a member gets the group class");
    assert!(searchable(0o701, 0, 27));
    assert!(!searchable(0o760, 27, 27));
}

// [spec:ars:req:sandbox.daemon.socket-group/test]
#[test]
fn every_ancestor_must_admit_the_group() {
    let base = open_dir("reach");
    let mine = my_group();
    let other = group(Gid::from_raw(mine.gid.as_raw().wrapping_add(7919)));
    let inner = base.join("outer/inner");
    fs::create_dir_all(&inner).unwrap();
    let outer = base.join("outer");
    nix::unistd::chown(&outer, None, Some(mine.gid)).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o755)).unwrap();

    for (mode, reaches_mine, reaches_other) in [
        (0o755, true, true),
        (0o750, true, false),
        (0o705, false, true),
        (0o700, false, false),
    ] {
        fs::set_permissions(&outer, fs::Permissions::from_mode(mode)).unwrap();
        let refusal = check_reachable(&inner, &mine).err().map(|e| e.to_string());
        assert_eq!(refusal.is_none(), reaches_mine, "{mode:o}: {refusal:?}");
        if let Some(refusal) = refusal {
            assert!(refusal.contains(&outer.display().to_string()), "{refusal}");
            assert!(refusal.contains(&format!("mode {mode:04o}")), "{refusal}");
        }
        assert_eq!(
            check_reachable(&inner, &other).is_ok(),
            reaches_other,
            "{mode:o}"
        );
    }
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(base).unwrap();
}

// [spec:ars:req:sandbox.daemon.socket-group/test]
#[test]
fn bound_socket_is_ours_and_the_groups() {
    let base = open_dir("own");
    let dir = base.join("run/arsonist");
    let path = dir.join("daemon.sock");
    let mine = my_group();
    drop(bind_socket(&path, Some(&mine)).unwrap());
    // A stale socket, whose listener is gone, is replaced.
    let _listener = bind_socket(&path, Some(&mine)).unwrap();

    let socket = fs::symlink_metadata(&path).unwrap();
    assert!(socket.file_type().is_socket());
    assert_eq!(socket.mode() & 0o7777, 0o660);
    assert_eq!(socket.uid(), geteuid().as_raw());
    assert_eq!(socket.gid(), mine.gid.as_raw());
    for created in [base.join("run"), dir.clone()] {
        assert_eq!(fs::metadata(&created).unwrap().mode() & 0o7777, 0o755);
    }
    only_entry(&dir, Some("daemon.sock"));
    fs::remove_dir_all(base).unwrap();
}

// [spec:ars:req:sandbox.daemon.socket-group/test]
#[test]
fn unreachable_or_foreign_groups_refuse_to_bind() {
    let base = open_dir("refuse");
    let dir = base.join("closed");
    fs::create_dir(&dir).unwrap();
    let mine = my_group();
    nix::unistd::chown(&dir, None, Some(mine.gid)).unwrap();
    let other = group(Gid::from_raw(mine.gid.as_raw().wrapping_add(7919)));
    let path = dir.join("daemon.sock");
    for mode in [0o700, 0o750] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let err = bind_socket(&path, Some(&other)).unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot reach the socket"),
            "{err:#}"
        );
        only_entry(&dir, None);
    }

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    if !geteuid().is_root() {
        match bind_socket(&path, Some(&group(Gid::from_raw(0)))) {
            // This account is in group 0, so it may give the socket to it.
            Ok(_) => assert_eq!(fs::metadata(&path).unwrap().gid(), 0),
            Err(err) => {
                let err = format!("{err:#}");
                assert!(err.contains("neither root nor a member of group"), "{err}");
                only_entry(&dir, None);
            }
        }
    }
    fs::remove_dir_all(base).unwrap();
}

// [spec:ars:req:sandbox.daemon.socket-group/test]
#[test]
fn group_members_still_need_an_admitted_uid() {
    let me = geteuid().as_raw();
    for (allowed_uids, admitted) in [(vec![], true), (vec![me.wrapping_add(9999)], false)] {
        let base = open_dir("admit");
        let path = base.join("daemon.sock");
        let shutdown = Arc::new(AtomicBool::new(false));
        let access = Access {
            allowed_uids,
            system_uid: me,
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let limits = Limits {
            requests: 4,
            streams: 4,
            request_timeout: Duration::from_secs(5),
        };
        let server = {
            let (path, shutdown) = (path.clone(), shutdown.clone());
            thread::spawn(move || {
                serve_grouped(
                    &path,
                    Some(&my_group()),
                    Arc::new(Idle),
                    access,
                    limits,
                    shutdown,
                )
            })
        };
        for _ in 0..200 {
            if path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::metadata(&path).unwrap().gid(), my_group().gid.as_raw());

        let health = Client::new(path.clone()).served_by(me).health();
        match health {
            Ok(health) => assert!(admitted && health.ok),
            Err(err) => assert!(!admitted && format!("{err:#}").contains("403"), "{err:#}"),
        }
        shutdown.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        fs::remove_dir_all(base).unwrap();
    }
}
