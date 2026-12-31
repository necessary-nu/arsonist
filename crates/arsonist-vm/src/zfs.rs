//! ZFS dataset detection and RAII atomic read-only snapshots for stack volume
//! export and PBS backup, guaranteeing temporary snapshots are destroyed on
//! both completion and error.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use arsonist_base::cmd::Cmd;

static SNAP_SEQ: AtomicU64 = AtomicU64::new(1);

/// A mounted ZFS dataset backing host storage.
// [spec:ars:req:proxmox.zfs.snapshots]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsDataset {
    pub name: String,
    pub mountpoint: PathBuf,
}

/// Host `zfs` CLI abstraction (mockable in unit tests).
pub trait ZfsCli {
    fn run(&mut self, args: &[&str]) -> Result<String>;
}

pub struct HostZfsCli;

impl ZfsCli for HostZfsCli {
    fn run(&mut self, args: &[&str]) -> Result<String> {
        Ok(Cmd::new("zfs").args(args).run()?.stdout)
    }
}

/// Parses `zfs list -H -o name,mountpoint` output into mounted datasets.
pub fn parse_zfs_list(output: &str) -> Vec<ZfsDataset> {
    let mut datasets = Vec::new();
    for line in output.lines() {
        let mut cols = line.split('\t');
        let (Some(name), Some(mount)) = (cols.next(), cols.next()) else {
            continue;
        };
        let name = name.trim();
        let mount = mount.trim();
        if name.is_empty()
            || mount.is_empty()
            || matches!(mount, "none" | "legacy" | "-")
            || !mount.starts_with('/')
        {
            continue;
        }
        datasets.push(ZfsDataset {
            name: name.to_owned(),
            mountpoint: PathBuf::from(mount),
        });
    }
    datasets
}

/// Detects the deepest mounted ZFS dataset whose mountpoint contains `path`.
/// Returns `Ok(None)` when the host has no ZFS or `path` is not on a ZFS dataset.
// [spec:ars:req:proxmox.zfs.snapshots]
pub fn detect_dataset_for_path(path: &Path, cli: &mut dyn ZfsCli) -> Result<Option<ZfsDataset>> {
    let Ok(out) = cli.run(&["list", "-H", "-o", "name,mountpoint"]) else {
        return Ok(None);
    };
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut best: Option<ZfsDataset> = None;
    for ds in parse_zfs_list(&out) {
        if resolved.starts_with(&ds.mountpoint) {
            let deeper = best.as_ref().is_none_or(|cur| {
                ds.mountpoint.as_os_str().len() > cur.mountpoint.as_os_str().len()
            });
            if deeper {
                best = Some(ds);
            }
        }
    }
    Ok(best)
}

/// RAII guard for a temporary read-only ZFS snapshot `<dataset>@arsonist-tmp-<id>`.
/// Dropping the guard destroys the snapshot so errors or panics never leave
/// orphaned snapshots behind.
// [spec:ars:req:proxmox.zfs.snapshots]
pub struct ZfsSnapshotGuard<'a, C: ZfsCli + ?Sized> {
    cli: &'a mut C,
    full_snapshot: String,
    snapshot_path: PathBuf,
    destroyed: bool,
}

impl<'a, C: ZfsCli + ?Sized> ZfsSnapshotGuard<'a, C> {
    // [spec:ars:req:proxmox.zfs.snapshots]
    pub fn create(
        dataset: &ZfsDataset,
        volume_path: &Path,
        suffix: &str,
        cli: &'a mut C,
    ) -> Result<Self> {
        ensure!(
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid ZFS snapshot suffix {suffix:?}"
        );
        let resolved =
            std::fs::canonicalize(volume_path).unwrap_or_else(|_| volume_path.to_path_buf());
        let rel = resolved
            .strip_prefix(&dataset.mountpoint)
            .with_context(|| {
                format!(
                    "volume {} is not inside dataset mountpoint {}",
                    resolved.display(),
                    dataset.mountpoint.display()
                )
            })?;
        let snap_label = format!("arsonist-tmp-{suffix}");
        let full_snapshot = format!("{}@{snap_label}", dataset.name);
        cli.run(&["snapshot", &full_snapshot])
            .with_context(|| format!("creating ZFS snapshot {full_snapshot}"))?;
        let snapshot_path = dataset
            .mountpoint
            .join(".zfs")
            .join("snapshot")
            .join(&snap_label)
            .join(rel);
        Ok(Self {
            cli,
            full_snapshot,
            snapshot_path,
            destroyed: false,
        })
    }

    pub fn snapshot_name(&self) -> &str {
        &self.full_snapshot
    }

    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }

    // [spec:ars:req:proxmox.zfs.snapshots]
    pub fn destroy(mut self) -> Result<()> {
        self.destroyed = true;
        self.cli
            .run(&["destroy", &self.full_snapshot])
            .with_context(|| format!("destroying ZFS snapshot {}", self.full_snapshot))?;
        Ok(())
    }
}

impl<C: ZfsCli + ?Sized> Drop for ZfsSnapshotGuard<'_, C> {
    fn drop(&mut self) {
        if !self.destroyed {
            let _ = self.cli.run(&["destroy", &self.full_snapshot]);
            self.destroyed = true;
        }
    }
}

fn next_snapshot_suffix() -> String {
    let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos}-{seq}")
}

/// Runs `op` against a consistent read-only path for `volume_path`: when
/// `volume_path` resides on a ZFS dataset, takes an atomic read-only snapshot
/// first and guarantees the temporary snapshot is destroyed on both `Ok` and
/// `Err`. On non-ZFS storage, invokes `op(volume_path, None)` directly.
// [spec:ars:req:proxmox.zfs.snapshots]
pub fn with_volume_snapshot<T, C: ZfsCli>(
    volume_path: &Path,
    cli: &mut C,
    op: impl FnOnce(&Path, Option<&str>) -> Result<T>,
) -> Result<T> {
    if let Some(dataset) = detect_dataset_for_path(volume_path, cli)? {
        let suffix = next_snapshot_suffix();
        let guard = ZfsSnapshotGuard::create(&dataset, volume_path, &suffix, cli)?;
        let snap_path = guard.snapshot_path().to_path_buf();
        let snap_name = guard.snapshot_name().to_owned();
        let res = op(&snap_path, Some(&snap_name));
        let destroy_res = guard.destroy();
        match (res, destroy_res) {
            (Ok(val), Ok(())) => Ok(val),
            (Err(err), _) => Err(err),
            (Ok(_), Err(err)) => Err(err),
        }
    } else {
        op(volume_path, None)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeSet;

    use anyhow::bail;

    use super::*;

    struct FakeZfs {
        listing: String,
        active_snapshots: BTreeSet<String>,
        created_count: usize,
        destroyed_count: usize,
    }

    impl ZfsCli for FakeZfs {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            match args {
                ["list", "-H", "-o", "name,mountpoint"] => Ok(self.listing.clone()),
                ["snapshot", snap] => {
                    self.active_snapshots.insert((*snap).to_owned());
                    self.created_count += 1;
                    Ok(String::new())
                }
                ["destroy", snap] => {
                    self.active_snapshots.remove(*snap);
                    self.destroyed_count += 1;
                    Ok(String::new())
                }
                other => bail!("unexpected zfs call: {other:?}"),
            }
        }
    }

    // [spec:ars:req:proxmox.zfs.snapshots/test]
    #[test]
    fn zfs_snapshots_destroy_cleanly_on_ok_and_error() -> Result<(), String> {
        struct Facts {
            deepest_dataset: Option<String>,
            ok_snap_path: String,
            err_returned: bool,
            orphans_after_ok_and_err: usize,
            created_count: usize,
            destroyed_count: usize,
            non_zfs_used_plain_path: bool,
        }
        fn produce() -> Facts {
            let mut zfs = FakeZfs {
                listing: "\
rpool\t/
rpool/arsonist\t/var/lib/arsonist
rpool/arsonist/stacks\t/var/lib/arsonist/stacks
rpool/zvol0\t-
"
                .into(),
                active_snapshots: BTreeSet::new(),
                created_count: 0,
                destroyed_count: 0,
            };
            let vol = Path::new("/var/lib/arsonist/stacks/app/volumes/data.img");
            let deepest_dataset = detect_dataset_for_path(vol, &mut zfs)
                .unwrap()
                .map(|d| d.name);

            let ok_snap_path = with_volume_snapshot(vol, &mut zfs, |snap_path, snap_name| {
                assert!(snap_name.is_some());
                Ok(snap_path.display().to_string())
            })
            .unwrap();

            let err_returned =
                with_volume_snapshot(vol, &mut zfs, |_snap_path, snap_name| -> Result<()> {
                    assert!(snap_name.is_some());
                    bail!("simulated backup upload failure");
                })
                .is_err();

            let orphans_after_ok_and_err = zfs.active_snapshots.len();
            let created_count = zfs.created_count;
            let destroyed_count = zfs.destroyed_count;

            let mut non_zfs = FakeZfs {
                listing: "tank/other\t/srv/other\n".into(),
                active_snapshots: BTreeSet::new(),
                created_count: 0,
                destroyed_count: 0,
            };
            let non_zfs_used_plain_path =
                with_volume_snapshot(vol, &mut non_zfs, |path, snap_name| {
                    Ok(path == vol && snap_name.is_none())
                })
                .unwrap()
                    && non_zfs.created_count == 0;

            Facts {
                deepest_dataset,
                ok_snap_path,
                err_returned,
                orphans_after_ok_and_err,
                created_count,
                destroyed_count,
                non_zfs_used_plain_path,
            }
        }
        fn check(
            Facts {
                deepest_dataset,
                ok_snap_path,
                err_returned,
                orphans_after_ok_and_err,
                created_count,
                destroyed_count,
                non_zfs_used_plain_path,
            }: Facts,
        ) -> Result<(), String> {
            if deepest_dataset.as_deref() != Some("rpool/arsonist/stacks") {
                return Err(format!("expected deepest dataset, got {deepest_dataset:?}"));
            }
            if !ok_snap_path.starts_with("/var/lib/arsonist/stacks/.zfs/snapshot/arsonist-tmp-")
                || !ok_snap_path.ends_with("/app/volumes/data.img")
            {
                return Err(format!("unexpected snapshot path: {ok_snap_path}"));
            }
            if !err_returned {
                return Err("expected simulated backup error to propagate".into());
            }
            if orphans_after_ok_and_err != 0 || created_count != 2 || destroyed_count != 2 {
                return Err(format!(
                    "expected 0 orphans and 2/2 create/destroy, got orphans={orphans_after_ok_and_err}, created={created_count}, destroyed={destroyed_count}"
                ));
            }
            if !non_zfs_used_plain_path {
                return Err("expected non-ZFS path to bypass snapshot creation".into());
            }
            Ok(())
        }
        check(produce())
    }
}
