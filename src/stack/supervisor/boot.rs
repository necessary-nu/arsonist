//! One boot of a unit: its jail, tap, Firecracker and the threads and
//! locks it holds, all given up together when it is disposed of or
//! dropped, on every path out of `stack run`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, fchown};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::output::{Sink, copy_console};
use super::record::RunningRecord;
use crate::net::{self, SlotAddress};
use crate::protocol::SCRATCH_LABEL;
use crate::slot::JailPaths;
use crate::stack::{AttachedVolume, Unit};
use crate::vm::{self, jail};
use crate::{error, signals};

/// What goes into a fresh jail root.
pub(super) struct JailSpec<'a> {
    pub root: &'a Path,
    /// Firecracker runs as this UID and its GID.
    pub uid: u32,
    pub kernel: &'a Path,
    pub rootfs: &'a Path,
    pub volumes: &'a [PathBuf],
    pub scratch_bytes: u64,
    pub machine: &'a Value,
}

/// The jail's name for the unit's `i`th volume, in the unit's order.
pub(super) fn volume_name(i: usize) -> String {
    format!("vol-{i:02}.img")
}

// [spec:ars:req:stack.lifecycle]
pub(super) fn machine(unit: &Unit, link: &SlotAddress, boot_args: &str, volumes: usize) -> Value {
    let volumes: Vec<String> = (0..volumes).map(volume_name).collect();
    vm::firecracker_machine(&vm::MachineSpec {
        vcpus: unit.vcpus,
        memory_mib: unit.memory.0 >> 20,
        io_engine: crate::stack::guest::UNIT_IO_ENGINE,
        addr: Some(link),
        boot_args,
        cache_drive: false,
        volumes: &volumes,
        // The stdio channel, and the ready port.
        vsock: true,
    })
}

fn link(from: &Path, to: &Path) -> Result<()> {
    fs::hard_link(from, to).with_context(|| {
        format!(
            "could not hard-link {} into the jail at {}; they must be on one filesystem",
            from.display(),
            to.display()
        )
    })
}

/// The initramfs carries the unit's files and environment, so it is made
/// unreadable to anyone but the unit's UID before anything is written.
// [spec:ars:req:stack.files.at-rest]
fn write_initrd(
    path: &Path,
    uid: u32,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    fchown(&file, Some(uid), Some(uid))?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    let mut out = BufWriter::new(file);
    write(&mut out)?;
    out.into_inner()
        .map_err(|e| e.into_error())?
        .sync_all()
        .with_context(|| format!("writing {}", path.display()))
}

/// Lays out a fresh jail: the pinned kernel and image and the locked
/// volumes hard-linked in, a new scratch disk, the initramfs and the
/// machine config. Volumes and scratch belong to the unit's UID, since
/// Firecracker writes them; the kernel and image stay root's.
// [spec:ars:req:stack.lifecycle]
// [spec:ars:req:stack.files.at-rest]
pub(super) fn build_jail(
    spec: &JailSpec<'_>,
    make_scratch: impl FnOnce(&Path, u64, &str) -> Result<()>,
    initrd: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let in_jail = |name: &str| spec.root.join(name);
    fs::create_dir_all(spec.root).with_context(|| format!("creating {}", spec.root.display()))?;
    link(spec.kernel, &in_jail(jail::KERNEL))?;
    link(spec.rootfs, &in_jail(jail::ROOTFS))?;
    for (i, volume) in spec.volumes.iter().enumerate() {
        chown(volume, Some(spec.uid), Some(spec.uid))?;
        link(volume, &in_jail(&volume_name(i)))?;
    }
    let scratch = in_jail(jail::SCRATCH);
    make_scratch(&scratch, spec.scratch_bytes, SCRATCH_LABEL)?;
    chown(&scratch, Some(spec.uid), Some(spec.uid))?;
    write_initrd(&in_jail(jail::INITRD), spec.uid, initrd)?;
    fs::write(
        in_jail(jail::VM_CONFIG),
        serde_json::to_vec_pretty(spec.machine)?,
    )?;
    Ok(())
}

/// Whether two paths are one file, as a hard link and its source are.
pub(super) fn same_file(a: &Path, b: &Path) -> Result<bool> {
    let meta = |p: &Path| fs::symlink_metadata(p).with_context(|| format!("{}", p.display()));
    let (a, b) = (meta(a)?, meta(b)?);
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Everything one boot holds, given up in [`Boot::dispose`].
// [spec:ars:req:stack.lifecycle]
pub(super) struct Boot {
    pub(super) name: String,
    jail: JailPaths,
    link: SlotAddress,
    tap: bool,
    child: Option<Child>,
    /// Ends the threads that wait for the guest.
    pub(super) done: Arc<AtomicBool>,
    stdio: Option<JoinHandle<Option<i32>>>,
    threads: Vec<JoinHandle<()>>,
    record: PathBuf,
    recorded: bool,
    volumes: Vec<AttachedVolume>,
    disposed: bool,
}

impl Boot {
    /// Holds `volumes` until the boot is disposed of, and clears whatever
    /// an earlier boot of the unit left in its jail.
    pub(super) fn new(
        name: String,
        jail: JailPaths,
        link: SlotAddress,
        record: PathBuf,
        volumes: Vec<AttachedVolume>,
    ) -> Boot {
        let _ = fs::remove_dir_all(&jail.id_dir);
        Boot {
            name,
            jail,
            link,
            tap: false,
            child: None,
            done: Arc::new(AtomicBool::new(false)),
            stdio: None,
            threads: vec![],
            record,
            recorded: false,
            volumes,
            disposed: false,
        }
    }

    pub(super) fn jail_root(&self) -> &Path {
        &self.jail.root
    }

    pub(super) fn in_jail(&self, name: &str) -> PathBuf {
        self.jail.root.join(name)
    }

    pub(super) fn volume_paths(&self) -> Vec<PathBuf> {
        self.volumes.iter().map(|v| v.lease.path.clone()).collect()
    }

    /// Listens where Firecracker connects the guest's vsock `port`, for
    /// Firecracker alone: it connects as `uid`.
    pub(super) fn listen(&self, port: u32, uid: u32) -> Result<UnixListener> {
        let path = self.in_jail(&jail::vsock_listener(port));
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("listening at {}", path.display()))?;
        chown(&path, Some(uid), Some(uid))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    pub(super) fn keep(&mut self, thread: JoinHandle<()>) {
        self.threads.push(thread);
    }

    pub(super) fn relay(&mut self, stdio: JoinHandle<Option<i32>>) {
        self.stdio = Some(stdio);
    }

    pub(super) fn tap_up(&mut self, uid: u32) -> Result<()> {
        self.tap = true;
        net::tap_up(&self.link, uid)
    }

    // [spec:ars:req:stack.lifecycle]
    pub(super) fn record(&mut self, record: &RunningRecord) -> Result<()> {
        self.recorded = true;
        record.write(&self.record)
    }

    /// Starts the jailer, its output, the VM's console, going to ours. Its
    /// standard input is `stdin`, the unit's run lock, which the jailer
    /// passes on to Firecracker.
    // [spec:ars:req:stack.volumes.lock-lifetime]
    pub(super) fn start(
        &mut self,
        jailer: &Path,
        args: &[String],
        stdin: File,
        prefix: &'static [u8],
        out: Sink,
        err: Sink,
    ) -> Result<()> {
        let mut child = signals::unblocked(&mut Command::new(jailer))
            .args(args)
            .env_remove(super::notify::NOTIFY_SOCKET)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", jailer.display()))?;
        let stdout = child.stdout.take().context("the jailer's stdout")?;
        let stderr = child.stderr.take().context("the jailer's stderr")?;
        self.child = Some(child);
        self.threads.push(copy_console(stdout, prefix, out));
        self.threads.push(copy_console(stderr, prefix, err));
        Ok(())
    }

    pub(super) fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => Ok(child.try_wait()?),
            None => Ok(None),
        }
    }

    pub(super) fn kill(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
        }
    }

    /// Firecracker has loaded it into guest memory once the instance runs,
    /// and the host keeps no copy of the unit's secrets after that.
    // [spec:ars:req:stack.files.at-rest]
    pub(super) fn remove_initrd(&self) -> Result<()> {
        let path = self.in_jail(jail::INITRD);
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))
    }

    /// Stops Firecracker, then removes the tap, the jail and the running
    /// record, and unlocks the volumes only once nothing can write them.
    /// Returns the exit status the guest reported, if it did.
    // [spec:ars:req:stack.lifecycle]
    pub(super) fn dispose(&mut self) -> Result<Option<i32>> {
        if self.disposed {
            return Ok(None);
        }
        self.disposed = true;
        let waited = match self.child.take() {
            Some(mut child) => {
                let _ = child.kill();
                child.wait().map(drop).context("waiting for Firecracker")
            }
            None => Ok(()),
        };
        self.done.store(true, Ordering::Release);
        let code = self.stdio.take().and_then(|t| t.join().ok()).flatten();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        let tap = if self.tap {
            net::tap_down(&self.link)
        } else {
            Ok(())
        };
        let jail = match fs::remove_dir_all(&self.jail.id_dir) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        let record = match fs::remove_file(&self.record) {
            Err(e) if self.recorded && e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        drop(std::mem::take(&mut self.volumes));
        waited?;
        tap.context("removing the tap")?;
        jail.with_context(|| format!("removing {}", self.jail.id_dir.display()))?;
        record.with_context(|| format!("removing {}", self.record.display()))?;
        Ok(code)
    }
}

impl Drop for Boot {
    fn drop(&mut self) {
        if let Err(e) = self.dispose() {
            error!("{}: disposing of the boot: {e:#}", self.name);
        }
    }
}

/// Fails unless `path` is the file `expected`, as a pinned generation's
/// file hard-linked into the jail is.
pub(super) fn ensure_linked(path: &Path, expected: &Path) -> Result<()> {
    ensure!(
        same_file(path, expected)?,
        "{} is no longer {}; the pinned generation changed while the unit booted",
        path.display(),
        expected.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::Stack;
    use crate::stack::testing::{cicada, temp_dir};

    fn mode_and_owner(path: &Path) -> (u32, u32) {
        let meta = fs::metadata(path).unwrap();
        (meta.permissions().mode() & 0o7777, meta.uid())
    }

    // [spec:ars:req:stack.lifecycle/test]
    // [spec:ars:req:stack.files.at-rest/test]
    #[test]
    fn jails_hold_pinned_files_and_a_private_initramfs() {
        let dir = temp_dir("jail-layout");
        let put = |name: &str, mode: u32| {
            let path = dir.join(name);
            fs::write(&path, name).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        let kernel = put("vmlinux-gen", 0o644);
        let rootfs = put("rootfs-gen", 0o644);
        let volumes = [put("fdb-data.img", 0o600), put("fdb-logs.img", 0o600)];
        let uid = nix::unistd::getuid().as_raw();
        let root = dir.join("jail/firecracker/fdb/root");
        let machine = serde_json::json!({ "machine-config": { "vcpu_count": 2 } });
        let spec = JailSpec {
            root: &root,
            uid,
            kernel: &kernel,
            rootfs: &rootfs,
            volumes: &volumes,
            scratch_bytes: 4 << 30,
            machine: &machine,
        };
        let mut made = None;
        build_jail(
            &spec,
            |path, bytes, label| {
                made = Some((path.to_path_buf(), bytes, label.to_string()));
                fs::write(path, "")?;
                Ok(())
            },
            |out| Ok(out.write_all(b"secret environment")?),
        )
        .unwrap();
        assert_eq!(
            made,
            Some((root.join("scratch.ext4"), 4 << 30, SCRATCH_LABEL.into()))
        );
        for (name, source) in [("vmlinux", &kernel), ("rootfs.erofs", &rootfs)] {
            assert!(same_file(&root.join(name), source).unwrap(), "{name}");
            assert_eq!(mode_and_owner(&root.join(name)).0, 0o644);
        }
        for (i, volume) in volumes.iter().enumerate() {
            let name = format!("vol-0{i}.img");
            assert!(same_file(&root.join(&name), volume).unwrap());
            assert_eq!(mode_and_owner(volume), (0o600, uid));
        }
        assert_eq!(mode_and_owner(&root.join("initrd.cpio")), (0o400, uid));
        assert_eq!(
            fs::read(root.join("initrd.cpio")).unwrap(),
            b"secret environment"
        );
        assert_eq!(mode_and_owner(&root.join("scratch.ext4")).1, uid);
        let written: Value =
            serde_json::from_slice(&fs::read(root.join("vm.json")).unwrap()).unwrap();
        assert_eq!(written, machine);
        ensure_linked(&root.join("rootfs.erofs"), &rootfs).unwrap();
        assert!(ensure_linked(&root.join("rootfs.erofs"), &kernel).is_err());

        // A failed initramfs leaves nothing readable behind: the jail goes
        // with the boot, and the file was the unit's alone from the start.
        let again = dir.join("again/root");
        let spec = JailSpec {
            root: &again,
            volumes: &[],
            ..spec
        };
        let e = build_jail(
            &spec,
            |p, _, _| Ok(fs::write(p, "")?),
            |_| anyhow::bail!("disk full"),
        );
        assert!(format!("{:#}", e.unwrap_err()).contains("disk full"));
        assert_eq!(mode_and_owner(&again.join("initrd.cpio")), (0o400, uid));
        fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn units_boot_their_own_machine() {
        let stack = Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap();
        let (_, server) = stack.unit("server").unwrap();
        let config = crate::config::Config::parse(
            &format!(
                "[stacks]\nkernel = \"k@{}\"\n",
                crate::stack::testing::DIGEST
            ),
            Path::new("c.toml"),
            16,
        )
        .unwrap();
        let link = crate::stack::unit_address(config.stacks().unwrap(), 2)
            .unwrap()
            .link;
        let vm = machine(server, &link, "console=ttyS0", 1);
        assert_eq!(vm["machine-config"]["vcpu_count"], 4);
        assert_eq!(vm["machine-config"]["mem_size_mib"], 4096);
        assert_eq!(vm["network-interfaces"][0]["host_dev_name"], "arsvc2");
        let drives: Vec<_> = vm["drives"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["drive_id"].as_str().unwrap())
            .collect();
        assert_eq!(drives, ["rootfs", "scratch", "vol-00"], "no cache drive");
        assert_eq!(vm["drives"][2]["path_on_host"], "/vol-00.img");
        assert_eq!(vm["drives"][1]["io_engine"], "Sync");
        assert_eq!(vm["vsock"]["uds_path"], "/v.sock");
        assert_eq!(vm["boot-source"]["initrd_path"], "/initrd.cpio");
    }
}
