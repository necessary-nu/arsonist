//! PID 1 of a guest, booted from the initramfs the host wrote for this one
//! boot. It puts the image (read-only erofs) under a scratch overlay,
//! switches into it, binds the cache disk and the host's files into place,
//! runs dockerd if the image has it, and then the Buildkite agent for one
//! job. When the agent exits, the VM resets, Firecracker exits, and the
//! host boots a fresh VM.
//!
//! The host asks for a graceful stop with Ctrl-Alt-Del, which arrives as
//! SIGINT. The agent then gets one SIGTERM, which lets its job finish; a
//! second would cancel the job.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, lchown, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::mount::{MsFlags, mount, umount};
use nix::sys::reboot::{RebootMode, reboot, set_cad_enabled};
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::sys::statfs::{FsType, OVERLAYFS_SUPER_MAGIC, statfs};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, chdir, chroot, sethostname, sync};
use serde::Serialize;

use arsonist_boot::{
    BUILD_OUTPUT_VSOCK_PORT, BUILD_SCRATCH_DIR, CACHE_LABEL, FileOwner, GuestConfig, GuestFile,
    GuestVolume, INITRAMFS_CONFIG, INITRAMFS_DIR, SCRATCH_LABEL, STDIO_VSOCK_PORT, StepCapture,
    VM_INFO_PATH, cache_subdir, relay_child_stdio,
};
#[cfg(test)]
use arsonist_boot::{VolumeOwner, VolumeRoot};

use crate::signals::{self, Signals};
use crate::user::{GuestIdentity, resolve_user};
use crate::{info, warn};
use unstarted::{OnFailure, program_to_run, start, unstarted_status};
use vsock::{bridge_ssh_agent, connect_vsock, start_vsock_bridges, start_vsock_drain};

mod capture;
mod clock;
mod exec;
mod network;
mod unit;
mod unstarted;
mod vsock;

/// Docker's default for a container's PATH.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const NEW_ROOT: &str = "/newroot";
const RUN_DIR: &str = "/run/arsonist";
const CACHE_MOUNT: &str = "/run/arsonist/cache";
const VOLUMES_DIR: &str = "/run/arsonist/volumes";
const FILES_DIR: &str = "/run/arsonist/files";
const SCRATCH_MOUNT: &str = "/run/arsonist/scratch";
/// Where dockerd keeps images, containers and volumes unless told otherwise.
const DOCKER_DIR: &str = "/var/lib/docker";
const DOCKER_SOCKET: &str = "/var/run/docker.sock";
const DOCKERD_LOG: &str = "/var/log/dockerd.log";

const FAIL_DELAY: Duration = Duration::from_secs(60);
const DRIVE_WAIT: Duration = Duration::from_secs(10);
const DOCKERD_WAIT: Duration = Duration::from_secs(60);
const DOCKERD_STOP_WAIT: Duration = Duration::from_secs(20);
/// How long the processes left once the agent exits get to end on SIGTERM.
const TERM_GRACE: Duration = Duration::from_secs(2);
const KILL_WAIT: Duration = Duration::from_secs(5);

// [spec:ars:sem:runtime.guest.reset]
// [spec:ars:req:stack.guest]
// [spec:ars:req:sandbox.run.unreported-exit]
pub fn main() -> ! {
    // Until the config says otherwise, a failure delays the reset and has
    // no channel to report over.
    let mut on_failure = OnFailure::new(FAIL_DELAY);
    match std::panic::catch_unwind(AssertUnwindSafe(|| run(&mut on_failure))) {
        Ok(Ok(())) => info!("done, resetting"),
        Ok(Err(e)) => on_failure.fail(&format!("{e:#}"), unstarted_status(&e)),
        Err(_) => on_failure.fail("init panicked", 1),
    }
    reset(on_failure.power_off)
}

/// How long a failed boot waits before it resets. Only a slot waits: the
/// host boots its next VM at once, so a broken image or a bad token would
/// otherwise have it boot VMs in a tight loop. systemd already backs a
/// unit's restarts off, a sandbox run boots once, and a stop request could
/// not end the wait.
// [spec:ars:sem:runtime.guest.reset]
// [spec:ars:req:stack.guest]
// [spec:ars:req:sandbox.run.unreported-exit]
fn fail_delay(config: &GuestConfig) -> Duration {
    if config.unit.is_some() || config.stdio {
        Duration::ZERO
    } else {
        FAIL_DELAY
    }
}

// [spec:ars:req:macos-linux.guest-init.poweroff]
fn shutdown_mode(power_off: bool) -> RebootMode {
    if power_off {
        RebootMode::RB_POWER_OFF
    } else {
        RebootMode::RB_AUTOBOOT
    }
}

// [spec:ars:req:macos-linux.guest-init.poweroff]
fn reset(power_off: bool) -> ! {
    sync();
    let _ = reboot(shutdown_mode(power_off));
    // Only reached if reboot failed. PID 1 exiting panics the kernel, and
    // panic=1 resets the VM all the same.
    std::process::exit(1)
}

fn mnt(source: &str, target: &str, fstype: &str, flags: MsFlags, data: &str) -> Result<()> {
    mount(
        Some(source),
        target,
        Some(fstype),
        flags,
        (!data.is_empty()).then_some(data),
    )
    .with_context(|| format!("mounting {fstype} {source} on {target}"))
}

fn move_mount(from: &str, to: &str) -> Result<()> {
    mount(Some(from), to, None::<&str>, MsFlags::MS_MOVE, None::<&str>)
        .with_context(|| format!("moving the mount at {from} to {to}"))
}

fn bind(from: &Path, to: &Path) -> Result<()> {
    mount(Some(from), to, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        .with_context(|| format!("binding {} on {}", from.display(), to.display()))
}

fn mkdir(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))
}

struct Drives {
    rootfs: String,
    scratch: String,
    cache: Option<String>,
    volumes: HashMap<String, String>,
}

const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const EXT4_MAGIC: u16 = 0xEF53;

/// What a drive's superblock says it is: `Some("")` for an erofs, the label
/// for an ext4.
fn identify(dev: &Path) -> Option<String> {
    let mut sb = [0u8; 2048];
    File::open(dev).ok()?.read_exact(&mut sb).ok()?;
    if u32::from_le_bytes(sb[1024..1028].try_into().ok()?) == EROFS_MAGIC {
        return Some(String::new());
    }
    if u16::from_le_bytes(sb[1024 + 0x38..1024 + 0x3a].try_into().ok()?) == EXT4_MAGIC {
        let label = &sb[1024 + 0x78..1024 + 0x88];
        let end = label.iter().position(|&b| b == 0).unwrap_or(label.len());
        return Some(String::from_utf8_lossy(&label[..end]).into_owned());
    }
    None
}

// [spec:ars:req:runtime.guest.drive-discovery]
fn find_drives(need_cache: bool, volumes: &[GuestVolume]) -> Result<Drives> {
    let deadline = Instant::now() + DRIVE_WAIT;
    loop {
        let (mut rootfs, mut scratch, mut cache) = (None, None, None);
        let mut found_volumes = HashMap::new();
        for entry in fs::read_dir("/sys/block")? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !name.starts_with("vd") {
                continue;
            }
            let dev = format!("/dev/{name}");
            match identify(Path::new(&dev)).as_deref() {
                Some("") => rootfs = Some(dev),
                Some(SCRATCH_LABEL) => scratch = Some(dev),
                Some(CACHE_LABEL) => cache = Some(dev),
                Some(label) if volumes.iter().any(|v| v.label == label) => {
                    found_volumes.insert(label.to_owned(), dev);
                }
                _ => {}
            }
        }
        let cache_ready = !need_cache || cache.is_some();
        let volumes_ready = volumes.iter().all(|v| found_volumes.contains_key(&v.label));
        if let (Some(rootfs), Some(scratch)) = (&rootfs, &scratch)
            && cache_ready
            && volumes_ready
        {
            return Ok(Drives {
                rootfs: rootfs.clone(),
                scratch: scratch.clone(),
                cache,
                volumes: found_volumes,
            });
        }
        if Instant::now() > deadline {
            bail!(
                "drives missing: image {}, scratch {}, cache {}, volumes {}/{}",
                rootfs.as_deref().unwrap_or("not found"),
                scratch.as_deref().unwrap_or("not found"),
                cache.as_deref().unwrap_or("not found"),
                found_volumes.len(),
                volumes.len()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// [spec:ars:sem:runtime.guest.bindings]
// [spec:ars:req:stack.files]
fn copy_files(files: &[GuestFile], from: &Path, to: &Path) -> Result<()> {
    fs::create_dir(to).with_context(|| format!("creating {}", to.display()))?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o700))?;
    for (i, file) in files.iter().enumerate() {
        let name = i.to_string();
        copy_tree(&from.join(&name), &to.join(&name), file.owner, file.mode)?;
    }
    Ok(())
}

/// `mode` replaces the permission bits of `to` itself, not of anything
/// beneath it.
// [spec:ars:req:stack.files]
fn copy_tree(from: &Path, to: &Path, owner: Option<FileOwner>, mode: Option<u32>) -> Result<()> {
    let meta = fs::symlink_metadata(from).with_context(|| format!("{}", from.display()))?;
    if meta.file_type().is_symlink() {
        symlink(fs::read_link(from)?, to)?;
    } else if meta.is_dir() {
        fs::create_dir(to).with_context(|| format!("creating {}", to.display()))?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()), owner, None)?;
        }
    } else {
        fs::copy(from, to)
            .with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
    }
    if let Some(owner) = owner {
        lchown(to, Some(owner.uid), Some(owner.gid))
            .with_context(|| format!("giving {} to {owner}", to.display()))?;
    }
    // After the chown, which clears set-user-ID and set-group-ID bits, and
    // last for a directory, so a read-only one still took its entries.
    if !meta.file_type().is_symlink() {
        let bits = mode.unwrap_or(meta.mode() & 0o7777);
        fs::set_permissions(to, fs::Permissions::from_mode(bits))
            .with_context(|| format!("setting the mode of {}", to.display()))?;
    }
    Ok(())
}

/// Build the root (the image under a scratch overlay) and switch into it,
/// taking the host's files along in a tmpfs at /run.
// [spec:ars:req:runtime.guest.root]
// [spec:ars:req:runtime.boot.discard]
fn enter_root(config: &GuestConfig, drives: &Drives) -> Result<()> {
    let discard = if config.discard { "discard" } else { "" };
    for dir in ["/lower", "/scratch", NEW_ROOT] {
        mkdir(dir)?;
    }
    mnt(&drives.rootfs, "/lower", "erofs", MsFlags::MS_RDONLY, "")?;
    mnt(
        &drives.scratch,
        "/scratch",
        "ext4",
        MsFlags::empty(),
        discard,
    )?;
    mkdir("/scratch/upper")?;
    mkdir("/scratch/work")?;
    mnt(
        "overlay",
        NEW_ROOT,
        "overlay",
        MsFlags::empty(),
        "lowerdir=/lower,upperdir=/scratch/upper,workdir=/scratch/work",
    )?;

    let in_root = |p: &str| format!("{NEW_ROOT}{p}");
    for dir in ["/dev", "/proc", "/sys", "/run"] {
        mkdir(in_root(dir))?;
    }
    mnt(
        "tmpfs",
        &in_root("/run"),
        "tmpfs",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        "mode=0755",
    )?;
    mkdir(in_root(RUN_DIR))?;
    fs::set_permissions(in_root(RUN_DIR), fs::Permissions::from_mode(0o755))?;
    copy_files(
        &config.files,
        &Path::new("/").join(INITRAMFS_DIR).join("files"),
        Path::new(&in_root(FILES_DIR)),
    )?;

    for dir in ["/dev", "/proc", "/sys"] {
        move_mount(dir, &in_root(dir))?;
    }
    chdir(NEW_ROOT)?;
    move_mount(".", "/")?;
    chroot(".")?;
    chdir("/")?;
    // As systemd does, so the guest's mounts propagate the way tools
    // written for systemd hosts expect.
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_SHARED,
        None::<&str>,
    )
    .context("making / shared")?;
    Ok(())
}

/// What a container runtime would have set up, and the network names the
/// kernel's `ip=` configuration does not write anywhere.
// [spec:ars:req:runtime.guest.root]
// [spec:ars:def:runtime.guest.identity]
fn set_up_system(config: &GuestConfig) -> Result<()> {
    mkdir("/sys/fs/cgroup")?;
    mnt(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        "",
    )?;
    mkdir("/dev/pts")?;
    mkdir("/dev/shm")?;
    mnt(
        "devpts",
        "/dev/pts",
        "devpts",
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        "gid=5,mode=620,ptmxmode=666",
    )?;
    mnt(
        "shm",
        "/dev/shm",
        "tmpfs",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        "mode=1777",
    )?;
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        if fs::symlink_metadata(link).is_err() {
            symlink(target, link)?;
        }
    }
    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
    for c in controllers.split_whitespace() {
        if fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("+{c}")).is_err() {
            warn!("cgroup controller {c} could not be enabled");
        }
    }

    sethostname(&config.hostname)?;
    mkdir("/etc")?;
    for (path, contents) in identity_files(config) {
        // An image may ship these as symlinks into /run, a fresh tmpfs here.
        let _ = fs::remove_file(path);
        fs::write(path, contents).with_context(|| format!("writing {path}"))?;
    }
    Ok(())
}

/// `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf`. No `dns`, as a
/// unit without egress has, leaves the resolver file empty.
// [spec:ars:def:runtime.guest.identity]
// [spec:ars:def:stack.identity]
fn identity_files(config: &GuestConfig) -> [(&'static str, String); 3] {
    let resolv = config
        .dns
        .iter()
        .map(|d| format!("nameserver {d}\n"))
        .collect();
    [
        ("/etc/hostname", format!("{}\n", config.hostname)),
        ("/etc/hosts", etc_hosts(config)),
        ("/etc/resolv.conf", resolv),
    ]
}

/// A slot's hostname resolves to 127.0.1.1. A unit's resolves to its own
/// guest address, as in a Docker container: `hostname -i` reports it, and
/// FoundationDB's image advertises what that reports. Each link's names
/// resolve to the linked service's address, and then each network's
/// names to members' network addresses.
// [spec:ars:def:runtime.guest.identity]
// [spec:ars:def:stack.identity]
// [spec:ars:req:network.guest+1]
fn etc_hosts(config: &GuestConfig) -> String {
    let mut hosts = String::from("127.0.0.1 localhost\n::1 localhost\n");
    let Some(unit) = &config.unit else {
        hosts += &format!("127.0.1.1 {}\n", config.hostname);
        return hosts;
    };
    hosts += &format!("{} {}\n", unit.address, config.hostname);
    let networks = unit.networks.iter().flat_map(|n| &n.hosts);
    for entry in unit.links.iter().chain(networks) {
        if !entry.names.is_empty() {
            hosts += &format!("{} {}\n", entry.address, entry.names.join(" "));
        }
    }
    hosts
}

/// What `/run/arsonist/vm.json` records. A unit is no slot, so it records
/// its stack and unit in place of a slot name.
// [spec:ars:def:runtime.guest.identity]
// [spec:ars:def:stack.identity]
fn vm_info(config: &GuestConfig) -> serde_json::Result<Vec<u8>> {
    #[derive(Serialize)]
    struct UnitVmInfo<'a> {
        stack: &'a str,
        unit: &'a str,
        host: &'a str,
        image: &'a str,
        kernel: &'a str,
        arsonist: &'a str,
    }
    let info = &config.info;
    let Some(unit) = &config.unit else {
        return serde_json::to_vec_pretty(info);
    };
    serde_json::to_vec_pretty(&UnitVmInfo {
        stack: &unit.stack,
        unit: &unit.unit,
        host: &info.host,
        image: &info.image,
        kernel: &info.kernel,
        arsonist: &info.arsonist,
    })
}

// [spec:ars:sem:runtime.guest.bindings]
// [spec:ars:req:runtime.boot.discard]
fn mount_cache(config: &GuestConfig, drives: &Drives) -> Result<()> {
    let Some(cache_dev) = drives.cache.as_deref() else {
        return Ok(());
    };
    let discard = if config.discard { "discard" } else { "" };
    mkdir(CACHE_MOUNT)?;
    mnt(cache_dev, CACHE_MOUNT, "ext4", MsFlags::empty(), discard)?;
    for path in &config.cache_paths {
        let src = Path::new(CACHE_MOUNT).join(cache_subdir(path));
        mkdir(&src)?;
        mkdir(path)?;
        bind(&src, Path::new(path))?;
    }
    Ok(())
}

// [spec:ars:req:sandbox.volumes+1]
// [spec:ars:req:stack.volumes]
fn mount_volumes(config: &GuestConfig, drives: &Drives) -> Result<Vec<PathBuf>> {
    let discard = if config.discard { "discard" } else { "" };
    let mut mounted = Vec::with_capacity(config.volumes.len());
    for (index, volume) in config.volumes.iter().enumerate() {
        let dev = drives
            .volumes
            .get(&volume.label)
            .with_context(|| format!("volume drive {} not found", volume.label))?;
        let mount_point = PathBuf::from(format!("{VOLUMES_DIR}/{index:02}"));
        mkdir(&mount_point)?;
        mnt(
            dev,
            &mount_point.to_string_lossy(),
            "ext4",
            MsFlags::empty(),
            discard,
        )?;
        // Allow non-root OCI users to write to newly formatted persistent
        // volumes. Stack volumes get their own owner and mode once the
        // image's user is known, in set_volume_roots.
        if volume.root.is_none() {
            let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o1777));
        }
        mkdir(&volume.guest_path)?;
        bind(&mount_point, Path::new(&volume.guest_path))?;
        mounted.push(mount_point);
    }
    Ok(mounted)
}

/// `mounts` are where [`mount_volumes`] mounted `volumes`, in order; `user`
/// is the image's resolved OCI user.
// [spec:ars:req:stack.volumes]
fn set_volume_roots(
    volumes: &[GuestVolume],
    mounts: &[PathBuf],
    user: Option<&GuestIdentity>,
) -> Result<()> {
    for (volume, mount) in volumes.iter().zip(mounts) {
        let Some(root) = volume.root else { continue };
        if root.mode > 0o7777 {
            bail!(
                "volume {}: {:#o} is not a mode",
                volume.guest_path,
                root.mode
            );
        }
        let image_user = user.map(|u| FileOwner {
            uid: u.uid,
            gid: u.gid,
        });
        let owner = root.owner.ids(image_user)?;
        chown(mount, Some(owner.uid), Some(owner.gid))
            .with_context(|| format!("giving volume {} to {owner}", volume.guest_path))?;
        // After the chown, which may clear set-group-ID.
        fs::set_permissions(mount, fs::Permissions::from_mode(root.mode))
            .with_context(|| format!("setting the mode of volume {}", volume.guest_path))?;
    }
    Ok(())
}

// [spec:ars:sem:runtime.guest.bindings]
// [spec:ars:req:stack.files]
fn bind_files(config: &GuestConfig) -> Result<()> {
    for (i, file) in config.files.iter().enumerate() {
        let src = Path::new(FILES_DIR).join(i.to_string());
        let dest = Path::new(&file.path);
        if src.is_dir() {
            mkdir(dest)?;
        } else {
            mkdir(dest.parent().unwrap_or(Path::new("/")))?;
            if fs::symlink_metadata(dest).is_err() {
                File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
            }
        }
        bind(&src, dest)?;
        if file.read_only {
            // A bind takes its flags from the mount it was made from and
            // only a remount changes them; the flags given replace them all.
            mount(
                None::<&str>,
                dest,
                None::<&str>,
                MsFlags::MS_BIND
                    | MsFlags::MS_REMOUNT
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV,
                None::<&str>,
            )
            .with_context(|| format!("making {} read-only", dest.display()))?;
        }
    }
    Ok(())
}

/// Docker's defaults for a container's environment, then the image's, the
/// pool's and the agent's, each overriding the ones before.
// [spec:ars:req:runtime.guest]
// [spec:ars:req:runtime.guest.oci-config]
fn environment(config: &GuestConfig, identity: Option<&GuestIdentity>) -> HashMap<String, String> {
    let home = identity
        .and_then(|id| id.home.as_deref())
        .unwrap_or("/root");
    let mut env: HashMap<String, String> = if config.step_capture.is_some() {
        [("PATH", DEFAULT_PATH), ("HOME", home)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    } else {
        [
            ("PATH", DEFAULT_PATH),
            ("HOME", home),
            ("HOSTNAME", &config.hostname),
            ("ARSONIST_VM_INFO", VM_INFO_PATH),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    };
    env.extend(config.env.iter().cloned());
    env
}

/// The image's dockerd, if it has one. A unit or build step runs its own
/// process alone, even from an image that ships Docker.
// [spec:ars:req:runtime.guest]
// [spec:ars:req:stack.guest]
fn dockerd_to_start(config: &GuestConfig, env: &HashMap<String, String>) -> Option<PathBuf> {
    if config.unit.is_some() || config.step_capture.is_some() {
        return None;
    }
    find_on_path("dockerd", env)
}

/// A unit never waits for a cache disk, whatever its config says.
// [spec:ars:req:runtime.guest.drive-discovery]
// [spec:ars:req:stack.guest]
fn expects_cache(config: &GuestConfig) -> bool {
    config.cache_drive && config.unit.is_none()
}

/// Drops `cmd`'s child to the image's user before it execs.
fn run_as(cmd: &mut Command, id: GuestIdentity) {
    // SAFETY: setgroups/setgid/setuid are async-signal-safe and `id.groups`
    // is allocated before fork.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(id.groups.len(), id.groups.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(id.gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(id.uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn find_on_path(program: &str, env: &HashMap<String, String>) -> Option<PathBuf> {
    if program.contains('/') {
        return Some(PathBuf::from(program));
    }
    env.get("PATH")?
        .split(':')
        .map(|dir| Path::new(dir).join(program))
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

struct Children {
    /// The processes init reaps and winds down, as `waitpid` and `kill`
    /// read a PID: -1, every one but init.
    scope: Pid,
    agent: Option<Pid>,
    agent_status: Option<WaitStatus>,
    dockerd: Option<Pid>,
    /// Set once init has told dockerd to stop, so its exit is expected.
    dockerd_stopping: bool,
    /// As of the last reap.
    none_left: bool,
}

impl Default for Children {
    fn default() -> Children {
        Children {
            scope: Pid::from_raw(-1),
            agent: None,
            agent_status: None,
            dockerd: None,
            dockerd_stopping: false,
            none_left: false,
        }
    }
}

impl Children {
    /// Collect every exited child, as PID 1 has to for orphans too.
    fn reap(&mut self) {
        loop {
            match waitpid(self.scope, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => {
                    self.none_left = false;
                    return;
                }
                Err(e) => {
                    self.none_left = e == Errno::ECHILD;
                    return;
                }
                Ok(status) => {
                    let pid = status.pid();
                    if pid.is_some() && pid == self.agent {
                        self.agent = None;
                        self.agent_status = Some(status);
                    } else if pid.is_some() && pid == self.dockerd {
                        if !self.dockerd_stopping {
                            warn!("dockerd exited: {status:?}");
                        }
                        self.dockerd = None;
                    }
                }
            }
        }
    }
}

fn exit_status(status: WaitStatus) -> ExitStatus {
    match status {
        WaitStatus::Exited(_, code) => ExitStatus::from_raw(code << 8),
        WaitStatus::Signaled(_, sig, _) => ExitStatus::from_raw(sig as i32),
        _ => ExitStatus::from_raw(0),
    }
}

/// Wait for up to `timeout`, reaping children, until `done` holds. Stop
/// requests are noted in `stopping`.
fn wait_until(
    signals: &Signals,
    children: &mut Children,
    stopping: &mut bool,
    timeout: Duration,
    mut done: impl FnMut(&Children) -> bool,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        children.reap();
        if done(children) {
            return Ok(true);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        if let Some(Signal::SIGINT | Signal::SIGTERM) =
            signals.wait(Some(left.min(Duration::from_millis(500))))?
        {
            if !*stopping {
                info!("asked to stop; not starting a job");
            }
            *stopping = true;
        }
    }
}

/// Whether Docker's directory `dir`, on a filesystem of type `on`, should be
/// on the scratch disk instead. A cache path or a volume there is not on the
/// overlay, and a mount would hide what the image or the host's files put in
/// it.
// [spec:ars:req:runtime.guest.docker-storage]
fn docker_wants_scratch(dir: &Path, on: FsType) -> Result<bool> {
    let empty = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .next()
        .is_none();
    Ok(on == OVERLAYFS_SUPER_MAGIC && empty)
}

/// Bind a non-overlay folder on the scratch disk at [`BUILD_SCRATCH_DIR`] so
/// in-place build steps inside a guest can mount an overlayfs upperdir.
// [spec:ars:req:build.step.isolation]
fn prepare_build_scratch(drives: &Drives) -> Result<()> {
    mkdir(SCRATCH_MOUNT)?;
    mnt(&drives.scratch, SCRATCH_MOUNT, "ext4", MsFlags::empty(), "")?;
    let on_scratch = Path::new(SCRATCH_MOUNT).join("build-scratch");
    let res = mkdir(&on_scratch)
        .and_then(|()| mkdir(BUILD_SCRATCH_DIR))
        .and_then(|()| bind(&on_scratch, Path::new(BUILD_SCRATCH_DIR)));
    let _ = umount(SCRATCH_MOUNT);
    res
}

/// Bind `/out` and `/tmp` from the scratch ext4 disk so a build step's `/out`
/// and `/tmp` writes stay off the overlayfs upper directory.
// [spec:ars:req:build.step.isolation]
fn prepare_step_scratch(drives: &Drives, discard: bool) -> Result<()> {
    let opts = if discard { "discard" } else { "" };
    mkdir(SCRATCH_MOUNT)?;
    mnt(
        &drives.scratch,
        SCRATCH_MOUNT,
        "ext4",
        MsFlags::empty(),
        opts,
    )?;
    let step_out = Path::new(SCRATCH_MOUNT).join("step-out");
    let step_tmp = Path::new(SCRATCH_MOUNT).join("step-tmp");
    let res = mkdir(&step_out)
        .and_then(|()| mkdir(&step_tmp))
        .and_then(|()| mkdir("/out"))
        .and_then(|()| mkdir("/tmp"))
        .and_then(|()| {
            fs::set_permissions(&step_tmp, fs::Permissions::from_mode(0o1777))?;
            bind(&step_out, Path::new("/out"))?;
            bind(&step_tmp, Path::new("/tmp"))
        });
    let _ = umount(SCRATCH_MOUNT);
    res
}

/// Archive either `/out` or the scratch overlay's `upper` directory and stream
/// it to the host over [`BUILD_OUTPUT_VSOCK_PORT`].
// [spec:ars:req:build.step.isolation]
fn stream_step_capture(drives: &Drives, mode: StepCapture, discard: bool) -> Result<()> {
    let mut stream = connect_vsock(BUILD_OUTPUT_VSOCK_PORT)?;
    match mode {
        StepCapture::Out => capture::write_dir_tar(Path::new("/out"), &mut stream),
        StepCapture::Upper => {
            // `drives.scratch` is already mounted read-write as the overlayfs
            // upper backing filesystem; mount with matching superblock flags
            // so the kernel does not reject the second mount with EBUSY.
            let opts = if discard { "discard" } else { "" };
            mkdir(SCRATCH_MOUNT)?;
            mnt(
                &drives.scratch,
                SCRATCH_MOUNT,
                "ext4",
                MsFlags::empty(),
                opts,
            )?;
            let upper = Path::new(SCRATCH_MOUNT).join("upper");
            let res = capture::write_dir_tar(&upper, &mut stream);
            let _ = umount(SCRATCH_MOUNT);
            res
        }
    }
}

/// Binds a directory of the scratch disk's own ext4 at [`DOCKER_DIR`] if
/// that is on the root overlay. Docker refuses its overlay2 driver on an
/// overlay and falls back to vfs, which copies every layer whole.
// [spec:ars:req:runtime.guest.docker-storage]
fn docker_on_scratch(drives: &Drives) -> Result<()> {
    let dir = Path::new(DOCKER_DIR);
    mkdir(dir)?;
    let on = statfs(dir).with_context(|| format!("statfs {DOCKER_DIR}"))?;
    if !docker_wants_scratch(dir, on.filesystem_type())? {
        return Ok(());
    }
    // The mount under the root overlay is out of reach since the switch into
    // the root. This one shares its filesystem and its options.
    mkdir(SCRATCH_MOUNT)?;
    mnt(&drives.scratch, SCRATCH_MOUNT, "ext4", MsFlags::empty(), "")?;
    let on_scratch = Path::new(SCRATCH_MOUNT).join("docker");
    let bound = mkdir(&on_scratch).and_then(|()| bind(&on_scratch, dir));
    umount(SCRATCH_MOUNT).with_context(|| format!("unmounting {SCRATCH_MOUNT}"))?;
    bound
}

fn start_dockerd(
    dockerd: &Path,
    env: &HashMap<String, String>,
    signals: &Signals,
    children: &mut Children,
    stopping: &mut bool,
) -> Result<()> {
    let log = File::create(DOCKERD_LOG).with_context(|| format!("creating {DOCKERD_LOG}"))?;
    let child = signals::unblocked(&mut Command::new(dockerd))
        .args(["--host", &format!("unix://{DOCKER_SOCKET}")])
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .with_context(|| format!("starting {}", dockerd.display()))?;
    children.dockerd = Some(Pid::from_raw(child.id() as i32));
    let up = wait_until(signals, children, stopping, DOCKERD_WAIT, |c| {
        c.dockerd.is_none() || UnixStream::connect(DOCKER_SOCKET).is_ok()
    })?;
    if !up || children.dockerd.is_none() {
        let tail = fs::read_to_string(DOCKERD_LOG).unwrap_or_default();
        let tail: Vec<&str> = tail.lines().rev().take(30).collect();
        for line in tail.iter().rev() {
            eprintln!("dockerd: {line}");
        }
        bail!("dockerd did not come up within {}s", DOCKERD_WAIT.as_secs());
    }
    Ok(())
}

/// SIGTERM to every process in scope, then SIGKILL to any still there
/// after `grace`, waiting only while some are.
// [spec:ars:sem:runtime.guest.reset]
fn stop_the_rest(
    signals: &Signals,
    children: &mut Children,
    stopping: &mut bool,
    grace: Duration,
) -> Result<()> {
    let _ = kill(children.scope, Signal::SIGTERM);
    wait_until(signals, children, stopping, grace, |c| c.none_left)?;
    let _ = kill(children.scope, Signal::SIGKILL);
    wait_until(signals, children, stopping, KILL_WAIT, |c| c.none_left)?;
    Ok(())
}

/// Stop everything left, so the cache disk can be put away cleanly.
// [spec:ars:sem:runtime.guest.reset]
fn wind_down(
    signals: &Signals,
    children: &mut Children,
    stopping: &mut bool,
    volume_mounts: &[PathBuf],
    has_cache: bool,
) -> Result<()> {
    if let Some(pid) = children.dockerd {
        children.dockerd_stopping = true;
        let _ = kill(pid, Signal::SIGTERM);
        wait_until(signals, children, stopping, DOCKERD_STOP_WAIT, |c| {
            c.dockerd.is_none()
        })?;
    }
    stop_the_rest(signals, children, stopping, TERM_GRACE)?;
    sync();
    if has_cache
        && let Err(e) = mount(
            None::<&str>,
            CACHE_MOUNT,
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
            None::<&str>,
        )
    {
        warn!("could not remount the cache disk read-only: {e}");
    }
    for path in volume_mounts {
        if let Err(e) = mount(
            None::<&str>,
            path.as_path(),
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
            None::<&str>,
        ) {
            warn!("could not remount volume {} read-only: {e}", path.display());
        }
    }
    Ok(())
}

/// Sets `on_failure` from the boot's config as soon as it is read: the
/// delay, and for a process with stdio, the channel to report over.
// [spec:ars:req:runtime.guest]
// [spec:ars:req:runtime.guest.drain]
// [spec:ars:def:runtime.guest.identity]
// [spec:ars:req:stack.guest]
// [spec:ars:def:stack.identity]
// [spec:ars:req:sandbox.run.unreported-exit]
// [spec:ars:req:network.guest+1]
// [spec:ars:req:stack.clock]
fn run(on_failure: &mut OnFailure) -> Result<()> {
    // Without this Ctrl-Alt-Del resets the VM on the spot, killing the job,
    // instead of reaching PID 1 as SIGINT.
    set_cad_enabled(false).context("routing Ctrl-Alt-Del to init")?;
    let signals = Signals::block(&[Signal::SIGCHLD, Signal::SIGINT, Signal::SIGTERM])?;

    mkdir("/proc")?;
    mkdir("/sys")?;
    mnt("proc", "/proc", "proc", MsFlags::empty(), "")?;
    mnt("sysfs", "/sys", "sysfs", MsFlags::empty(), "")?;
    mnt(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        MsFlags::MS_NOSUID,
        "mode=0755",
    )?;

    let config_path = Path::new("/").join(INITRAMFS_CONFIG);
    let config: GuestConfig =
        serde_json::from_slice(&fs::read(&config_path)?).context("reading the boot's config")?;
    on_failure.delay = fail_delay(&config);
    on_failure.power_off = config.power_off;
    if config.power_off {
        start_vsock_drain()?;
    }
    if config.stdio {
        on_failure.stdio = Some(connect_vsock(STDIO_VSOCK_PORT)?);
    }
    let drives = find_drives(expects_cache(&config), &config.volumes)?;
    enter_root(&config, &drives)?;
    set_up_system(&config)?;
    if let Some(unit) = &config.unit {
        clock::follow_host();
        network::join(network::DEVICE, &unit.networks, unit.mtu)?;
    }
    mount_cache(&config, &drives)?;
    let volume_mounts = mount_volumes(&config, &drives)?;
    bind_files(&config)?;
    fs::write(VM_INFO_PATH, vm_info(&config)?)?;
    fs::set_permissions(VM_INFO_PATH, fs::Permissions::from_mode(0o644))?;
    // Docker's default for containers; the 1024 PID 1 starts with is too few
    // for some builds.
    if let Err(e) = setrlimit(Resource::RLIMIT_NOFILE, 1 << 20, 1 << 20) {
        warn!("could not raise the open file limit: {e}");
    }
    if config.ssh_agent {
        bridge_ssh_agent()?;
    }
    if !config.bridges.is_empty() {
        start_vsock_bridges(&config.bridges)?;
    }

    let identity = config
        .user
        .as_deref()
        .map(|spec| {
            let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
            let group = fs::read_to_string("/etc/group").unwrap_or_default();
            resolve_user(spec, &passwd, &group)
        })
        .transpose()?;
    set_volume_roots(&config.volumes, &volume_mounts, identity.as_ref())?;
    let env = environment(&config, identity.as_ref());
    let mut children = Children::default();
    let mut stopping = false;

    if config.step_capture.is_some() {
        prepare_step_scratch(&drives, config.discard)?;
    } else if let Err(e) = prepare_build_scratch(&drives) {
        warn!("could not prepare {BUILD_SCRATCH_DIR} on scratch disk: {e:#}");
    }
    if let Some(dockerd) = dockerd_to_start(&config, &env) {
        if let Err(e) = docker_on_scratch(&drives) {
            warn!("could not put {DOCKER_DIR} on the scratch disk: {e:#}");
        }
        start_dockerd(&dockerd, &env, &signals, &mut children, &mut stopping)?;
    }

    if stopping {
        wind_down(
            &signals,
            &mut children,
            &mut stopping,
            &volume_mounts,
            drives.cache.is_some(),
        )?;
        return Ok(());
    }

    let program = config.agent.first().context("no agent command")?;
    let program = program_to_run(program, &env)?;
    let workdir = config.working_dir.as_deref().unwrap_or("/");
    if config.step_capture.is_some() && workdir != "/" {
        mkdir(workdir)?;
    }
    let mut cmd = Command::new(&program);
    signals::unblocked(&mut cmd);
    cmd.args(&config.agent[1..])
        .env_clear()
        .envs(&env)
        .current_dir(workdir);
    if config.stdio {
        // [spec:ars:req:stack.logs]
        let stdin = if config.unit.is_some() {
            Stdio::null()
        } else {
            Stdio::piped()
        };
        cmd.stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let ready = unit::ready_run(&config, &env, workdir, identity.clone());
    let exec_registry = if config.unit.as_ref().is_some_and(|u| u.allow_exec) {
        let reg = exec::ExecRegistry::new();
        exec::start_vsock_exec(
            env.clone(),
            workdir.to_owned(),
            identity.clone(),
            reg.clone(),
        )?;
        Some(reg)
    } else {
        None
    };
    if let Some(id) = identity {
        run_as(&mut cmd, id);
    }
    let mut agent_child = start(&mut cmd)?;
    let agent = Pid::from_raw(agent_child.id() as i32);
    children.agent = Some(agent);
    info!("started {} as {}", config.agent.join(" "), config.hostname);
    let stdio = on_failure.stdio.take();

    let status = if config.unit.is_some() {
        children.agent = None;
        let stdio = stdio.context("a unit has no stdio channel")?;
        unit::supervise(&signals, agent_child, stdio, ready, exec_registry)?
    } else if let Some(stdio) = stdio {
        let from_host = stdio.try_clone()?;
        let relay = thread::spawn(move || relay_child_stdio(&mut agent_child, from_host, stdio));
        let mut agent_signalled = false;
        while !relay.is_finished() {
            if let Some(Signal::SIGINT | Signal::SIGTERM) =
                signals.wait(Some(Duration::from_millis(100)))?
                && !agent_signalled
            {
                info!("asked to stop; the agent finishes its job first");
                let _ = kill(agent, Signal::SIGTERM);
                agent_signalled = true;
            }
        }
        children.agent = None;
        relay
            .join()
            .map_err(|_| anyhow::anyhow!("stdio relay panicked"))??
    } else {
        let mut agent_signalled = false;
        while children.agent_status.is_none() {
            match signals.wait(None)? {
                Some(Signal::SIGINT | Signal::SIGTERM) if !agent_signalled => {
                    info!("asked to stop; the agent finishes its job first");
                    let _ = kill(agent, Signal::SIGTERM);
                    agent_signalled = true;
                }
                _ => children.reap(),
            }
        }
        exit_status(children.agent_status.take().expect("loop ended on it"))
    };
    wind_down(
        &signals,
        &mut children,
        &mut stopping,
        &volume_mounts,
        drives.cache.is_some(),
    )?;
    if status.success()
        && let Some(mode) = config.step_capture
    {
        stream_step_capture(&drives, mode, config.discard)?;
    }
    if !status.success() {
        if config.stdio {
            info!("the agent exited with {status}");
            return Ok(());
        }
        bail!("the agent exited with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use anyhow::ensure;
    use nix::sys::statfs::EXT4_SUPER_MAGIC;

    use super::*;
    use arsonist_boot::{HostsEntry, NetworkGuest, UnitGuest, VmInfo};

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("arsonist-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put(path: &Path, data: &str, mode: u32) {
        fs::write(path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn slot_config() -> GuestConfig {
        GuestConfig {
            hostname: "ci-linux-1".into(),
            dns: vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(1, 1, 1, 1)],
            env: vec![],
            agent: vec!["buildkite-agent".into(), "start".into()],
            cache_paths: vec!["/var/lib/docker".into()],
            cache_drive: true,
            files: vec![],
            discard: true,
            ssh_agent: false,
            user: None,
            working_dir: None,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: VmInfo {
                slot: "linux-1".into(),
                host: "ci-vmhost".into(),
                image: "ghcr.io/a/app@sha256:1".into(),
                kernel: "ghcr.io/a/kernel@sha256:2".into(),
                arsonist: "1.2.3".into(),
            },
            unit: None,
            power_off: false,
            step_capture: None,
        }
    }

    /// The design's ui service: no egress, linked to the server under an
    /// extra name.
    fn unit_config() -> GuestConfig {
        let link = |address: [u8; 4], names: &[&str]| HostsEntry {
            address: address.into(),
            names: names.iter().map(|n| n.to_string()).collect(),
        };
        GuestConfig {
            hostname: "ui".into(),
            dns: vec![],
            cache_paths: vec![],
            cache_drive: false,
            stdio: true,
            unit: Some(UnitGuest {
                stack: "cicada".into(),
                unit: "ui".into(),
                address: Ipv4Addr::new(172, 31, 0, 14),
                links: vec![
                    link([172, 31, 0, 10], &["server", "ci.example.org"]),
                    link([172, 31, 0, 2], &[]),
                ],
                ready: None,
                networks: vec![],
                mtu: None,
                allow_exec: false,
            }),
            ..slot_config()
        }
    }

    // [spec:ars:def:stack.identity/test]
    // [spec:ars:def:runtime.guest.identity/test]
    #[test]
    fn hostnames_resolve_as_slots_and_units_expect() {
        let files = |config| identity_files(&config).map(|(path, text)| format!("{path}:{text}"));
        assert_eq!(
            files(unit_config()),
            [
                "/etc/hostname:ui\n",
                "/etc/hosts:127.0.0.1 localhost\n::1 localhost\n172.31.0.14 ui\n\
                 172.31.0.10 server ci.example.org\n",
                "/etc/resolv.conf:",
            ]
        );
        assert_eq!(
            files(slot_config()),
            [
                "/etc/hostname:ci-linux-1\n",
                "/etc/hosts:127.0.0.1 localhost\n::1 localhost\n127.0.1.1 ci-linux-1\n",
                "/etc/resolv.conf:nameserver 9.9.9.9\nnameserver 1.1.1.1\n",
            ]
        );
    }

    // [spec:ars:req:network.guest+1/test]
    // [spec:ars:req:network.aliases/test]
    #[test]
    fn members_resolve_their_own_name_and_link_targets() {
        let mut config = unit_config();
        let unit = config.unit.as_mut().unwrap();
        let entry = |address: [u8; 4], names: &[&str]| HostsEntry {
            address: address.into(),
            names: names.iter().map(|n| n.to_string()).collect(),
        };
        let network = |name: &str, address: [u8; 4], hosts| NetworkGuest {
            network: name.into(),
            address: address.into(),
            subnet: Ipv4Addr::new(address[0], address[1], 0, 0),
            prefix: 16,
            gateway: Ipv4Addr::new(172, 31, 0, 13),
            mtu: 1414,
            hosts,
        };
        unit.networks = vec![
            network(
                "fdb",
                [10, 77, 0, 2],
                vec![
                    entry([10, 77, 0, 2], &["ui.arson-1", "web"]),
                    entry([10, 77, 0, 1], &["fdb.arson-1", "fdb"]),
                    entry([10, 77, 0, 33], &["fdb-3.arson-3"]),
                ],
            ),
            network("garage", [10, 78, 0, 5], vec![entry([10, 78, 0, 9], &[])]),
        ];
        let [_, (_, hosts), _] = identity_files(&config);
        assert_eq!(
            hosts,
            "127.0.0.1 localhost\n::1 localhost\n172.31.0.14 ui\n\
             172.31.0.10 server ci.example.org\n\
             10.77.0.2 ui.arson-1 web\n10.77.0.1 fdb.arson-1 fdb\n10.77.0.33 fdb-3.arson-3\n"
        );
    }

    // [spec:ars:def:stack.identity/test]
    // [spec:ars:def:runtime.guest.identity/test]
    #[test]
    fn unit_vm_info_names_stack_and_unit() {
        let json = |config| -> serde_json::Value {
            serde_json::from_slice(&vm_info(&config).unwrap()).unwrap()
        };
        assert_eq!(
            json(unit_config()),
            serde_json::json!({
                "stack": "cicada",
                "unit": "ui",
                "host": "ci-vmhost",
                "image": "ghcr.io/a/app@sha256:1",
                "kernel": "ghcr.io/a/kernel@sha256:2",
                "arsonist": "1.2.3",
            })
        );
        assert_eq!(
            json(slot_config()),
            serde_json::to_value(slot_config().info).unwrap()
        );
    }

    // scripts/qemu-boot.sh asks a real dockerd for its driver.
    // [spec:ars:req:runtime.guest.docker-storage/test]
    #[test]
    fn docker_moves_only_off_an_empty_overlay() -> Result<()> {
        struct Moves {
            overlay: bool,
            cache_or_volume: bool,
            shipped: bool,
            missing: bool,
        }
        fn moves() -> Moves {
            let dir = scratch_dir("guest-docker-storage");
            let (empty, shipped) = (dir.join("empty"), dir.join("shipped"));
            fs::create_dir(&empty).expect("an empty directory");
            fs::create_dir_all(shipped.join("overlay2")).expect("one with layers");
            let wants = |dir: &Path, on| docker_wants_scratch(dir, on).expect("readable");
            let moves = Moves {
                overlay: wants(&empty, OVERLAYFS_SUPER_MAGIC),
                cache_or_volume: wants(&empty, EXT4_SUPER_MAGIC),
                shipped: wants(&shipped, OVERLAYFS_SUPER_MAGIC),
                missing: docker_wants_scratch(&dir.join("none"), OVERLAYFS_SUPER_MAGIC).is_err(),
            };
            fs::remove_dir_all(&dir).expect("removed");
            moves
        }
        fn check(
            Moves {
                overlay,
                cache_or_volume,
                shipped,
                missing,
            }: Moves,
        ) -> Result<()> {
            ensure!(overlay, "an empty directory on the overlay stays there");
            ensure!(!cache_or_volume, "a cache path or volume is covered");
            ensure!(!shipped, "what the image ships is hidden");
            ensure!(missing, "a directory that is not there is no error");
            Ok(())
        }
        check(moves())
    }

    // [spec:ars:req:stack.guest/test]
    #[test]
    fn units_skip_dockerd_cache_disk_and_delay() {
        let dir = scratch_dir("guest-dockerd");
        put(&dir.join("dockerd"), "#!/bin/sh\n", 0o755);
        let env = HashMap::from([("PATH".to_string(), dir.display().to_string())]);
        let (slot, unit) = (slot_config(), unit_config());
        assert_eq!(dockerd_to_start(&slot, &env), Some(dir.join("dockerd")));
        assert_eq!(dockerd_to_start(&unit, &env), None);

        let sandbox = GuestConfig {
            cache_drive: false,
            stdio: true,
            ..slot_config()
        };
        let told_of_a_cache = GuestConfig {
            cache_drive: true,
            ..unit_config()
        };
        assert!(expects_cache(&slot));
        assert!(!expects_cache(&sandbox) && !expects_cache(&told_of_a_cache));
        assert_eq!(fail_delay(&slot), FAIL_DELAY);
        assert_eq!(fail_delay(&sandbox), Duration::ZERO);
        assert_eq!(fail_delay(&unit), Duration::ZERO);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn owner_and_mode(path: &Path) -> (u32, u32, u32) {
        let meta = fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode() & 0o7777)
    }

    /// Changing to another owner needs root, so this gives the copies the
    /// test's own UID and GID; the chown still clears set-ID bits, which is
    /// what the mode has to survive.
    // [spec:ars:req:stack.files/test]
    #[test]
    fn copies_take_their_owner_and_exact_modes() {
        let dir = scratch_dir("guest-files");
        let from = dir.join("initramfs");
        fs::create_dir(&from).unwrap();
        put(&from.join("0"), "s3cret", 0o644);
        fs::create_dir(from.join("1")).unwrap();
        put(&from.join("1/run.sh"), "#!/bin/sh\n", 0o4755);
        put(&from.join("1/shared"), "", 0o666);
        symlink("run.sh", from.join("1/link")).unwrap();
        fs::create_dir(from.join("1/private")).unwrap();
        put(&from.join("1/private/key"), "k", 0o600);
        fs::set_permissions(from.join("1/private"), fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(from.join("1"), fs::Permissions::from_mode(0o751)).unwrap();
        put(&from.join("2"), "hook", 0o777);

        let me = fs::metadata(&dir).unwrap();
        let owner = FileOwner {
            uid: me.uid(),
            gid: me.gid(),
        };
        let files = [
            GuestFile {
                path: "/run/secrets/admin_token".into(),
                owner: Some(owner),
                mode: Some(0o400),
                read_only: true,
            },
            GuestFile {
                path: "/etc/unit".into(),
                owner: Some(owner),
                mode: None,
                read_only: true,
            },
            GuestFile::from("/buildkite/hooks/environment".to_string()),
        ];
        let to = dir.join("run");
        copy_files(&files, &from, &to).unwrap();

        let (uid, gid) = (owner.uid, owner.gid);
        assert_eq!(owner_and_mode(&to), (uid, gid, 0o700));
        assert_eq!(owner_and_mode(&to.join("0")), (uid, gid, 0o400));
        assert_eq!(fs::read_to_string(to.join("0")).unwrap(), "s3cret");
        assert_eq!(owner_and_mode(&to.join("1")), (uid, gid, 0o751));
        assert_eq!(owner_and_mode(&to.join("1/run.sh")), (uid, gid, 0o4755));
        assert_eq!(owner_and_mode(&to.join("1/shared")), (uid, gid, 0o666));
        assert_eq!(owner_and_mode(&to.join("1/private")), (uid, gid, 0o500));
        assert_eq!(owner_and_mode(&to.join("1/private/key")), (uid, gid, 0o600));
        assert_eq!(
            fs::read_link(to.join("1/link")).unwrap(),
            Path::new("run.sh")
        );
        assert_eq!(owner_and_mode(&to.join("1/link")).0, uid);
        assert_eq!(owner_and_mode(&to.join("2")), (uid, gid, 0o777));

        fs::set_permissions(from.join("1/private"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(to.join("1/private"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    /// As above, the owners are the test's own ids, which need no root.
    // [spec:ars:req:stack.volumes/test]
    #[test]
    fn stack_volume_roots_take_their_owner_and_mode() {
        let dir = scratch_dir("guest-volumes");
        let me = fs::metadata(&dir).unwrap();
        let owner = FileOwner {
            uid: me.uid(),
            gid: me.gid(),
        };
        let user = GuestIdentity {
            uid: owner.uid,
            gid: owner.gid,
            groups: vec![owner.gid],
            home: None,
        };
        let volume = |n: u8, root| GuestVolume {
            label: format!("av-{n}"),
            guest_path: format!("/v{n}"),
            root,
        };
        let volumes = [
            volume(0, None),
            volume(
                1,
                Some(VolumeRoot {
                    owner: VolumeOwner::Id(owner),
                    mode: 0o750,
                }),
            ),
            volume(
                2,
                Some(VolumeRoot {
                    owner: VolumeOwner::ImageUser,
                    mode: 0o2700,
                }),
            ),
        ];
        let mounts: Vec<PathBuf> = (0..3).map(|i| dir.join(i.to_string())).collect();
        for mount in &mounts {
            fs::create_dir(mount).unwrap();
            fs::set_permissions(mount, fs::Permissions::from_mode(0o1777)).unwrap();
        }
        set_volume_roots(&volumes, &mounts, Some(&user)).unwrap();
        let (uid, gid) = (owner.uid, owner.gid);
        assert_eq!(owner_and_mode(&mounts[0]), (uid, gid, 0o1777));
        assert_eq!(owner_and_mode(&mounts[1]), (uid, gid, 0o750));
        assert_eq!(owner_and_mode(&mounts[2]), (uid, gid, 0o2700));

        let bad_mode = [volume(
            3,
            Some(VolumeRoot {
                owner: VolumeOwner::Id(owner),
                mode: 0o10000,
            }),
        )];
        assert!(set_volume_roots(&bad_mode, &mounts[..1], Some(&user)).is_err());
        let unchanged = GuestIdentity {
            uid: u32::MAX,
            ..user
        };
        assert!(set_volume_roots(&volumes[2..], &mounts[2..], Some(&unchanged)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wind_down_waits_only_while_processes_are_left() {
        let signals = Signals::block(&[Signal::SIGCHLD]).unwrap();
        for ignore_term in [false, true] {
            // Two `sleep`s in a process group of their own, as init's scope:
            // wind-down's `kill(-1)` would reach every process of the user.
            let mut group = 0;
            for _ in 0..2 {
                let mut cmd = Command::new("sleep");
                cmd.arg("30").process_group(group);
                if ignore_term {
                    // SAFETY: signal is async-signal-safe, so fine between
                    // fork and exec.
                    unsafe {
                        cmd.pre_exec(|| {
                            libc::signal(libc::SIGTERM, libc::SIG_IGN);
                            Ok(())
                        });
                    }
                }
                // The test reaps it, as init would.
                let pid = signals::unblocked(&mut cmd).spawn().unwrap().id();
                if group == 0 {
                    group = pid as i32;
                }
            }
            let mut children = Children {
                scope: Pid::from_raw(-group),
                ..Children::default()
            };
            let grace = if ignore_term {
                Duration::from_millis(300)
            } else {
                Duration::from_secs(30)
            };
            let start = Instant::now();
            stop_the_rest(&signals, &mut children, &mut false, grace).unwrap();
            let took = start.elapsed();
            assert!(children.none_left);
            if ignore_term {
                assert!(took >= grace, "SIGKILL came early, after {took:?}");
            } else {
                assert!(took < Duration::from_secs(10), "took {took:?}");
            }
        }
    }
}
