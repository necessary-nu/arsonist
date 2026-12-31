//! The jailer's chroot: what Firecracker finds in one, and where the host
//! puts it.

#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
use arsonist_config::Config;

pub const KERNEL: &str = "vmlinux";
pub const INITRD: &str = "initrd.cpio";
pub const ROOTFS: &str = "rootfs.erofs";
pub const SCRATCH: &str = "scratch.ext4";
pub const CACHE: &str = "cache.ext4";
pub const VM_CONFIG: &str = "vm.json";
pub const API_SOCKET: &str = "firecracker.socket";
pub const VSOCK: &str = "v.sock";

/// Where Firecracker connects a guest's connections to vsock port
/// `port`: someone on the host has to be listening there.
pub fn vsock_listener(port: u32) -> String {
    format!("{VSOCK}_{port}")
}

/// `<chroot-base>/<exec-file-name>/<id>/root`, as the jailer lays it out.
#[cfg(unix)]
pub struct JailPaths {
    pub base: PathBuf,
    pub id_dir: PathBuf,
    pub root: PathBuf,
}

/// Slots only: a sandbox lease can carry a slot's name, so it takes
/// `SlotLease::jail` instead.
#[cfg(unix)]
pub fn jail_paths_for_name(config: &Config, name: &str) -> JailPaths {
    jail_paths_under(config.state_dir.join("jail"), config, name)
}

#[cfg(unix)]
pub fn jail_paths_under(base: PathBuf, config: &Config, name: &str) -> JailPaths {
    let exec_name = config
        .firecracker
        .firecracker
        .file_name()
        .expect("the firecracker path names a file");
    let id_dir = base.join(exec_name).join(name);
    JailPaths {
        root: id_dir.join("root"),
        id_dir,
        base,
    }
}

/// Runs Firecracker as `uid` and its gid, chrooted at `jail`, booting the
/// machine from the jail's config.
// [spec:ars:req:runtime.slots.jail]
// [spec:ars:req:stack.lifecycle]
#[cfg(unix)]
pub fn jailer_args(config: &Config, id: &str, uid: u32, jail: &JailPaths) -> Vec<String> {
    // cgroup v2 and no --cgroup: the jailer leaves Firecracker in this
    // unit's cgroup rather than making one outside it.
    [
        "--id",
        id,
        "--exec-file",
        &config.firecracker.firecracker.to_string_lossy(),
        "--uid",
        &uid.to_string(),
        "--gid",
        &uid.to_string(),
        "--chroot-base-dir",
        &jail.base.to_string_lossy(),
        "--cgroup-version",
        "2",
        "--",
        "--level",
        "Warning",
        "--config-file",
        &format!("/{}", VM_CONFIG),
        "--api-sock",
        &format!("/{}", API_SOCKET),
    ]
    .map(String::from)
    .to_vec()
}
