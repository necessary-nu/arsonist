//! Stacks: long-lived service VMs and one-shot jobs that an application
//! ships in one file, each unit its own Firecracker VM.

pub mod address;
#[cfg(unix)]
pub mod boots;
#[cfg(unix)]
pub mod cli;
pub mod client_hello;
pub mod config;
pub mod exec;
pub mod file;
pub mod grants;
#[cfg(unix)]
pub mod guest;
pub mod host;
pub mod images;
#[cfg(target_os = "linux")]
pub mod live;
pub mod member_address;
pub mod member_guest;
pub mod members;
pub mod mtu;
pub mod name_address;
pub mod network;
pub mod networks;
#[cfg(target_os = "linux")]
pub mod ops;
#[cfg(target_os = "linux")]
pub mod plan;
pub mod port;
#[cfg(target_os = "linux")]
pub mod proxy;
#[cfg(target_os = "linux")]
pub mod proxy_reload;
pub mod proxy_rules;
#[cfg(target_os = "linux")]
pub mod proxy_wire;
pub mod registration;
pub mod releases;
pub mod server_name;
#[cfg(test)]
mod shipped_garage;
#[cfg(target_os = "linux")]
pub mod splice;
#[cfg(target_os = "linux")]
pub mod supervisor;
pub mod tailscale;
pub mod tls_routes;
#[cfg(target_os = "linux")]
pub mod units;
#[cfg(unix)]
pub mod volumes;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;

pub use address::{
    Assignments, OverlapSlotState, Slot, TAP_PREFIX, UnitAddress, slot_unit_key, unit_address,
};
pub use config::{StackGrant, Stacks};
pub use file::{
    DeployMode, Link, NetworkMode, Ready, ReadyCheck, Stack, Unit, UnitFile, UnitKind, Volume,
};
pub use grants::{check_grant, granted_path};
pub use host::check_subnet_unused;
pub use images::{
    StoreLock, check_pinned, check_unit_image, prune_store, pull_stack, resolve_local_images,
    stack_kernel, unit_image,
};
pub use member_address::{HeldAddress, MemberAddresses};
pub use members::{
    Joined, LinkTarget, MemberName, Membership, Target, check_member_names, check_network_grant,
};
pub use name_address::NameAddresses;
pub use port::{HostPort, PortProto, Protocol, Publish, PublishProto};
pub use server_name::ServerName;
#[cfg(unix)]
pub use volumes::{AttachedVolume, Endpoint, StackVolumes, StillWritten};

/// Where stacks keep everything, apart from what slots and sandbox runs
/// keep in the same state directory.
pub fn stacks_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("stacks")
}

/// Held while reading or changing what is registered for stacks, so that
/// two `stack` commands never interleave their updates. Dropping it
/// unlocks.
pub struct StacksLock {
    dir: PathBuf,
    _lock: HeldLock,
}

impl StacksLock {
    /// Waits for the lock, creating the stacks directory, which only root
    /// may enter, if it is missing.
    pub fn acquire(state_dir: &Path) -> Result<StacksLock> {
        let dir = stacks_dir(state_dir);
        let lock = lock_file(&dir, "stacks.lock")?;
        Ok(StacksLock { dir, _lock: lock })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// An exclusive `flock` that ends when this is dropped. Closing the file is
/// not enough: a child spawned on another thread holds a copy of the
/// descriptor until it execs, and the lock lasts while any copy is open.
pub(crate) struct HeldLock(fs::File);

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn lock_file(dir: &Path, name: &str) -> Result<HeldLock> {
    create_private_dir(dir)?;
    let path = dir.join(name);
    let mut open = fs::OpenOptions::new();
    open.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    open.mode(0o600);
    let file = open
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    file.lock()
        .with_context(|| format!("locking {}", path.display()))?;
    Ok(HeldLock(file))
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("{}", dir.display()))?;
    Ok(())
}

/// Replaces `path` whole, so that a reader sees the old contents or the new,
/// never a mix, with mode 0600.
pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let tmp = path.with_extension("new");
    let mut open = fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut out = open
        .open(&tmp)
        .with_context(|| format!("{}", tmp.display()))?;
    // A leftover from an interrupted write keeps its old mode through open.
    #[cfg(unix)]
    out.set_permissions(fs::Permissions::from_mode(0o600))?;
    std::io::Write::write_all(&mut out, contents)
        .and_then(|()| out.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))?;
    drop(out);
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        fs::File::open(dir).and_then(|d| d.sync_all())?;
    }
    Ok(())
}

/// What the JSON file at `path` holds, or the default if there is none.
/// [`write_private_file`] replaces a file whole, so this never reads half a
/// change, with or without the lock its writers hold; without it, what it
/// returns may be out of date at once.
pub(crate) fn read_replaced<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::PathBuf;

    /// xorshift64*: deterministic, so a failing case reproduces.
    pub struct Rng(u64);

    impl Rng {
        pub fn new(seed: u64) -> Rng {
            Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
        }

        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        pub fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        pub fn chance(&mut self, percent: u64) -> bool {
            self.below(100) < percent
        }

        pub fn string(&mut self, alphabet: &[u8], max_len: u64) -> String {
            let len = self.below(max_len + 1);
            (0..len)
                .map(|_| alphabet[self.below(alphabet.len() as u64) as usize] as char)
                .collect()
        }
    }

    /// The rules of the chain `name` in an nft ruleset, trimmed, without
    /// its type line.
    pub fn chain<'a>(rules: &'a str, name: &str) -> Vec<&'a str> {
        rules
            .split_once(&format!("chain {name} {{"))
            .and_then(|(_, rest)| rest.split_once("\n  }"))
            .map(|(chain, _)| chain)
            .unwrap_or_else(|| panic!("no {name} chain in {rules}"))
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("type "))
            .collect()
    }

    pub const DIGEST: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The design's cicada control plane, with a job added.
    pub fn cicada() -> String {
        r#"
name = "cicada"

[services.fdb]
image = "docker.io/foundationdb/foundationdb:7.4.8@DIGEST"
address = "172.31.0.2"           # fixed: cluster files name it
memory = "4G"
env = { FDB_NETWORKING_MODE = "container", FDB_PORT = "4500" }
volumes = [{ name = "fdb-data", guest = "/var/fdb/data", size = "50G" }]
ready = { tcp = 4500 }

[services.garage]
image = "docker.io/dxflrs/garage:v2.1.0@DIGEST"
command = ["/garage", "-c", "/etc/garage.toml", "server"]
files = [{ host = "garage.toml", guest = "/etc/garage.toml", mode = 0o400 }]
volumes = [
  { name = "garage-meta", guest = "/var/lib/garage/meta", size = "4G" },
  { name = "garage-data", guest = "/var/lib/garage/data", size = "100G" },
]
ready = { tcp = 3903 }

[services.server]
image = "ghcr.io/divvun/cicada-server@DIGEST"
network = "egress"
vcpus = 4
memory = "4G"
publish = ["80/tcp", "8433/tcp", "4433/udp", "4434/udp"]
links = { fdb = ["4500/tcp"], garage = ["3900/tcp", "3903/tcp"] }
after = ["fdb", "garage", "garage-layout"]
files = [
  { host = "/etc/cicada/secrets/admin_token", guest = "/run/secrets/admin_token", owner = "10001:10001", mode = 0o400 },
]
volumes = [{ name = "server-state", guest = "/var/lib/cicada", owner = "10001:10001" }]
ready = { tcp = 8433 }
stop_timeout_secs = 60

[services.ui]
image = "ghcr.io/divvun/cicada-ui@DIGEST"
publish = ["443/tcp"]
links = { server = { ports = ["8433/tcp"], names = ["ci.example.org"] } }
after = ["server"]

[jobs.garage-layout]
image = "docker.io/dxflrs/garage:v2.1.0@DIGEST"
args = ["layout", "apply", "--version", "1"]
env_files = { GARAGE_RPC_SECRET = "secrets/rpc_secret" }
links = { garage = ["3901/tcp"] }
after = ["garage"]
"#
        .replace("DIGEST", DIGEST)
    }

    /// arson-1, on a mesh with arson-2 and arson-3, carrying the design's
    /// network fdb, a network spare, and a network far that lists only
    /// arson-2; then `rest`, which starts with a table header.
    pub fn network_host(rest: &str) -> crate::config::Config {
        let text = format!(
            r#"[stacks]
kernel = "k@{DIGEST}"
[mesh]
name = "arson-1"
[mesh.hosts]
arson-2 = "{}"
arson-3 = "{}"
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = {{ arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28" }}
[networks.spare]
subnet = "10.79.0.0/24"
transport = "any"
hosts = {{ arson-1 = "10.79.0.0/29", arson-3 = "10.79.0.8/29" }}
[networks.far]
subnet = "10.78.0.0/24"
transport = "any"
hosts = {{ arson-2 = "10.78.0.0/25" }}
{rest}"#,
            "b2".repeat(32),
            "c4".repeat(32)
        );
        crate::config::Config::parse(&text, std::path::Path::new("c.toml"), 16).unwrap()
    }

    pub struct TempDir(PathBuf);

    impl std::ops::Deref for TempDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TempDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn temp_dir(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "arsonist-stack-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn dropped_lock_frees_despite_descriptor_copies() {
        let dir = testing::temp_dir("held-lock");
        let held = lock_file(&dir, "test.lock").unwrap();
        let copy = held.0.try_clone().unwrap();
        let other = fs::File::open(dir.join("test.lock")).unwrap();
        assert!(other.try_lock().is_err());
        drop(held);
        other.try_lock().unwrap();
        drop((copy, other));
        fs::remove_dir_all(&dir).unwrap();
    }
}
