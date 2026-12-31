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
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
pub(crate) use arsonist_base::files::{create_private_dir, write_private_file};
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
    pub use arsonist_base::testing::{Rng, TempDir, temp_dir};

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
