//! What a unit's init is told for one boot. A unit's settings come from its
//! registration and its image alone: the host configuration contributes its
//! `[stacks]` table and resolvers, never what it gives slots.
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use arsonist_config::{Config, IoEngine};
use arsonist_config::{StackGrant, Stacks};
use arsonist_images::{Meta, Version};
use arsonist_vm::initramfs::ResolvedFiles;
use arsonist_vm::net;
use arsonist_vm::protocol::{
    GuestConfig, HostsEntry, NetworkGuest, ReadyCommand, UnitGuest, VmInfo,
};
use arsonist_vm::volumes::GuestVolume;

use super::address::{Assignments, Slot, unit_address};
use super::file::{NetworkMode, ReadyCheck, Stack, Unit, UnitFile};
use super::grants::granted_path;
use super::mtu::link_mtu;

/// The engine a unit's drives use. Init mounts scratch and volumes with
/// `discard` to match it, so the VM's machine config must use it too.
pub const UNIT_IO_ENGINE: IoEngine = IoEngine::Sync;

pub struct UnitBoot<'a> {
    pub stack: &'a Stack,
    pub unit: &'a str,
    pub slot: Option<Slot>,
    pub assignments: &'a Assignments,
    pub image: &'a Version,
    pub kernel: &'a Version,
    pub files: &'a ResolvedFiles,
    /// The `guest` of each volume the boot attached, in the unit's order.
    pub volumes: &'a [GuestVolume],
    /// Each of the unit's `env_files` variables in order, with its file's
    /// contents as read and trimmed for this boot.
    pub env_files: &'a [(String, String)],
    /// From [`unit_resolvers`]; a unit without egress gets none regardless.
    pub resolvers: &'a [Ipv4Addr],
    /// This host's name, for the guest's vm.json.
    pub host: &'a str,
    /// From [`super::member_guest::unit_networks`].
    pub networks: &'a [NetworkGuest],
    /// Init goes on running a ready command after the unit is ready, and
    /// reports every attempt.
    // [spec:ars:req:network.balanced.live]
    pub keep_checking: bool,
}

/// The unit's config for this boot. It never takes the host's `[runner]`,
/// shared `files`, cache paths or ssh agent, which belong to slots.
// [spec:ars:req:stack.guest]
// [spec:ars:def:stack.identity]
// [spec:ars:req:network.balanced.live]
pub fn guest_config(config: &Config, boot: &UnitBoot) -> Result<GuestConfig> {
    let name = format!("{}:{}", boot.stack.name, boot.unit);
    let (_, unit) = boot
        .stack
        .unit(boot.unit)
        .with_context(|| format!("stack {} has no unit {}", boot.stack.name, boot.unit))?;
    let meta = &boot.image.meta;
    let dns = match unit.network {
        NetworkMode::None => vec![],
        NetworkMode::Egress => boot.resolvers.to_vec(),
    };
    let mut guest = unit_guest_for_slot(
        config.stacks()?,
        boot.stack,
        boot.unit,
        boot.slot,
        boot.assignments,
        boot.networks,
    )?;
    if let Some(ready) = &mut guest.ready {
        ready.keep_running = boot.keep_checking;
    }
    // The reference the stack pinned, which a generation in the stacks'
    // store always records; the manifest converted may have another digest.
    let pinned = |v: &Version| {
        v.meta
            .reference
            .clone()
            .unwrap_or_else(|| v.meta.image.clone())
    };
    Ok(GuestConfig {
        hostname: boot.unit.to_string(),
        dns,
        env: unit_environment(unit, meta, boot.env_files),
        agent: unit_command(unit, meta).with_context(|| name.clone())?,
        cache_paths: vec![],
        cache_drive: false,
        files: boot.files.guest_files().to_vec(),
        discard: UNIT_IO_ENGINE == IoEngine::Sync,
        ssh_agent: false,
        user: meta.user.clone(),
        working_dir: meta.working_dir.clone(),
        // The journal gets the process's output, and the host its exit status.
        stdio: true,
        bridges: vec![],
        volumes: boot.volumes.to_vec(),
        info: VmInfo {
            slot: name,
            host: boot.host.to_string(),
            image: pinned(boot.image),
            kernel: pinned(boot.kernel),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        },
        unit: Some(guest),
        power_off: false,
        step_capture: None,
    })
}

/// The longest environment file read: the kernel refuses a longer single
/// environment string at exec anyway.
const MAX_ENV_FILE: u64 = 128 << 10;

/// The unit's own address and the names each link resolves, the
/// `networks` it joins, and the MTU they need its `eth0` to carry. A name
/// maps to the first address written for it, so a link's extra `names`
/// never take `localhost`, the unit's own name, a linked service's name or
/// a name on one of its networks, and only the first link to give a name
/// gets it.
// [spec:ars:def:stack.identity]
// [spec:ars:req:network.guest+1]
pub fn unit_guest(
    stacks: &Stacks,
    stack: &Stack,
    unit: &str,
    assignments: &Assignments,
    networks: &[NetworkGuest],
) -> Result<UnitGuest> {
    unit_guest_for_slot(stacks, stack, unit, None, assignments, networks)
}

// [spec:ars:def:stack.identity]
// [spec:ars:req:network.guest+1]
// [spec:ars:req:stack.deploy.slots]
pub fn unit_guest_for_slot(
    stacks: &Stacks,
    stack: &Stack,
    unit: &str,
    slot: Option<Slot>,
    assignments: &Assignments,
    networks: &[NetworkGuest],
) -> Result<UnitGuest> {
    let (_, definition) = stack
        .unit(unit)
        .with_context(|| format!("stack {} has no unit {unit}", stack.name))?;
    let primary_address = |name: &str| -> Result<Ipv4Addr> {
        let block = assignments.block(&stack.name, name).with_context(|| {
            format!("{}:{name} has no address; stack up assigns one", stack.name)
        })?;
        Ok(unit_address(stacks, block)?.link.guest_ip)
    };
    let mut taken: HashSet<String> = ["localhost", unit].map(String::from).into();
    taken.extend(definition.links.keys().cloned());
    let network_names = networks
        .iter()
        .flat_map(|n| &n.hosts)
        .flat_map(|e| &e.names);
    taken.extend(network_names.map(|name| name.to_ascii_lowercase()));
    let mut links = Vec::with_capacity(definition.links.len());
    for (service, link) in &definition.links {
        let mut names = vec![service.clone()];
        let extra = link
            .names
            .iter()
            .filter(|n| taken.insert(n.to_ascii_lowercase()));
        names.extend(extra.cloned());
        links.push(HostsEntry {
            address: primary_address(service)?,
            names,
        });
    }
    let own_block = assignments
        .slot_block(&stack.name, unit, slot)
        .with_context(|| format!("{}:{unit} has no address; stack up assigns one", stack.name))?;
    let own_address = unit_address(stacks, own_block)?.link.guest_ip;
    let ready = definition
        .ready
        .as_ref()
        .and_then(|ready| match ready.check() {
            ReadyCheck::Command(command) => Some(ReadyCommand {
                command: command.to_vec(),
                interval_secs: ready.interval_secs,
                attempt_secs: ready.attempt_secs(),
                keep_running: false,
            }),
            ReadyCheck::Tcp(_) => None,
        });
    let allow_exec = stacks
        .grants
        .get(&stack.name)
        .is_some_and(|grant| grant.allow_exec);
    Ok(UnitGuest {
        stack: stack.name.clone(),
        unit: unit.to_string(),
        address: own_address,
        links,
        ready,
        networks: networks.to_vec(),
        mtu: link_mtu(networks),
        allow_exec,
    })
}

/// `command`, else the image's entrypoint followed by `args`, or by the
/// image's cmd when `args` is unset.
// [spec:ars:req:stack.file.command]
pub fn unit_command(unit: &Unit, image: &Meta) -> Result<Vec<String>> {
    let command: Vec<String> = match &unit.command {
        Some(command) => command.clone(),
        None => {
            let args = unit.args.as_ref().unwrap_or(&image.cmd);
            image.entrypoint.iter().chain(args).cloned().collect()
        }
    };
    if command.first().is_none_or(String::is_empty) {
        bail!(
            "the argument list names no program: set command, or use an image with an ENTRYPOINT or CMD"
        );
    }
    Ok(command)
}

/// The image's entries, then `env`, then `env_files`; init lets a later
/// entry override an earlier one of the same name.
// [spec:ars:req:stack.file.command]
pub fn unit_environment(
    unit: &Unit,
    image: &Meta,
    env_files: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env = image.env.clone();
    env.extend(unit.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    env.extend(env_files.iter().cloned());
    env
}

/// Each `env_files` variable with its file's contents, read for this boot
/// through the grant check and trimmed of surrounding whitespace.
// [spec:ars:req:stack.file.command]
// [spec:ars:req:stack.grants]
pub fn read_env_files(grant: &StackGrant, unit: &Unit) -> Result<Vec<(String, String)>> {
    unit.env_files
        .iter()
        .map(|(var, path)| {
            let what = || format!("env_files.{var}: {}", path.display());
            let granted = granted_path(grant, path).with_context(what)?;
            let value = read_env_file(&granted).with_context(what)?;
            Ok((var.clone(), value))
        })
        .collect()
}

/// Opened without blocking and refused unless a regular file, so that a
/// FIFO or a device in a granted directory cannot stall or flood the boot.
// [spec:ars:req:stack.file.command]
fn read_env_file(path: &Path) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > MAX_ENV_FILE {
        bail!("{} is larger than {MAX_ENV_FILE} bytes", path.display());
    }
    let mut text = String::new();
    file.take(MAX_ENV_FILE + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {} as UTF-8", path.display()))?;
    let value = text.trim();
    if value.is_empty() {
        bail!("{} is empty", path.display());
    }
    if value.contains('\0') || text.len() as u64 > MAX_ENV_FILE {
        bail!("{} cannot be an environment variable", path.display());
    }
    Ok(value.to_string())
}

/// The unit's `files` for this boot, each checked against the grant both
/// as registered and as resolved, which is the path the initramfs reads.
// [spec:ars:req:stack.grants]
// [spec:ars:req:stack.files]
pub fn resolve_unit_files(grant: &StackGrant, unit: &Unit) -> Result<ResolvedFiles> {
    for (i, file) in unit.files.iter().enumerate() {
        granted_path(grant, &file.host).with_context(|| format!("files[{i}].host"))?;
    }
    let entries: Vec<_> = unit.files.iter().map(UnitFile::entry).collect();
    let files = ResolvedFiles::resolve(&entries)?;
    for (i, path) in files.host_paths().iter().enumerate() {
        let granted = granted_path(grant, path).with_context(|| format!("files[{i}].host"))?;
        if granted != *path {
            bail!(
                "files[{i}].host: {} moved to {} while it was checked",
                path.display(),
                granted.display()
            );
        }
    }
    Ok(files)
}

/// The nameservers a unit gets: none without egress, so the host's
/// resolvers are not read for it; with egress, `network.dns`, else the
/// host's own upstream resolvers, read afresh on every call.
// [spec:ars:def:stack.identity]
pub fn unit_resolvers(config: &Config, unit: &Unit) -> Result<Vec<Ipv4Addr>> {
    match unit.network {
        NetworkMode::None => Ok(vec![]),
        NetworkMode::Egress if config.network.dns.is_empty() => net::host_resolvers(),
        NetworkMode::Egress => Ok(config.network.dns.clone()),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;
    use arsonist_vm::initramfs::FileEntry;
    use arsonist_vm::protocol::{VolumeOwner, VolumeRoot};

    use std::path::{Path, PathBuf};

    use super::*;
    use crate::testing::{DIGEST, cicada, temp_dir};

    const RESOLVERS: &[Ipv4Addr] = &[Ipv4Addr::new(9, 9, 9, 9)];

    /// A host running the design's cicada stack, every unit registered.
    struct Host {
        config: Config,
        stack: Stack,
        assignments: Assignments,
        image: Version,
        kernel: Version,
        files: ResolvedFiles,
        volumes: Vec<GuestVolume>,
        dir: arsonist_base::testing::TempDir,
    }

    impl Host {
        /// `tables` go into the host configuration ahead of its own.
        fn new(name: &str, tables: &str) -> Host {
            let text = format!(
                "{tables}\n[network]\ndns = [\"9.9.9.9\"]\n[stacks]\nkernel = \"ghcr.io/a/kernel@{DIGEST}\"\n"
            );
            let config = Config::parse(&text, Path::new("c.toml"), 16).unwrap();
            let stack = Stack::parse(&cicada(), Path::new("/srv/cicada/stack.toml")).unwrap();
            let mut assignments = Assignments::default();
            let subnet = config.stacks().unwrap().subnet;
            assignments.register(&stack, subnet).unwrap();
            let version = |image: &str, reference: &str, meta: Meta| Version {
                dir: PathBuf::from("/var/lib/arsonist/stacks/images/x"),
                meta: Meta {
                    image: image.into(),
                    reference: Some(reference.into()),
                    ..meta
                },
            };
            let image = version(
                "docker.io/dxflrs/garage@sha256:feed",
                &format!("docker.io/dxflrs/garage:v2.1.0@{DIGEST}"),
                Meta {
                    env: vec![("PATH".into(), "/bin".into()), ("A".into(), "image".into())],
                    entrypoint: vec!["/garage".into()],
                    cmd: vec!["server".into()],
                    user: Some("10001:10001".into()),
                    working_dir: Some("/var/lib/garage".into()),
                    ..Meta::default()
                },
            );
            let kernel = version(
                "ghcr.io/a/kernel@sha256:beef",
                &format!("ghcr.io/a/kernel@{DIGEST}"),
                Meta::default(),
            );
            let dir = temp_dir(name);
            std::fs::write(dir.join("garage.toml"), "rpc_bind_addr = \"[::]:3901\"\n").unwrap();
            let files = ResolvedFiles::resolve(&[FileEntry {
                host: dir.join("garage.toml"),
                guest: "/etc/garage.toml".into(),
                owner: Default::default(),
                mode: Some(0o400),
            }])
            .unwrap();
            let volumes = vec![GuestVolume {
                label: "av-0123456789abc".into(),
                guest_path: "/var/lib/garage/meta".into(),
                root: Some(VolumeRoot {
                    owner: VolumeOwner::ImageUser,
                    mode: 0o700,
                }),
            }];
            Host {
                config,
                stack,
                assignments,
                image,
                kernel,
                files,
                volumes,
                dir,
            }
        }

        fn boot<'a>(&'a self, unit: &'a str, env_files: &'a [(String, String)]) -> UnitBoot<'a> {
            UnitBoot {
                stack: &self.stack,
                unit,
                slot: None,
                assignments: &self.assignments,
                image: &self.image,
                kernel: &self.kernel,
                files: &self.files,
                volumes: &self.volumes,
                env_files,
                resolvers: RESOLVERS,
                host: "ci-vmhost",
                networks: &[],
                keep_checking: false,
            }
        }
    }

    fn entry(address: &str, names: &[&str]) -> HostsEntry {
        HostsEntry {
            address: address.parse().unwrap(),
            names: names.iter().map(|n| n.to_string()).collect(),
        }
    }

    // [spec:ars:def:stack.identity/test]
    // [spec:ars:req:stack.guest/test]
    #[test]
    fn cicada_units_get_their_identity_and_names() {
        let host = Host::new("guest-identity", "");
        let guest = |unit| guest_config(&host.config, &host.boot(unit, &[])).unwrap();

        let server = guest("server");
        assert_eq!(server.hostname, "server");
        assert_eq!(server.dns, RESOLVERS, "egress: the host's resolvers");
        assert_eq!(
            server.unit,
            Some(UnitGuest {
                stack: "cicada".into(),
                unit: "server".into(),
                address: Ipv4Addr::new(172, 31, 0, 10),
                links: vec![
                    entry("172.31.0.2", &["fdb"]),
                    entry("172.31.0.6", &["garage"]),
                ],
                ready: None,
                networks: vec![],
                mtu: None,
                allow_exec: false,
            })
        );
        assert_eq!(
            server.info,
            VmInfo {
                slot: "cicada:server".into(),
                host: "ci-vmhost".into(),
                image: format!("docker.io/dxflrs/garage:v2.1.0@{DIGEST}"),
                kernel: format!("ghcr.io/a/kernel@{DIGEST}"),
                arsonist: env!("CARGO_PKG_VERSION").into(),
            }
        );
        assert_eq!(server.user.as_deref(), Some("10001:10001"));
        assert_eq!(server.working_dir.as_deref(), Some("/var/lib/garage"));
        assert!(server.stdio && server.discard);
        assert!(!server.cache_drive && server.cache_paths.is_empty());
        assert!(!server.ssh_agent && server.bridges.is_empty());
        assert_eq!(server.files, host.files.guest_files());
        assert_eq!(server.volumes, host.volumes);

        let ui = guest("ui");
        assert!(ui.dns.is_empty(), "none: no nameserver");
        let ui_unit = ui.unit.unwrap();
        assert_eq!(ui_unit.address, Ipv4Addr::new(172, 31, 0, 14));
        assert_eq!(
            ui_unit.links,
            [entry("172.31.0.10", &["server", "ci.example.org"])]
        );
        let job = guest("garage-layout").unit.unwrap();
        assert_eq!(
            (job.address, job.links),
            (
                Ipv4Addr::new(172, 31, 0, 18),
                vec![entry("172.31.0.6", &["garage"])]
            )
        );
        std::fs::remove_dir_all(&host.dir).unwrap();
    }

    // [spec:ars:req:stack.guest/test]
    #[test]
    fn host_slot_settings_never_reach_a_unit() {
        let slot_tables = r#"
[runner]
command = ["/leaked/runner", "start"]
prepare = ["/leaked/prepare"]
env = { LEAKED_RUNNER_ENV = "leaked" }
env_files = { LEAKED_TOKEN = "/leaked/token" }

[[files]]
host = "/leaked/hooks"
guest = "/leaked/guest-hooks"

[cache]
paths = ["/leaked/cache"]

[ssh_agent]
openbao = "https://vault.example"
key = "leaked-key"
"#;
        let with_slots = Host::new("guest-hygiene-slots", slot_tables);
        let plain = Host::new("guest-hygiene-plain", "");
        assert!(with_slots.config.ssh_agent.is_some());
        let env_files = [("GARAGE_RPC_SECRET".to_string(), "s3cret".to_string())];
        for (unit, _, _) in plain.stack.units() {
            let guest = guest_config(&with_slots.config, &with_slots.boot(unit, &env_files));
            let guest = guest.unwrap();
            let json = serde_json::to_string(&guest).unwrap();
            assert!(!json.contains("leaked"), "{unit}: {json}");
            assert!(!guest.ssh_agent && guest.cache_paths.is_empty() && !guest.cache_drive);
            assert!(!guest.env.iter().any(|(k, _)| k == "SSH_AUTH_SOCK"));
            let without = guest_config(&plain.config, &plain.boot(unit, &env_files)).unwrap();
            assert_eq!(guest, without, "{unit}");
        }
        std::fs::remove_dir_all(&with_slots.dir).unwrap();
        std::fs::remove_dir_all(&plain.dir).unwrap();
    }

    // [spec:ars:req:stack.file.command/test]
    #[test]
    fn argv_and_env_follow_command_then_image() {
        let host = Host::new("guest-argv", "");
        let meta = &host.image.meta;
        let unit = |name| host.stack.unit(name).unwrap().1;
        let argv = |name| unit_command(unit(name), meta).unwrap();
        assert_eq!(
            argv("garage"),
            ["/garage", "-c", "/etc/garage.toml", "server"]
        );
        assert_eq!(
            argv("garage-layout"),
            ["/garage", "layout", "apply", "--version", "1"]
        );
        assert_eq!(argv("fdb"), ["/garage", "server"]);

        let bare = Meta::default();
        let e = format!("{:#}", unit_command(unit("fdb"), &bare).unwrap_err());
        assert!(e.contains("names no program"), "{e}");
        let mut empty = unit("garage").clone();
        for command in [vec![], vec![String::new()]] {
            empty.command = Some(command);
            assert!(unit_command(&empty, meta).is_err());
        }
        let mut only_args = unit("fdb").clone();
        only_args.args = Some(vec![]);
        assert_eq!(unit_command(&only_args, meta).unwrap(), ["/garage"]);

        let secret = [("GARAGE_RPC_SECRET".to_string(), "s3cret".to_string())];
        let pairs = |env: Vec<(String, String)>| -> Vec<String> {
            env.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
        };
        assert_eq!(
            pairs(unit_environment(unit("fdb"), meta, &[])),
            [
                "PATH=/bin",
                "A=image",
                "FDB_NETWORKING_MODE=container",
                "FDB_PORT=4500"
            ]
        );
        assert_eq!(
            pairs(unit_environment(unit("garage-layout"), meta, &secret)),
            ["PATH=/bin", "A=image", "GARAGE_RPC_SECRET=s3cret"]
        );
        std::fs::remove_dir_all(&host.dir).unwrap();
    }

    // [spec:ars:def:stack.identity/test]
    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn link_names_never_shadow_earlier_names() {
        let text = format!(
            r#"
name = "s"
[services.a]
image = "x@{DIGEST}"
links.b = {{ ports = ["1/tcp"], names = ["a", "localhost", "c", "shared", "B.example"] }}
links.c = {{ ports = ["2/tcp"], names = ["SHARED", "c.example", "b.example"] }}
[services.b]
image = "x@{DIGEST}"
[services.c]
image = "x@{DIGEST}"
"#
        );
        let stack = Stack::parse(&text, Path::new("/srv/s/stack.toml")).unwrap();
        let host = Host::new("guest-shadow", "");
        let stacks = host.config.stacks().unwrap();
        let mut assignments = Assignments::default();
        let e = format!(
            "{:#}",
            unit_guest(stacks, &stack, "a", &assignments, &[]).unwrap_err()
        );
        assert!(e.contains("s:b has no address"), "{e}");
        assignments.register(&stack, stacks.subnet).unwrap();
        let a = unit_guest(stacks, &stack, "a", &assignments, &[]).unwrap();
        assert_eq!(a.address, Ipv4Addr::new(172, 31, 0, 2));
        assert_eq!(
            a.links,
            [
                entry("172.31.0.6", &["b", "shared", "B.example"]),
                entry("172.31.0.10", &["c", "c.example"]),
            ]
        );
        assert!(unit_guest(stacks, &stack, "d", &assignments, &[]).is_err());

        let fdb = NetworkGuest {
            network: "fdb".into(),
            address: Ipv4Addr::new(10, 77, 0, 2),
            subnet: Ipv4Addr::new(10, 77, 0, 0),
            prefix: 24,
            gateway: Ipv4Addr::new(172, 31, 0, 1),
            mtu: 1414,
            hosts: vec![
                entry("10.77.0.2", &["a.arson-1"]),
                entry("10.77.0.33", &["b.example"]),
            ],
        };
        let member = unit_guest(
            stacks,
            &stack,
            "a",
            &assignments,
            std::slice::from_ref(&fdb),
        )
        .unwrap();
        assert_eq!(
            member.links,
            [
                entry("172.31.0.6", &["b", "shared"]),
                entry("172.31.0.10", &["c", "c.example"]),
            ],
            "a link's names never take a name on the unit's networks"
        );
        assert_eq!(member.networks, std::slice::from_ref(&fdb));
        assert_eq!(member.mtu, None, "a network no larger than the tap");
        let jumbo = NetworkGuest { mtu: 8914, ..fdb };
        let member = unit_guest(stacks, &stack, "a", &assignments, &[jumbo]).unwrap();
        assert_eq!(member.mtu, Some(8914), "eth0 carries the network's MTU");
        std::fs::remove_dir_all(&host.dir).unwrap();
    }

    // [spec:ars:def:stack.identity/test]
    #[test]
    fn resolvers_follow_each_units_network_mode() {
        let host = Host::new("guest-resolvers", "");
        let unit = |name| host.stack.unit(name).unwrap().1;
        assert!(unit_resolvers(&host.config, unit("ui")).unwrap().is_empty());
        assert_eq!(
            unit_resolvers(&host.config, unit("server")).unwrap(),
            RESOLVERS
        );
        let mut bare = Config::parse(
            &format!("[stacks]\nkernel = \"ghcr.io/a/kernel@{DIGEST}\"\n"),
            Path::new("c.toml"),
            16,
        )
        .unwrap();
        assert!(bare.network.dns.is_empty());
        assert!(unit_resolvers(&bare, unit("ui")).unwrap().is_empty());
        assert_eq!(
            unit_resolvers(&bare, unit("server")).ok(),
            net::host_resolvers().ok()
        );
        bare.network.dns = vec![Ipv4Addr::new(1, 1, 1, 1)];
        assert_eq!(
            unit_resolvers(&bare, unit("server")).unwrap(),
            [Ipv4Addr::new(1, 1, 1, 1)]
        );
        std::fs::remove_dir_all(&host.dir).unwrap();
    }

    fn granted_unit(granted: &Path, dir: &Path, fields: &str) -> (StackGrant, Unit) {
        let text = format!(
            "[stacks]\nkernel = \"k@{DIGEST}\"\n[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\npaths = [{:?}]\n",
            granted.display().to_string()
        );
        let config = Config::parse(&text, Path::new("c.toml"), 16).unwrap();
        let grant = config.stacks().unwrap().grants["s"].clone();
        let stack = format!("name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\n{fields}\n");
        let stack = Stack::parse(&stack, &dir.join("stack.toml")).unwrap();
        (grant, stack.services["a"].clone())
    }

    // [spec:ars:req:stack.file.command/test]
    // [spec:ars:req:stack.grants/test]
    #[test]
    fn env_files_are_read_fresh_and_trimmed() {
        let dir = temp_dir("guest-env-files");
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(secrets.join("a"), "  s3cret\n\n").unwrap();
        std::fs::write(secrets.join("b"), "two words\n").unwrap();
        let fields = "env_files = { A = \"secrets/a\", B = \"secrets/b\" }";
        let (grant, unit) = granted_unit(&secrets, &dir, fields);
        let read = || read_env_files(&grant, &unit);
        let pairs = |v: Vec<(String, String)>| v.into_iter().map(|(k, v)| format!("{k}={v}"));
        let pairs: Vec<String> = pairs(read().unwrap()).collect();
        assert_eq!(pairs, ["A=s3cret", "B=two words"]);
        std::fs::write(secrets.join("a"), "rotated").unwrap();
        assert_eq!(read().unwrap()[0].1, "rotated", "read at every boot");

        let outside = dir.join("outside");
        std::fs::write(&outside, "leaked").unwrap();
        let big = "x".repeat(MAX_ENV_FILE as usize + 1);
        let fifo = secrets.join("a");
        let cases: [(&str, &dyn Fn(), &str); 6] = [
            (
                "empty",
                &|| std::fs::write(&fifo, " \n\t").unwrap(),
                "is empty",
            ),
            (
                "nul",
                &|| std::fs::write(&fifo, "a\0b").unwrap(),
                "cannot be",
            ),
            (
                "big",
                &|| std::fs::write(&fifo, &big).unwrap(),
                "larger than",
            ),
            (
                "gone",
                &|| std::fs::remove_file(&fifo).unwrap(),
                "does not resolve",
            ),
            (
                "outside",
                &|| std::os::unix::fs::symlink(&outside, &fifo).unwrap(),
                "outside the granted paths",
            ),
            (
                "fifo",
                &|| {
                    std::fs::remove_file(&fifo).unwrap();
                    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
                },
                "not a regular file",
            ),
        ];
        for (name, make, expected) in cases {
            make();
            let e = format!("{:#}", read().unwrap_err());
            assert!(
                e.contains("env_files.A") && e.contains(expected),
                "{name}: {e}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:stack.grants/test]
    // [spec:ars:req:stack.files/test]
    #[test]
    fn files_outside_the_grant_never_resolve() {
        let dir = temp_dir("guest-files-grant");
        let granted = dir.join("granted");
        std::fs::create_dir_all(&granted).unwrap();
        std::fs::write(granted.join("config.toml"), "a = 1\n").unwrap();
        std::fs::write(dir.join("secret"), "no").unwrap();
        let fields = "files = [{ host = \"granted/config.toml\", guest = \"/etc/c.toml\" }]";
        let (grant, unit) = granted_unit(&granted, &dir, fields);
        let files = resolve_unit_files(&grant, &unit).unwrap();
        assert_eq!(
            files.host_paths(),
            [std::fs::canonicalize(granted.join("config.toml")).unwrap()]
        );
        std::fs::remove_file(granted.join("config.toml")).unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), granted.join("config.toml")).unwrap();
        let e = format!("{:#}", resolve_unit_files(&grant, &unit).unwrap_err());
        assert!(e.contains("files[0].host") && e.contains("outside"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:network.balanced.live/test]
    #[test]
    fn a_listed_units_command_keeps_running() -> Result<()> {
        struct Told {
            listed: Option<bool>,
            unlisted: Option<bool>,
        }
        fn tell() -> Told {
            let tell = || -> Result<Told> {
                let mut host = Host::new("guest-keep-checking", "");
                let garage = host.stack.services.get_mut("garage").context("garage")?;
                let ready = garage.ready.as_mut().context("garage's ready")?;
                ready.tcp = None;
                ready.command = Some(vec!["/garage".into(), "status".into()]);
                let kept = |keep_checking: bool| -> Result<Option<bool>> {
                    let boot = UnitBoot {
                        keep_checking,
                        ..host.boot("garage", &[])
                    };
                    let unit = guest_config(&host.config, &boot)?.unit;
                    Ok(unit.and_then(|unit| unit.ready).map(|r| r.keep_running))
                };
                Ok(Told {
                    listed: kept(true)?,
                    unlisted: kept(false)?,
                })
            };
            tell().expect("the set-up")
        }
        fn check(Told { listed, unlisted }: Told) -> Result<()> {
            ensure!(listed == Some(true), "{listed:?}");
            ensure!(unlisted == Some(false), "{unlisted:?}");
            Ok(())
        }
        check(tell())
    }

    // [spec:ars:req:stack.ready/test]
    // [spec:ars:req:stack.ready.attempt/test]
    #[test]
    fn only_ready_commands_reach_init() {
        let text = format!(
            r#"
name = "s"
[services.cmd]
image = "x@{DIGEST}"
ready = {{ command = ["pg_isready"], interval_secs = 5, attempt_secs = 3 }}
[services.dflt]
image = "x@{DIGEST}"
ready = {{ command = ["pg_isready"] }}
[services.tcp]
image = "x@{DIGEST}"
ready = {{ tcp = 5432 }}
"#
        );
        let stack = Stack::parse(&text, Path::new("/srv/s/stack.toml")).unwrap();
        let host = Host::new("guest-ready", "");
        let stacks = host.config.stacks().unwrap();
        let mut assignments = Assignments::default();
        assignments.register(&stack, stacks.subnet).unwrap();
        let ready = |unit| {
            unit_guest(stacks, &stack, unit, &assignments, &[])
                .unwrap()
                .ready
        };
        assert_eq!(
            ready("cmd"),
            Some(ReadyCommand {
                command: vec!["pg_isready".into()],
                interval_secs: 5,
                attempt_secs: 3,
                keep_running: false,
            })
        );
        let default = ready("dflt").unwrap();
        assert_eq!((default.interval_secs, default.attempt_secs), (2, 10));
        assert_eq!(ready("tcp"), None);
        std::fs::remove_dir_all(&host.dir).unwrap();
    }
}
