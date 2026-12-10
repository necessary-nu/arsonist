//! What a unit's init is told for one boot. A unit's settings come from its
//! registration and its image alone: the host configuration contributes its
//! `[stacks]` table and resolvers, never what it gives slots.

use std::collections::HashSet;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};

use super::address::{Assignments, unit_address};
use super::config::Stacks;
use super::file::{NetworkMode, Stack, Unit};
use crate::config::{Config, IoEngine};
use crate::images::{Meta, Version};
use crate::initramfs::ResolvedFiles;
use crate::net;
use crate::protocol::{GuestConfig, HostsEntry, UnitGuest, VmInfo};
use crate::sandbox::volumes::GuestVolume;

/// The engine a unit's drives use. Init mounts scratch and volumes with
/// `discard` to match it, so the VM's machine config must use it too.
pub const UNIT_IO_ENGINE: IoEngine = IoEngine::Sync;

pub struct UnitBoot<'a> {
    pub stack: &'a Stack,
    pub unit: &'a str,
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
}

/// The unit's config for this boot. It never takes the host's `[runner]`,
/// shared `files`, cache paths or ssh agent, which belong to slots.
// [spec:ars:req:stack.guest]
// [spec:ars:def:stack.identity]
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
        unit: Some(unit_guest(
            config.stacks()?,
            boot.stack,
            boot.unit,
            boot.assignments,
        )?),
    })
}

/// The unit's own address and the names each link resolves. A name maps to
/// the first address written for it, so a link's extra `names` never take
/// `localhost`, the unit's own name or a linked service's name, and only
/// the first link to give a name gets it.
// [spec:ars:def:stack.identity]
pub fn unit_guest(
    stacks: &Stacks,
    stack: &Stack,
    unit: &str,
    assignments: &Assignments,
) -> Result<UnitGuest> {
    let (_, definition) = stack
        .unit(unit)
        .with_context(|| format!("stack {} has no unit {unit}", stack.name))?;
    let address = |name: &str| -> Result<Ipv4Addr> {
        let block = assignments.block(&stack.name, name).with_context(|| {
            format!("{}:{name} has no address; stack up assigns one", stack.name)
        })?;
        Ok(unit_address(stacks, block)?.link.guest_ip)
    };
    let mut taken: HashSet<String> = ["localhost", unit].map(String::from).into();
    taken.extend(definition.links.keys().cloned());
    let mut links = Vec::with_capacity(definition.links.len());
    for (service, link) in &definition.links {
        let mut names = vec![service.clone()];
        let extra = link
            .names
            .iter()
            .filter(|n| taken.insert(n.to_ascii_lowercase()));
        names.extend(extra.cloned());
        links.push(HostsEntry {
            address: address(service)?,
            names,
        });
    }
    Ok(UnitGuest {
        stack: stack.name.clone(),
        unit: unit.to_string(),
        address: address(unit)?,
        links,
    })
}

/// `command`, else the image's entrypoint followed by `args`, or by the
/// image's cmd when `args` is unset.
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
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::initramfs::FileEntry;
    use crate::protocol::{VolumeOwner, VolumeRoot};
    use crate::stack::testing::{DIGEST, cicada, temp_dir};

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
        dir: PathBuf,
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
                assignments: &self.assignments,
                image: &self.image,
                kernel: &self.kernel,
                files: &self.files,
                volumes: &self.volumes,
                env_files,
                resolvers: RESOLVERS,
                host: "ci-vmhost",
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
            unit_guest(stacks, &stack, "a", &assignments).unwrap_err()
        );
        assert!(e.contains("s:b has no address"), "{e}");
        assignments.register(&stack, stacks.subnet).unwrap();
        let a = unit_guest(stacks, &stack, "a", &assignments).unwrap();
        assert_eq!(a.address, Ipv4Addr::new(172, 31, 0, 2));
        assert_eq!(
            a.links,
            [
                entry("172.31.0.6", &["b", "shared", "B.example"]),
                entry("172.31.0.10", &["c", "c.example"]),
            ]
        );
        assert!(unit_guest(stacks, &stack, "d", &assignments).is_err());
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
}
