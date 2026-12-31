//! Stack files: the units an application asks a host to run.
use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use arsonist_config::backend::Backend;
use arsonist_config::{
    MAX_POOL_NAME, Size, check_guest_path, valid_pool_name, validate_vm_memory_mib,
    validate_vm_vcpus,
};
use arsonist_oci::registry::Platform;
use arsonist_vm::protocol::FileOwner;
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, de};

use super::images::check_unit_image;
use super::members::Membership;
use super::port::{PortProto, Publish};

pub const DEFAULT_STACK_FILE: &str = "stack.toml";

/// A stack file, its relative host paths made absolute. It serializes to the
/// same shape, so it doubles as the registered definition.
// [spec:ars:def:stack.file]
// [spec:ars:syn:stack.file.syntax+1]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stack {
    pub name: String,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub services: IndexMap<String, Unit>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub jobs: IndexMap<String, Unit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitKind {
    /// Runs until stopped and restarts whenever it exits.
    Service,
    /// Runs once to completion.
    Job,
}

impl UnitKind {
    /// The stack file table its units are written under.
    pub fn table(self) -> &'static str {
        match self {
            UnitKind::Service => "services",
            UnitKind::Job => "jobs",
        }
    }
}

/// A service or a job. `publish`, `ready` and `stop_timeout_secs` are set on
/// services only.
// [spec:ars:syn:stack.file.syntax+1]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    pub image: String,
    /// The guest address of the /30 block the unit must occupy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: IndexMap<String, String>,
    #[serde(default)]
    pub env_files: IndexMap<String, PathBuf>,
    #[serde(default)]
    pub files: Vec<UnitFile>,
    #[serde(default)]
    pub volumes: Vec<Volume>,
    #[serde(default)]
    pub network: NetworkMode,
    /// Keyed by services of the same stack.
    #[serde(default)]
    pub links: IndexMap<String, Link>,
    /// Keyed by the host's `[networks.<name>]`.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub networks: IndexMap<String, Membership>,
    /// Units of the same stack this one starts after.
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    #[serde(default = "default_memory")]
    pub memory: Size,
    #[serde(default = "default_scratch")]
    pub scratch: Size,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<Vec<Publish>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<Ready>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_timeout_secs: Option<u64>,
    // [spec:ars:syn:stack.deploy]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy: Option<DeployMode>,
}

/// How `stack up` updates a running service whose resolved definition changed.
// [spec:ars:syn:stack.deploy]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeployMode {
    #[default]
    Replace,
    Overlap,
}

fn default_vcpus() -> u32 {
    2
}

fn default_memory() -> Size {
    Size(1 << 30)
}

fn default_scratch() -> Size {
    Size(4 << 30)
}

impl Unit {
    pub fn publish(&self) -> &[Publish] {
        self.publish.as_deref().unwrap_or_default()
    }

    // [spec:ars:syn:stack.deploy]
    pub fn deploy_mode(&self) -> DeployMode {
        self.deploy.unwrap_or_default()
    }

    pub fn is_overlap(&self) -> bool {
        self.deploy_mode() == DeployMode::Overlap
    }

    /// Every host path the unit reads at boot, with the field that names it.
    pub fn host_paths(&self) -> impl Iterator<Item = (String, &Path)> {
        let files = self
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| (format!("files[{i}].host"), f.host.as_path()));
        let env_files = self
            .env_files
            .iter()
            .map(|(var, path)| (format!("env_files.{var}"), path.as_path()));
        files.chain(env_files)
    }
}

/// A host file or directory copied into the guest at every boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitFile {
    pub host: PathBuf,
    pub guest: String,
    #[serde(default)]
    pub owner: FileOwner,
    /// Unset: the host file's permission bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[cfg(unix)]
impl UnitFile {
    /// What [`arsonist_vm::initramfs::ResolvedFiles::resolve`] takes.
    pub fn entry(&self) -> arsonist_vm::initramfs::FileEntry {
        arsonist_vm::initramfs::FileEntry {
            host: self.host.clone(),
            guest: self.guest.clone(),
            owner: self.owner,
            mode: self.mode,
        }
    }
}

/// A volume of the unit's own stack, attached at `guest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub name: String,
    pub guest: String,
    /// Used only to create a missing volume; an existing one keeps its size.
    #[serde(default = "default_volume_size")]
    pub size: Size,
    /// Unset: the image's OCI user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<FileOwner>,
    #[serde(default = "default_volume_mode")]
    pub mode: u32,
}

fn default_volume_size() -> Size {
    Size(1 << 30)
}

fn default_volume_mode() -> u32 {
    0o700
}

/// The smallest volume Arsonist makes; mkfs.ext4 needs room for a journal.
pub const MIN_VOLUME_BYTES: u64 = 16 << 20;

// [spec:ars:req:stack.volumes]
pub fn check_volume_size(bytes: u64) -> Result<()> {
    if bytes < MIN_VOLUME_BYTES {
        bail!("a volume takes at least {} MiB", MIN_VOLUME_BYTES >> 20);
    }
    Ok(())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Connections along the unit's links only.
    #[default]
    None,
    /// Links, and the internet out of the uplink.
    Egress,
}

/// Ports a unit may open on a linked service, and extra host names that
/// resolve to it in the unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub ports: Vec<PortProto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkTable {
    ports: Vec<PortProto>,
    #[serde(default)]
    names: Vec<String>,
}

// [spec:ars:syn:stack.file.syntax+1]
impl<'de> Deserialize<'de> for Link {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Link, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Link;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(
                    r#"a list of ports like ["4500/tcp"], or { ports = [...], names = [...] }"#,
                )
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> std::result::Result<Link, A::Error> {
                let ports = Vec::deserialize(de::value::SeqAccessDeserializer::new(seq))?;
                Ok(Link {
                    ports,
                    names: vec![],
                })
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Link, A::Error> {
                let table = LinkTable::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(Link {
                    ports: table.ports,
                    names: table.names,
                })
            }
        }
        d.deserialize_any(V)
    }
}

/// When a service counts as ready: once the host can connect to `tcp` on
/// its guest address, or once `command` exits zero in the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default = "default_ready_interval")]
    pub interval_secs: u64,
    /// Not ready by then: a failed start.
    #[serde(default = "default_ready_timeout")]
    pub timeout_secs: u64,
    /// How long one attempt of `command` may run before init kills it.
    /// Unset, [`DEFAULT_READY_ATTEMPT_SECS`]; refused with `tcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_secs: Option<u64>,
}

pub const DEFAULT_READY_ATTEMPT_SECS: u64 = 10;

fn default_ready_interval() -> u64 {
    2
}

fn default_ready_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyCheck<'a> {
    Tcp(u16),
    Command(&'a [String]),
}

impl Ready {
    pub fn check(&self) -> ReadyCheck<'_> {
        match (&self.tcp, &self.command) {
            (Some(port), _) => ReadyCheck::Tcp(*port),
            (None, Some(command)) => ReadyCheck::Command(command),
            (None, None) => unreachable!("Stack::validate requires tcp or command"),
        }
    }

    // [spec:ars:req:stack.ready.attempt]
    pub fn attempt_secs(&self) -> u64 {
        self.attempt_secs.unwrap_or(DEFAULT_READY_ATTEMPT_SECS)
    }

    // [spec:ars:req:stack.ready.attempt]
    fn validate(&self, at: &str) -> Result<()> {
        match (&self.tcp, &self.command) {
            (Some(_), Some(_)) => bail!("{at}: set tcp or command, not both"),
            (None, None) => bail!("{at}: set tcp or command"),
            (Some(0), None) => bail!("{at}.tcp: a port from 1 through 65535"),
            (None, Some(command)) if command.first().is_none_or(String::is_empty) => {
                bail!("{at}.command: must be nonempty")
            }
            _ => {}
        }
        if self.interval_secs == 0 {
            bail!("{at}.interval_secs: at least 1");
        }
        if self.timeout_secs == 0 {
            bail!("{at}.timeout_secs: at least 1");
        }
        match self.attempt_secs {
            Some(_) if self.tcp.is_some() => bail!("{at}.attempt_secs: only for a ready command"),
            Some(0) => bail!("{at}.attempt_secs: at least 1"),
            _ => Ok(()),
        }
    }
}

/// Written into a guest's /etc/hosts, so nothing but a plain DNS name.
fn valid_host_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// chown(2) reads an id of u32::MAX as "leave unchanged".
fn check_owner(owner: FileOwner, field: &str) -> Result<()> {
    if owner.uid == u32::MAX || owner.gid == u32::MAX {
        bail!(
            "{field}: {owner} is not an owner; ids go up to {}",
            u32::MAX - 1
        );
    }
    Ok(())
}

fn check_mode(mode: u32, field: &str) -> Result<()> {
    if mode > 0o7777 {
        bail!("{field}: {mode:#o} is not a file mode; write modes in octal, like 0o400");
    }
    Ok(())
}

impl Stack {
    /// Reads a stack file, resolving relative host paths against its
    /// directory.
    pub fn load(path: &Path) -> Result<Stack> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Stack::parse(&text, path)
    }

    // [spec:ars:syn:stack.file.syntax+1]
    pub fn parse(text: &str, path: &Path) -> Result<Stack> {
        let mut stack: Stack =
            toml::from_str(text).with_context(|| format!("{}", path.display()))?;
        let file = std::path::absolute(path).with_context(|| format!("{}", path.display()))?;
        let dir = file
            .parent()
            .with_context(|| format!("{} has no directory", path.display()))?;
        stack.resolve_paths(dir);
        stack
            .validate()
            .with_context(|| format!("{}", path.display()))?;
        Ok(stack)
    }

    /// Every unit, services first, each kind in file order.
    pub fn units(&self) -> impl Iterator<Item = (&str, UnitKind, &Unit)> {
        let services = self
            .services
            .iter()
            .map(|(n, u)| (n.as_str(), UnitKind::Service, u));
        let jobs = self
            .jobs
            .iter()
            .map(|(n, u)| (n.as_str(), UnitKind::Job, u));
        services.chain(jobs)
    }

    pub fn unit(&self, name: &str) -> Option<(UnitKind, &Unit)> {
        self.services
            .get(name)
            .map(|u| (UnitKind::Service, u))
            .or_else(|| self.jobs.get(name).map(|u| (UnitKind::Job, u)))
    }

    // [spec:ars:syn:stack.file.syntax+1]
    fn resolve_paths(&mut self, dir: &Path) {
        for unit in self.services.values_mut().chain(self.jobs.values_mut()) {
            for file in &mut unit.files {
                file.host = dir.join(&file.host);
            }
            for path in unit.env_files.values_mut() {
                *path = dir.join(&*path);
            }
        }
    }

    /// Checks everything that needs nothing but the file itself. Host paths
    /// must already be absolute.
    // [spec:ars:def:stack.file]
    // [spec:ars:syn:stack.file.syntax+1]
    pub fn validate(&self) -> Result<()> {
        if !valid_pool_name(&self.name) {
            bail!(
                "name: {:?} is not a stack name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens",
                self.name
            );
        }
        if self.services.is_empty() && self.jobs.is_empty() {
            bail!("no [services.<name>] or [jobs.<name>] tables");
        }
        if let Some(name) = self.jobs.keys().find(|n| self.services.contains_key(*n)) {
            bail!("{name} is both a service and a job; services and jobs share one namespace");
        }
        for (name, kind, unit) in self.units() {
            let field = format!("{}.{name}", kind.table());
            if !valid_pool_name(name) {
                bail!(
                    "{field}: unit names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
                );
            }
            self.validate_unit(name, kind, unit, &field)?;
        }
        self.check_after_cycles()
    }

    // [spec:ars:req:stack.images]
    // [spec:ars:req:stack.images.local]
    fn validate_unit(&self, name: &str, kind: UnitKind, unit: &Unit, field: &str) -> Result<()> {
        check_unit_image(&unit.image).with_context(|| format!("{field}.image"))?;
        validate_vm_vcpus(
            Backend::Firecracker,
            Platform::LinuxAmd64,
            Some(unit.vcpus),
            0,
            field,
        )?;
        validate_vm_memory_mib(
            Backend::Firecracker,
            Platform::LinuxAmd64,
            unit.memory.0 >> 20,
            field,
        )?;
        if kind == UnitKind::Job {
            let service_only = [
                ("publish", unit.publish.is_some()),
                ("ready", unit.ready.is_some()),
                ("stop_timeout_secs", unit.stop_timeout_secs.is_some()),
                ("deploy", unit.deploy.is_some()),
            ];
            if let Some((key, _)) = service_only.iter().find(|(_, set)| *set) {
                bail!("{field}: unknown field `{key}`, which only services set");
            }
        }
        // [spec:ars:syn:stack.deploy]
        if unit.is_overlap() {
            if unit.ready.is_none() {
                bail!("{field}.deploy: overlap requires `ready`");
            }
            if !unit.volumes.is_empty() {
                bail!("{field}.deploy: overlap services cannot attach `volumes`");
            }
            if unit.address.is_some() {
                bail!("{field}.deploy: overlap services cannot pin `address`");
            }
            if let Some((net, _)) = unit.networks.iter().find(|(_, m)| m.address.is_some()) {
                bail!("{field}.deploy: overlap services cannot pin networks.{net}.address");
            }
        }
        for (what, path) in unit.host_paths() {
            if !path.is_absolute() {
                bail!("{field}.{what}: {} is not absolute", path.display());
            }
        }
        for (i, file) in unit.files.iter().enumerate() {
            let at = format!("{field}.files[{i}]");
            check_guest_path(Platform::LinuxAmd64, &file.guest, &format!("{at}.guest"))?;
            check_owner(file.owner, &format!("{at}.owner"))?;
            if let Some(mode) = file.mode {
                check_mode(mode, &format!("{at}.mode"))?;
            }
        }
        for (i, volume) in unit.volumes.iter().enumerate() {
            let at = format!("{field}.volumes[{i}]");
            if !valid_pool_name(&volume.name) {
                bail!(
                    "{at}.name: volume names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
                );
            }
            if unit.volumes[..i].iter().any(|v| v.name == volume.name) {
                bail!("{at}: volume {} is attached twice", volume.name);
            }
            check_guest_path(Platform::LinuxAmd64, &volume.guest, &format!("{at}.guest"))?;
            check_volume_size(volume.size.0).with_context(|| format!("{at}.size"))?;
            if let Some(owner) = volume.owner {
                check_owner(owner, &format!("{at}.owner"))?;
            }
            check_mode(volume.mode, &format!("{at}.mode"))?;
        }
        for (target, link) in &unit.links {
            let at = format!("{field}.links.{target}");
            match self.unit(target) {
                _ if target == name => bail!("{at}: a unit cannot link to itself"),
                Some((UnitKind::Service, _)) => {}
                Some((UnitKind::Job, _)) => {
                    bail!("{at}: links name services, and {target} is a job")
                }
                None => bail!("{at}: stack {} has no service {target}", self.name),
            }
            if let Some(bad) = link.names.iter().find(|n| !valid_host_name(n)) {
                bail!("{at}.names: {bad:?} is not a host name");
            }
        }
        for (network, membership) in &unit.networks {
            membership.validate(network, &format!("{field}.networks.{network}"))?;
        }
        for (i, after) in unit.after.iter().enumerate() {
            if after == name {
                bail!("{field}.after: a unit cannot start after itself");
            }
            if self.unit(after).is_none() {
                bail!("{field}.after: stack {} has no unit {after}", self.name);
            }
            if unit.after[..i].contains(after) {
                bail!("{field}.after: {after} is listed twice");
            }
        }
        if let Some(ready) = &unit.ready {
            ready.validate(&format!("{field}.ready"))?;
        }
        Ok(())
    }

    /// `after` must order the units, which a cycle would make impossible.
    fn check_after_cycles(&self) -> Result<()> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            Visiting,
            Done,
        }
        fn visit<'a>(
            stack: &'a Stack,
            name: &'a str,
            marks: &mut HashMap<&'a str, Mark>,
            path: &mut Vec<&'a str>,
        ) -> Result<()> {
            match marks.get(name) {
                Some(Mark::Done) => return Ok(()),
                Some(Mark::Visiting) => {
                    let start = path.iter().position(|n| *n == name).unwrap_or(0);
                    let mut cycle = path[start..].to_vec();
                    cycle.push(name);
                    bail!(
                        "after: units wait for each other in a cycle: {}",
                        cycle.join(" -> ")
                    );
                }
                None => {}
            }
            marks.insert(name, Mark::Visiting);
            path.push(name);
            if let Some((_, unit)) = stack.unit(name) {
                for next in &unit.after {
                    visit(stack, next, marks, path)?;
                }
            }
            path.pop();
            marks.insert(name, Mark::Done);
            Ok(())
        }
        let mut marks = HashMap::new();
        for (name, _, _) in self.units() {
            visit(self, name, &mut marks, &mut vec![])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{DIGEST, Rng, cicada};

    fn parse(text: &str) -> Result<Stack> {
        Stack::parse(text, Path::new("/srv/cicada/stack.toml"))
    }

    fn err(text: &str) -> String {
        format!("{:#}", parse(text).expect_err(text))
    }

    fn one_service(fields: &str) -> String {
        format!("name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\n{fields}\n")
    }

    /// The pool name syntax, stated independently of `valid_pool_name`.
    fn pool_name_oracle(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && !name.starts_with('-')
            && !name.ends_with('-')
            && !name.contains("--")
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    }

    // [spec:ars:def:stack.file/test]
    // [spec:ars:syn:stack.file.syntax+1/test]
    #[cfg(unix)]
    #[test]
    fn the_design_stack_parses_field_by_field() {
        let s = parse(&cicada()).unwrap();
        assert_eq!(s.name, "cicada");
        let units: Vec<_> = s.units().map(|(n, k, _)| (n, k)).collect();
        assert_eq!(
            units,
            [
                ("fdb", UnitKind::Service),
                ("garage", UnitKind::Service),
                ("server", UnitKind::Service),
                ("ui", UnitKind::Service),
                ("garage-layout", UnitKind::Job),
            ]
        );

        let fdb = &s.services["fdb"];
        assert_eq!(fdb.address, Some(Ipv4Addr::new(172, 31, 0, 2)));
        assert_eq!(
            (fdb.vcpus, fdb.memory, fdb.scratch),
            (2, Size(4 << 30), Size(4 << 30))
        );
        assert_eq!(fdb.env["FDB_PORT"], "4500");
        assert_eq!(
            fdb.volumes,
            [Volume {
                name: "fdb-data".into(),
                guest: "/var/fdb/data".into(),
                size: Size(50 << 30),
                owner: None,
                mode: 0o700,
            }]
        );
        let ready = fdb.ready.as_ref().unwrap();
        assert_eq!(ready.check(), ReadyCheck::Tcp(4500));
        assert_eq!((ready.interval_secs, ready.timeout_secs), (2, 300));
        assert_eq!(ready.attempt_secs, None);
        assert_eq!(fdb.network, NetworkMode::None);

        let garage = &s.services["garage"];
        assert_eq!(garage.command.as_ref().unwrap()[0], "/garage");
        assert_eq!(
            garage.files,
            [UnitFile {
                host: "/srv/cicada/garage.toml".into(),
                guest: "/etc/garage.toml".into(),
                owner: FileOwner { uid: 0, gid: 0 },
                mode: Some(0o400),
            }]
        );

        let server = &s.services["server"];
        assert_eq!(server.network, NetworkMode::Egress);
        assert_eq!(server.vcpus, 4);
        let published: Vec<String> = server.publish().iter().map(|p| p.to_string()).collect();
        assert_eq!(published, ["80/tcp", "8433/tcp", "4433/udp", "4434/udp"]);
        assert_eq!(
            server.links["garage"],
            Link {
                ports: vec!["3900/tcp".parse().unwrap(), "3903/tcp".parse().unwrap()],
                names: vec![],
            }
        );
        assert_eq!(server.after, ["fdb", "garage", "garage-layout"]);
        let app = FileOwner {
            uid: 10001,
            gid: 10001,
        };
        assert_eq!(server.files[0].owner, app);
        assert_eq!(server.volumes[0].owner, Some(app));
        assert_eq!(server.volumes[0].size, Size(1 << 30));
        assert_eq!(server.stop_timeout_secs, Some(60));

        assert_eq!(
            s.services["ui"].links["server"],
            Link {
                ports: vec!["8433/tcp".parse().unwrap()],
                names: vec!["ci.example.org".into()],
            }
        );

        let (kind, job) = s.unit("garage-layout").unwrap();
        assert_eq!(kind, UnitKind::Job);
        assert_eq!(job.args.as_ref().unwrap()[0], "layout");
        assert!(job.command.is_none() && job.publish().is_empty());
        assert_eq!(
            job.env_files["GARAGE_RPC_SECRET"],
            Path::new("/srv/cicada/secrets/rpc_secret")
        );
        assert!(s.unit("nope").is_none());
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn the_resolved_definition_reads_back_unchanged() {
        let s = parse(&cicada()).unwrap();
        let json = serde_json::to_string(&s).unwrap();
        let from_json: Stack = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, s);
        from_json.validate().unwrap();
        let toml_text = toml::to_string(&s).unwrap();
        assert_eq!(parse(&toml_text).unwrap(), s);
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn a_unit_needs_only_an_image() {
        let s = parse(&one_service("")).unwrap();
        let a = &s.services["a"];
        assert_eq!(
            (a.vcpus, a.memory, a.scratch),
            (2, Size(1 << 30), Size(4 << 30))
        );
        assert_eq!(a.network, NetworkMode::None);
        assert!(a.address.is_none() && a.command.is_none() && a.args.is_none());
        assert!(a.env.is_empty() && a.env_files.is_empty() && a.files.is_empty());
        assert!(a.volumes.is_empty() && a.links.is_empty() && a.after.is_empty());
        assert!(a.publish.is_none() && a.ready.is_none() && a.stop_timeout_secs.is_none());
        let job = parse(&format!("name = \"s\"\n[jobs.j]\nimage = \"x@{DIGEST}\"\n")).unwrap();
        assert_eq!(job.unit("j").unwrap().0, UnitKind::Job);
        assert!(err("name = \"s\"\n[services.a]\n").contains("image"));
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn unknown_fields_are_errors_at_every_level() {
        let job =
            |fields: &str| format!("name = \"s\"\n[jobs.j]\nimage = \"x@{DIGEST}\"\n{fields}\n");
        let cases = [
            (format!("nmae = \"x\"\n{}", one_service("")), "nmae"),
            (format!("{}[volumes.v]\n", one_service("")), "volumes"),
            (one_service("imgae = \"y\""), "imgae"),
            (
                one_service("files = [{ host = \"a\", guest = \"/a\", own = \"0:0\" }]"),
                "own",
            ),
            (
                one_service("volumes = [{ name = \"v\", guest = \"/v\", sise = \"1G\" }]"),
                "sise",
            ),
            (
                one_service("links = { a = { ports = [], name = [] } }"),
                "name",
            ),
            (one_service("ready = { tcp = 1, timeout = 3 }"), "timeout"),
            (one_service("network = \"host\""), "host"),
            (job("publish = [\"80/tcp\"]"), "publish"),
            (job("ready = { tcp = 80 }"), "ready"),
            (job("stop_timeout_secs = 5"), "stop_timeout_secs"),
            (job("restart = true"), "restart"),
        ];
        for (text, field) in cases {
            let e = err(&text);
            assert!(e.contains(field), "{field}: {e}");
        }
    }

    // [spec:ars:def:stack.file/test]
    #[test]
    fn names_follow_the_pool_name_syntax() {
        let mut rng = Rng::new(7);
        let mut accepted = 0;
        for _ in 0..3000 {
            // Hyphen-joined groups, sometimes overlong, sometimes mutated.
            let groups: Vec<String> = (0..1 + rng.below(4))
                .map(|_| rng.string(b"abcxyz0189", 12))
                .collect();
            let mut name: Vec<u8> = groups.join("-").into_bytes();
            if rng.chance(40) && !name.is_empty() {
                let at = rng.below(name.len() as u64) as usize;
                name[at] = b"-_A. 9"[rng.below(6) as usize];
            }
            let name = String::from_utf8(name).unwrap();
            let expected = pool_name_oracle(&name);
            let as_stack = format!("name = \"{name}\"\n[services.a]\nimage = \"x@{DIGEST}\"\n");
            assert_eq!(parse(&as_stack).is_ok(), expected, "stack {name:?}");
            let as_service =
                format!("name = \"s\"\n[services.\"{name}\"]\nimage = \"x@{DIGEST}\"\n");
            assert_eq!(parse(&as_service).is_ok(), expected, "service {name:?}");
            let as_job = format!("name = \"s\"\n[jobs.\"{name}\"]\nimage = \"x@{DIGEST}\"\n");
            assert_eq!(parse(&as_job).is_ok(), expected, "job {name:?}");
            accepted += usize::from(expected);
        }
        assert!((500..2500).contains(&accepted), "{accepted} valid of 3000");
        let longest = "a".repeat(32);
        assert!(
            parse(&format!(
                "name = \"{longest}\"\n[jobs.j]\nimage = \"x@{DIGEST}\"\n"
            ))
            .is_ok()
        );
    }

    // [spec:ars:def:stack.file/test]
    #[test]
    fn services_and_jobs_share_one_namespace() {
        let text = format!(
            "name = \"s\"\n[services.db]\nimage = \"x@{DIGEST}\"\n[jobs.db]\nimage = \"x@{DIGEST}\"\n"
        );
        assert!(err(&text).contains("both a service and a job"));
        assert!(err("name = \"s\"\n").contains("no [services.<name>] or [jobs.<name>]"));
        assert!(err(&format!("[services.a]\nimage = \"x@{DIGEST}\"\n")).contains("name"));
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn owners_are_numeric_uid_and_gid() {
        let file = |owner: &str| {
            one_service(&format!(
                "files = [{{ host = \"a\", guest = \"/a\", owner = \"{owner}\" }}]"
            ))
        };
        let volume = |owner: &str| {
            one_service(&format!(
                "volumes = [{{ name = \"v\", guest = \"/v\", owner = \"{owner}\" }}]"
            ))
        };
        for (owner, uid, gid) in [
            ("0:0", 0, 0),
            ("10001:10002", 10001, 10002),
            ("4294967294:1", u32::MAX - 1, 1),
        ] {
            let s = parse(&file(owner)).unwrap();
            assert_eq!(s.services["a"].files[0].owner, FileOwner { uid, gid });
            let s = parse(&volume(owner)).unwrap();
            assert_eq!(
                s.services["a"].volumes[0].owner,
                Some(FileOwner { uid, gid })
            );
        }
        for owner in [
            "",
            "1",
            "1:",
            ":1",
            "a:b",
            "-1:0",
            "4294967295:0",
            "0:4294967295",
            "1:2:3",
            "root:root",
        ] {
            assert!(parse(&file(owner)).is_err(), "{owner:?}");
            assert!(parse(&volume(owner)).is_err(), "{owner:?}");
        }
        let mut rng = Rng::new(5);
        for _ in 0..500 {
            let owner = FileOwner {
                uid: (rng.draw() as u32).min(u32::MAX - 1),
                gid: (rng.draw() as u32).min(u32::MAX - 1),
            };
            let s = parse(&file(&owner.to_string())).unwrap();
            assert_eq!(s.services["a"].files[0].owner, owner);
        }
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[cfg(unix)]
    #[test]
    fn file_entries_carry_over_to_the_initramfs() {
        let s = parse(&cicada()).unwrap();
        let entry = s.services["server"].files[0].entry();
        assert_eq!(
            entry,
            arsonist_vm::initramfs::FileEntry {
                host: "/etc/cicada/secrets/admin_token".into(),
                guest: "/run/secrets/admin_token".into(),
                owner: FileOwner {
                    uid: 10001,
                    gid: 10001
                },
                mode: Some(0o400),
            }
        );
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn units_are_sized_like_linux_pools() {
        let cases = [
            ("vcpus = 1", true),
            ("vcpus = 32", true),
            ("vcpus = 0", false),
            ("vcpus = 3", false),
            ("vcpus = 34", false),
            ("memory = \"128M\"", true),
            ("memory = \"127M\"", false),
            ("memory = 0", false),
            ("scratch = \"512M\"", true),
            ("scratch = \"0G\"", false),
        ];
        for (fields, ok) in cases {
            assert_eq!(parse(&one_service(fields)).is_ok(), ok, "{fields}");
        }
        assert!(err(&one_service("vcpus = 3")).contains("services.a.vcpus"));
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[cfg(unix)]
    #[test]
    fn relative_host_paths_resolve_against_stack_dir() {
        let fields = r#"files = [{ host = "conf/a.toml", guest = "/a" }, { host = "/etc/b", guest = "/b" }, { host = "../shared/c", guest = "/c" }]
env_files = { TOKEN = "secrets/token", ABS = "/run/token" }"#;
        let s = parse(&one_service(fields)).unwrap();
        let a = &s.services["a"];
        let hosts: Vec<_> = a.files.iter().map(|f| f.host.as_path()).collect();
        assert_eq!(
            hosts,
            [
                Path::new("/srv/cicada/conf/a.toml"),
                Path::new("/etc/b"),
                Path::new("/srv/cicada/../shared/c"),
            ]
        );
        assert_eq!(a.env_files["TOKEN"], Path::new("/srv/cicada/secrets/token"));
        assert_eq!(a.env_files["ABS"], Path::new("/run/token"));

        let relative = Stack::parse(&one_service(fields), Path::new("deploy/stack.toml")).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            relative.services["a"].env_files["TOKEN"],
            cwd.join("deploy/secrets/token")
        );
        let mut unresolved: Stack = toml::from_str(&one_service(fields)).unwrap();
        assert!(format!("{:#}", unresolved.validate().unwrap_err()).contains("not absolute"));
        unresolved.resolve_paths(Path::new("/x"));
        unresolved.validate().unwrap();
    }

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[cfg(unix)]
    #[test]
    fn values_are_literal() {
        let fields = r#"command = ["sh", "-c", "echo ${HOME} $(id)"]
env = { A = "${HOME}", B = "$PATH", C = "~" }
files = [{ host = "${DIR}/x", guest = "/x" }, { host = "~/y", guest = "/y" }]"#;
        let s = parse(&one_service(fields)).unwrap();
        let a = &s.services["a"];
        assert_eq!(a.command.as_ref().unwrap()[2], "echo ${HOME} $(id)");
        assert_eq!(
            (
                a.env["A"].as_str(),
                a.env["B"].as_str(),
                a.env["C"].as_str()
            ),
            ("${HOME}", "$PATH", "~")
        );
        assert_eq!(a.files[0].host, Path::new("/srv/cicada/${DIR}/x"));
        assert_eq!(a.files[1].host, Path::new("/srv/cicada/~/y"));
    }

    // [spec:ars:req:stack.ready.attempt/test]
    #[test]
    fn ready_attempt_limits_suit_only_commands() {
        let ready = |fields: &str| {
            let s = parse(&one_service(&format!("ready = {{ {fields} }}"))).unwrap();
            s.services["a"].ready.clone().unwrap()
        };
        let default = ready("command = [\"x\"]");
        assert_eq!((default.attempt_secs, default.attempt_secs()), (None, 10));
        assert_eq!(
            ready("command = [\"x\"], attempt_secs = 3").attempt_secs(),
            3
        );
        let e = err(&one_service("ready = { tcp = 1, attempt_secs = 5 }"));
        assert!(
            e.contains("ready.attempt_secs: only for a ready command"),
            "{e}"
        );
        let e = err(&one_service(
            "ready = { command = [\"x\"], attempt_secs = 0 }",
        ));
        assert!(e.contains("ready.attempt_secs: at least 1"), "{e}");
    }

    // [spec:ars:def:stack.file/test]
    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn references_and_shapes_are_checked() {
        let two = |a: &str, b: &str| {
            format!(
                "name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\n{a}\n[services.b]\nimage = \"x@{DIGEST}\"\n{b}\n[jobs.j]\nimage = \"x@{DIGEST}\"\n"
            )
        };
        let cases = [
            (two("links = { j = [\"80/tcp\"] }", ""), "j is a job"),
            (two("links = { c = [\"80/tcp\"] }", ""), "has no service c"),
            (
                two("links = { a = [\"80/tcp\"] }", ""),
                "cannot link to itself",
            ),
            (
                two(
                    "links = { b = { ports = [\"80/tcp\"], names = [\"bad name\"] } }",
                    "",
                ),
                "not a host name",
            ),
            (
                two(
                    "links = { b = { ports = [\"80/tcp\"], names = [\"x\\ny\"] } }",
                    "",
                ),
                "not a host name",
            ),
            (two("links = { b = [\"80\"] }", ""), "80"),
            (two("after = [\"c\"]", ""), "has no unit c"),
            (two("after = [\"a\"]", ""), "after itself"),
            (two("after = [\"b\", \"b\"]", ""), "listed twice"),
            (
                two("after = [\"b\"]", "after = [\"a\"]"),
                "cycle: a -> b -> a",
            ),
            (
                two("ready = { tcp = 1, command = [\"x\"] }", ""),
                "not both",
            ),
            (
                two("ready = { interval_secs = 1 }", ""),
                "set tcp or command",
            ),
            (two("ready = { tcp = 0 }", ""), "65535"),
            (two("ready = { command = [] }", ""), "nonempty"),
            (two("ready = { command = [\"\"] }", ""), "nonempty"),
            (
                two("ready = { tcp = 1, interval_secs = 0 }", ""),
                "interval_secs",
            ),
            (
                two("ready = { tcp = 1, timeout_secs = 0 }", ""),
                "timeout_secs",
            ),
            (two("ready = { tcp = 70000 }", ""), "70000"),
            (
                two("files = [{ host = \"a\", guest = \"etc/a\" }]", ""),
                "absolute",
            ),
            (
                two("files = [{ host = \"a\", guest = \"/etc/../a\" }]", ""),
                "absolute",
            ),
            (
                two(
                    "files = [{ host = \"a\", guest = \"/a\", mode = 0o10000 }]",
                    "",
                ),
                "not a file mode",
            ),
            (
                two(
                    "files = [{ host = \"a\", guest = \"/a\", owner = \"root\" }]",
                    "",
                ),
                "not UID:GID",
            ),
            (
                two(
                    "volumes = [{ name = \"v\", guest = \"/v\" }, { name = \"v\", guest = \"/w\" }]",
                    "",
                ),
                "attached twice",
            ),
            (
                two("volumes = [{ name = \"V\", guest = \"/v\" }]", ""),
                "volume names",
            ),
            (
                two("volumes = [{ name = \"v\", guest = \"/\" }]", ""),
                "absolute",
            ),
            (
                two(
                    "volumes = [{ name = \"v\", guest = \"/v\", mode = 0o20000 }]",
                    "",
                ),
                "not a file mode",
            ),
            (
                two(
                    "volumes = [{ name = \"v\", guest = \"/v\", size = \"8M\" }]",
                    "",
                ),
                "volumes[0].size: a volume takes at least 16 MiB",
            ),
            (two("address = \"172.31.0\"", ""), "address"),
            (two("publish = [\"80\"]", ""), "80"),
            (
                two("image = \"Not/Valid\"", "").replacen(
                    &format!("image = \"x@{DIGEST}\"\n"),
                    "",
                    1,
                ),
                "image",
            ),
        ];
        for (text, expected) in cases {
            let e = err(&text);
            assert!(e.contains(expected), "{expected}: {e}");
        }
        let three = format!(
            "name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\nafter = [\"j\"]\n[services.b]\nimage = \"x@{DIGEST}\"\nafter = [\"a\"]\n[jobs.j]\nimage = \"x@{DIGEST}\"\nafter = [\"b\"]\n"
        );
        assert!(err(&three).contains("cycle: a -> j -> b -> a"));
        assert!(
            parse(&two(
                "after = [\"j\", \"b\"]\nlinks = { b = [] }",
                "after = [\"j\"]"
            ))
            .is_ok()
        );
    }

    // [spec:ars:def:stack.file/test]
    #[test]
    fn acyclic_after_accepted_and_cycles_refused() {
        let mut rng = Rng::new(11);
        for _ in 0..300 {
            let n = 1 + rng.below(7) as usize;
            // Edges only from later to earlier units cannot form a cycle.
            let mut after: Vec<Vec<usize>> = (0..n)
                .map(|i| (0..i).filter(|_| rng.chance(40)).collect())
                .collect();
            let cyclic = n > 1 && rng.chance(50);
            if cyclic {
                let from = rng.below(n as u64 - 1) as usize;
                let to = from + 1 + rng.below((n - from - 1) as u64) as usize;
                // Chain from..=to so that to waits on from, then make from wait on to.
                for k in from..to {
                    if !after[k + 1].contains(&k) {
                        after[k + 1].push(k);
                    }
                }
                after[from].push(to);
            }
            let mut text = String::from("name = \"s\"\n");
            for (i, deps) in after.iter().enumerate() {
                let table = if rng.chance(30) { "jobs" } else { "services" };
                let deps: Vec<String> = deps.iter().map(|d| format!("\"u{d}\"")).collect();
                text += &format!(
                    "[{table}.u{i}]\nimage = \"x@{DIGEST}\"\nafter = [{}]\n",
                    deps.join(", ")
                );
            }
            assert_eq!(parse(&text).is_err(), cyclic, "{text}");
        }
    }

    // [spec:ars:syn:stack.deploy/test]
    #[test]
    fn overlap_deploy_syntax_constraints_and_steady_state_grant() -> Result<()> {
        struct Facts {
            defaults_to_replace: bool,
            valid_overlap_parses: bool,
            job_deploy_refused: bool,
            missing_ready_refused: bool,
            volumes_refused: bool,
            pinned_address_refused: bool,
            pinned_network_address_refused: bool,
            steady_state_grant_accepted: bool,
        }
        fn produce() -> Facts {
            let base = format!("name = \"web\"\n[services.app]\nimage = \"x@{DIGEST}\"\n");
            let default_stack = parse(&base).unwrap();
            let defaults_to_replace =
                default_stack.services["app"].deploy_mode() == DeployMode::Replace;

            let valid_toml = format!(
                "{base}deploy = \"overlap\"\nready = {{ tcp = 8080 }}\nvcpus = 2\nmemory = \"1G\"\n"
            );
            let valid_stack = parse(&valid_toml).unwrap();
            let valid_overlap_parses = valid_stack.services["app"].is_overlap();

            let job_deploy_refused = parse(&format!(
                "name = \"web\"\n[jobs.migrate]\nimage = \"x@{DIGEST}\"\ndeploy = \"overlap\"\n"
            ))
            .is_err();
            let missing_ready_refused = parse(&format!("{base}deploy = \"overlap\"\n")).is_err();
            let volumes_refused = parse(&format!(
                "{base}deploy = \"overlap\"\nready = {{ tcp = 8080 }}\nvolumes = [{{ name = \"d\", guest = \"/data\" }}]\n"
            ))
            .is_err();
            let pinned_address_refused = parse(&format!(
                "{base}deploy = \"overlap\"\nready = {{ tcp = 8080 }}\naddress = \"172.31.0.2\"\n"
            ))
            .is_err();
            let pinned_network_address_refused = parse(&format!(
                "{base}deploy = \"overlap\"\nready = {{ tcp = 8080 }}\nnetworks.net = {{ address = \"10.77.0.2\" }}\n"
            ))
            .is_err();

            let host_cfg = arsonist_config::Config::parse(
                &format!(
                    "[stacks]\nkernel = \"k@{DIGEST}\"\n[stacks.grants.web]\nvcpus = 2\nmemory = \"1G\"\n"
                ),
                Path::new("c.toml"),
                16,
            )
            .unwrap();
            let steady_state_grant_accepted =
                crate::check_grant(&valid_stack, host_cfg.stacks().unwrap()).is_ok();

            Facts {
                defaults_to_replace,
                valid_overlap_parses,
                job_deploy_refused,
                missing_ready_refused,
                volumes_refused,
                pinned_address_refused,
                pinned_network_address_refused,
                steady_state_grant_accepted,
            }
        }
        fn check(
            Facts {
                defaults_to_replace,
                valid_overlap_parses,
                job_deploy_refused,
                missing_ready_refused,
                volumes_refused,
                pinned_address_refused,
                pinned_network_address_refused,
                steady_state_grant_accepted,
            }: Facts,
        ) -> Result<()> {
            anyhow::ensure!(defaults_to_replace);
            anyhow::ensure!(valid_overlap_parses);
            anyhow::ensure!(job_deploy_refused);
            anyhow::ensure!(missing_ready_refused);
            anyhow::ensure!(volumes_refused);
            anyhow::ensure!(pinned_address_refused);
            anyhow::ensure!(pinned_network_address_refused);
            anyhow::ensure!(steady_state_grant_accepted);
            Ok(())
        }
        check(produce())
    }
}
