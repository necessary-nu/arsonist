//! The host configuration's `[stacks]` table: what the host gives stacks,
//! and what it grants each one.

use std::ops::Range;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use super::images::check_pinned;
use super::port::{HostPort, PublishProto};
use super::server_name::ServerName;
use crate::backend::Backend;
use crate::config::{MAX_POOL_NAME, NetworkDefinition, Size, valid_pool_name};
use crate::net::{self, Subnet};
use crate::sandbox::network::Ipv4Cidr;

/// Long-lived service VMs from stack files.
// [spec:ars:req:stack.host+1]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stacks {
    /// The kernel every unit boots, pinned by digest so that it changes only
    /// with this pin, whatever kernel the slots boot.
    pub kernel: String,
    /// Apart from `network.subnet`, so that the slot side never routes or
    /// filters a unit's address as one of its own.
    #[serde(default = "default_stacks_subnet")]
    pub subnet: Subnet,
    /// The unit in block n runs as uid and gid `uid_base + n`.
    #[serde(default = "default_stacks_uid_base")]
    pub uid_base: u32,
    /// Number of immutable releases retained per stack (default 10).
    // [spec:ars:req:stack.release.history]
    #[serde(default = "default_release_history")]
    pub release_history: usize,
    #[serde(default)]
    pub grants: IndexMap<String, StackGrant>,
}

fn default_release_history() -> usize {
    super::releases::DEFAULT_RELEASE_HISTORY
}

fn default_stacks_subnet() -> Subnet {
    "172.31.0.0/24".parse().expect("a valid subnet")
}

fn default_stacks_uid_base() -> u32 {
    800_000
}

/// What the host lets one stack claim. The stack file comes from the
/// application while `stack up` runs as root, so nothing a stack file asks
/// for is trusted beyond this.
// [spec:ars:req:stack.grants]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackGrant {
    #[serde(default)]
    pub publish: Vec<HostPort>,
    /// Per service, the server names its tls publishes answer to. These
    /// are the deployment's, so they live here rather than in the stack
    /// file.
    // [spec:ars:req:stack.network.tls.names]
    #[serde(default)]
    pub server_names: IndexMap<String, Vec<ServerName>>,
    /// Per host port, written as a string key, the service that takes a
    /// ClientHello naming no server or one no unit answers to.
    // [spec:ars:req:stack.network.tls.names]
    #[serde(default)]
    pub tls_default: IndexMap<String, String>,
    /// Host directories or files its `files` and `env_files` may read from.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub egress: bool,
    /// Private or special-purpose networks, such as tailnet addresses,
    /// that its `egress` units may also open connections to.
    // [spec:ars:req:stack.network.reach]
    #[serde(default)]
    pub reach: Vec<Ipv4Cidr>,
    pub vcpus: u32,
    pub memory: Size,
    /// Unset: no volumes.
    #[serde(default)]
    pub volumes: Option<Size>,
    /// The `[networks.<name>]` its units may join.
    // [spec:ars:req:network.grant]
    #[serde(default)]
    pub networks: Vec<String>,
    /// Permits interactive host-mediated PTY exec into running units of this
    /// stack. Denied by default.
    // [spec:ars:req:stack.exec.grant+1]
    #[serde(default)]
    pub allow_exec: bool,
    /// Declarative `tailscale serve` / `tailscale funnel` routes exposing this
    /// stack's published local ports onto the host's tailnet.
    // [spec:ars:syn:stack.tailscale+1]
    #[serde(default)]
    pub tailscale: Vec<TailscaleExposure>,
}

/// One declarative `tailscale serve` (or opt-in `funnel`) route on a stack grant.
// [spec:ars:syn:stack.tailscale+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleExposure {
    /// Service name within the stack.
    pub unit: String,
    /// Host TCP port published by `unit`.
    pub local_port: u16,
    /// Either a tailnet HTTPS path starting with `/` (e.g. `/app`) or a TCP
    /// listener spec `tcp:<port>`.
    pub route: String,
    /// Whether to expose publicly via `tailscale funnel` (default `false`).
    #[serde(default)]
    pub funnel: bool,
}

impl TailscaleExposure {
    pub fn normalized_route(&self) -> Result<String> {
        let trimmed = self.route.trim();
        if let Some(port_str) = trimmed.strip_prefix("tcp:") {
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid tailscale TCP port in {:?}", self.route))?;
            if port == 0 {
                bail!("tailscale TCP port must be 1..=65535");
            }
            return Ok(format!("tcp:{port}"));
        }
        if !trimmed.starts_with('/') || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            bail!(
                "tailscale route {:?} must be an HTTPS path starting with `/` or `tcp:<port>`",
                self.route
            );
        }
        let cleaned = if trimmed.len() > 1 {
            trimmed.trim_end_matches('/')
        } else {
            trimmed
        };
        Ok(cleaned.to_owned())
    }
}

impl StackGrant {
    /// Refuses a `reach` that no unit may use, or that names a destination
    /// no guest may reach or address space the host gives out itself.
    // [spec:ars:req:stack.network.reach]
    fn check_reach(&self, stack: &str, given_out: &[(String, Ipv4Cidr)]) -> Result<()> {
        let field = format!("stacks.grants.{stack}.reach");
        if !self.reach.is_empty() && !self.egress {
            bail!("{field}: only egress units reach further, and the grant has no egress = true");
        }
        for cidr in &self.reach {
            if let Some(special) = net::special_overlap(cidr) {
                bail!("{field}: {cidr} overlaps {special}, which no guest may reach");
            }
            if let Some((other, subnet)) = given_out.iter().find(|(_, s)| s.overlaps(cidr)) {
                bail!("{field}: {cidr} overlaps {other} {subnet}");
            }
        }
        Ok(())
    }

    /// `tls_default` with its keys read as ports.
    // [spec:ars:req:stack.network.tls.names]
    pub fn tls_defaults(&self) -> Result<Vec<(u16, &str)>> {
        let mut defaults: Vec<(u16, &str)> = vec![];
        for (port, service) in &self.tls_default {
            let parsed = format!("{port}/tls")
                .parse::<HostPort>()
                .with_context(|| format!("{port:?} is not a port"))?;
            if defaults.iter().any(|(p, _)| *p == parsed.port) {
                bail!("port {} is listed twice", parsed.port);
            }
            defaults.push((parsed.port, service.as_str()));
        }
        Ok(defaults)
    }

    /// The server names the grant gives `service`.
    pub fn names_of(&self, service: &str) -> &[ServerName] {
        self.server_names
            .get(service)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

impl Stacks {
    /// The host UIDs units may take: one for each /30 of the subnet.
    pub fn uids(&self) -> Range<u64> {
        let first = u64::from(self.uid_base);
        first..first + u64::from(self.subnet.blocks())
    }

    // [spec:ars:req:stack.grants]
    pub fn grant(&self, stack: &str) -> Result<&StackGrant> {
        self.grants
            .get(stack)
            .with_context(|| format!("the host has no [stacks.grants.{stack}] for stack {stack}"))
    }

    // [spec:ars:req:stack.host+1]
    // [spec:ars:req:stack.grants]
    // [spec:ars:req:stack.images]
    // [spec:ars:req:network.grant]
    pub(crate) fn validate(
        &self,
        backend: Backend,
        network: Subnet,
        slot_uids: Range<u64>,
        networks: &IndexMap<String, NetworkDefinition>,
    ) -> Result<()> {
        if backend.stacks_platform().is_none() {
            bail!(
                "stacks: stacks need a Linux-capable backend (firecracker or crabapple), not {backend:?}"
            );
        }
        check_pinned(&self.kernel).context("stacks.kernel")?;
        if self.subnet.overlaps(&network) {
            bail!(
                "stacks.subnet: {} overlaps network.subnet {network}",
                self.subnet
            );
        }
        let uids = self.uids();
        if uids.end - 1 > u64::from(u32::MAX) {
            bail!(
                "stacks.uid_base: {} leaves no room for the {} units {} holds",
                self.uid_base,
                self.subnet.blocks(),
                self.subnet
            );
        }
        if !slot_uids.is_empty() && uids.start < slot_uids.end && slot_uids.start < uids.end {
            bail!(
                "stacks.uid_base: units take uids {}..={}, which overlaps the slots' and sandbox runs' {}..={}",
                uids.start,
                uids.end - 1,
                slot_uids.start,
                slot_uids.end - 1
            );
        }
        for (name, grant) in &self.grants {
            if !valid_pool_name(name) {
                bail!(
                    "stacks.grants.{name}: stack names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
                );
            }
            if let Some(path) = grant.paths.iter().find(|p| !p.is_absolute()) {
                bail!(
                    "stacks.grants.{name}.paths: {} must be absolute",
                    path.display()
                );
            }
            if let Some(net) = grant.networks.iter().find(|n| !networks.contains_key(*n)) {
                bail!("stacks.grants.{name}.networks: the host has no [networks.{net}]");
            }
            grant.check_reach(name, &self.given_out(network, networks))?;
            for entry in &grant.tailscale {
                if !valid_pool_name(&entry.unit) {
                    bail!(
                        "stacks.grants.{name}.tailscale: invalid unit name {:?}",
                        entry.unit
                    );
                }
                if entry.local_port == 0 {
                    bail!("stacks.grants.{name}.tailscale: local_port must be 1..=65535");
                }
                entry
                    .normalized_route()
                    .with_context(|| format!("stacks.grants.{name}.tailscale"))?;
            }
        }
        if self.release_history == 0 {
            bail!("stacks.release_history: must retain at least 1 release");
        }
        self.validate_server_names()
    }

    /// The address space the host gives out itself, by its field.
    fn given_out(
        &self,
        network: Subnet,
        networks: &IndexMap<String, NetworkDefinition>,
    ) -> Vec<(String, Ipv4Cidr)> {
        [
            ("network.subnet".to_string(), network),
            ("stacks.subnet".to_string(), self.subnet),
        ]
        .into_iter()
        .chain(
            networks
                .iter()
                .map(|(name, net)| (format!("networks.{name}.subnet"), net.subnet)),
        )
        .map(|(field, subnet)| {
            (
                field,
                subnet.to_string().parse().expect("a subnet is a CIDR"),
            )
        })
        .collect()
    }

    /// Each server name belongs to one service on the whole host, and each
    /// host port has at most one default, which its grant lets it publish
    /// as tls; so no two units can claim one name, or one port's strays,
    /// whatever their stack files publish.
    // [spec:ars:req:stack.network.tls.names]
    fn validate_server_names(&self) -> Result<()> {
        let mut owners: IndexMap<&ServerName, String> = IndexMap::new();
        let mut defaults: IndexMap<u16, String> = IndexMap::new();
        for (stack, grant) in &self.grants {
            for (service, names) in &grant.server_names {
                let field = format!("stacks.grants.{stack}.server_names.{service}");
                if !valid_pool_name(service) {
                    bail!("{field}: {service:?} is not a service name");
                }
                for name in names {
                    let owner = format!("{stack}:{service}");
                    if let Some(other) = owners.insert(name, owner) {
                        bail!("{field}: {name} is already the server name of {other}");
                    }
                }
            }
            let field = format!("stacks.grants.{stack}.tls_default");
            for (port, service) in grant.tls_defaults().with_context(|| field.clone())? {
                if !valid_pool_name(service) {
                    bail!("{field}: {service:?} is not a service name");
                }
                let granted = HostPort {
                    port,
                    proto: PublishProto::Tls,
                };
                if !grant.publish.contains(&granted) {
                    bail!("{field}: {granted} is not in the grant's publish");
                }
                if let Some(other) = defaults.insert(port, format!("{stack}:{service}")) {
                    bail!("{field}: {other} is already the default for port {port}");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::Config;
    use anyhow::ensure;

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new("c.toml"), 16)
    }

    #[cfg(unix)]
    const POOLS: &str = r#"
[pools.linux]
image = "ghcr.io/divvun/divvun-actions:ubuntu-latest"
count = 2
memory = "24G"

[pools.linux-large]
image = "ghcr.io/divvun/divvun-actions:ubuntu-latest"
count = 1
memory = "32G"
"#;

    #[cfg(unix)]
    const STACKS: &str = r#"
[stacks]
kernel = "ghcr.io/necessary-nu/arsonist-kernel@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[stacks.grants.cicada]
publish = ["80/tcp", "443/tcp", "8433/tcp", "4433/udp", "4434/udp"]
paths = ["/etc/cicada", "/opt/cicada/bundle"]
egress = true
vcpus = 12
memory = "16G"
volumes = "400G"
"#;

    // [spec:ars:syn:host.config.pool-table+3/test]
    #[test]
    fn a_sandbox_only_host_needs_no_pools() {
        let c = parse("[sandbox]\n").unwrap();
        assert!(c.pools.is_empty() && c.slots.is_empty() && c.sandbox.is_some());
        let err = parse("[runner]\ncommand = [\"x\"]\n").unwrap_err();
        assert!(format!("{err:#}").contains("[sandbox] tables"), "{err:#}");
    }

    // [spec:ars:syn:host.config.pool-table+3/test]
    // [spec:ars:req:stack.host+1/test]
    #[cfg(unix)]
    #[test]
    fn a_host_with_stacks_needs_no_pools() {
        let c = parse(STACKS).unwrap();
        assert!(c.pools.is_empty() && c.slots.is_empty());
        let stacks = c.stacks().unwrap();
        assert_eq!(stacks.subnet.to_string(), "172.31.0.0/24");
        assert_eq!(stacks.uid_base, 800_000);
        assert_eq!(stacks.uids(), 800_000..800_064);
        let grant = stacks.grant("cicada").unwrap();
        assert_eq!(grant.publish.len(), 5);
        assert_eq!(grant.publish[3].to_string(), "4433/udp");
        assert_eq!(grant.paths[1], Path::new("/opt/cicada/bundle"));
        assert!(grant.egress);
        assert_eq!(
            (grant.vcpus, grant.memory, grant.volumes),
            (12, Size(16 << 30), Some(Size(400 << 30)))
        );
        assert!(
            format!("{:#}", stacks.grant("other").unwrap_err()).contains("[stacks.grants.other]")
        );

        let minimal_grant = format!("{STACKS}[stacks.grants.small]\nvcpus = 2\nmemory = \"1G\"\n");
        let small = &parse(&minimal_grant).unwrap().stacks.unwrap().grants["small"];
        assert!(small.publish.is_empty() && small.paths.is_empty() && !small.egress);
        assert_eq!(small.volumes, None);

        assert!(
            format!("{:#}", parse("").unwrap_err())
                .contains("no [pools.<name>], [stacks] or [sandbox] tables")
        );
        assert!(
            format!("{:#}", parse(POOLS).unwrap().stacks().unwrap_err())
                .contains("no [stacks] table")
        );
        let both = parse(&format!("{POOLS}{STACKS}")).unwrap();
        assert_eq!(both.slots.len(), 3);
        assert!(both.stacks.is_some());
    }

    // [spec:ars:req:stack.host+1/test]
    #[test]
    fn stacks_tables_that_cannot_work_are_refused() {
        let kernel = "kernel = \"ghcr.io/a/k@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n";
        let stacks = |extra: &str| format!("[stacks]\n{kernel}{extra}\n");
        let cases = [
            (
                "[stacks]\nkernel = \"ghcr.io/a/k:latest\"\n".to_string(),
                "by digest",
            ),
            (
                "[stacks]\nkernel = \"ghcr.io/a/k@sha256:abc\"\n".to_string(),
                "stacks.kernel",
            ),
            (
                "[stacks]\nsubnet = \"172.31.0.0/24\"\n".to_string(),
                "kernel",
            ),
            (stacks("subnet = \"172.31.0.1/24\""), "not aligned"),
            (stacks("subnet = \"172.31.0.0/31\""), "/8 to /30"),
            (stacks("subnet = \"172.0.0.0/7\""), "/8 to /30"),
            (
                stacks("subnet = \"172.30.5.0/24\""),
                "overlaps network.subnet 172.30.0.0/16",
            ),
            (
                stacks("subnet = \"172.0.0.0/8\""),
                "overlaps network.subnet",
            ),
            (
                stacks("uid_base = 4294967290"),
                "leaves no room for the 64 units",
            ),
            (stacks("colour = \"red\""), "colour"),
            (
                stacks("[stacks.grants.Bad]\nvcpus = 2\nmemory = \"1G\""),
                "stack names",
            ),
            (
                stacks("[stacks.grants.a]\nvcpus = 2\nmemory = \"1G\"\npaths = [\"etc/a\"]"),
                "must be absolute",
            ),
            (stacks("[stacks.grants.a]\nmemory = \"1G\""), "vcpus"),
            (
                stacks(
                    "[stacks.grants.a]\nvcpus = 2\nmemory = \"1G\"\npublish = [\"8080:80/tcp\"]",
                ),
                "8080:80/tcp",
            ),
            (
                stacks("[stacks.grants.a]\nvcpus = 2\nmemory = \"1G\"\nports = []"),
                "ports",
            ),
            (
                format!("backend = \"windows-kvm\"\n{}", stacks("")),
                "need a Linux-capable backend",
            ),
        ];
        for (text, expected) in cases {
            let e = format!("{:#}", parse(&text).unwrap_err());
            assert!(e.contains(expected), "{expected}: {e}");
        }
        assert!(parse(&format!("backend = \"crabapple\"\n{}", stacks(""))).is_ok());
        let elsewhere = format!(
            "[network]\nsubnet = \"10.0.0.0/8\"\n{}",
            stacks("subnet = \"172.30.0.0/16\"")
        );
        assert_eq!(
            parse(&elsewhere).unwrap().stacks.unwrap().uids(),
            800_000..816_384
        );
        assert!(parse(&stacks("uid_base = 4294967232")).is_ok());
    }

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn server_names_belong_to_one_service_per_host() {
        let kernel = "kernel = \"ghcr.io/a/k@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n";
        let grant = |name: &str, extra: &str| {
            format!(
                "[stacks.grants.{name}]\nvcpus = 2\nmemory = \"1G\"\npublish = [\"443/tls\", \"8443/tls\", \"80/tcp\"]\n{extra}\n"
            )
        };
        let host = |grants: &str| parse(&format!("[stacks]\n{kernel}{grants}"));
        let cicada = grant(
            "cicada",
            "server_names = { ui = [\"CI.example.com\"], relay = [\"relay.ci.example.com\", \"*.relay.example.com\"] }\ntls_default = { 443 = \"ui\" }",
        );
        let c = host(&cicada).unwrap();
        let g = &c.stacks.as_ref().unwrap().grants["cicada"];
        let names: Vec<&str> = g.names_of("relay").iter().map(|n| n.as_str()).collect();
        assert_eq!(names, ["relay.ci.example.com", "*.relay.example.com"]);
        assert_eq!(g.names_of("ui")[0].as_str(), "ci.example.com");
        assert!(g.names_of("server").is_empty());
        assert_eq!(g.tls_defaults().unwrap(), [(443, "ui")]);
        let docs = |extra: &str| grant("docs", extra);
        let refused = [
            (
                docs("server_names = { web = [\"ci.example.com\"] }"),
                "ci.example.com is already the server name of cicada:ui",
            ),
            (
                docs("server_names = { web = [\"Relay.CI.example.com\"] }"),
                "already the server name of cicada:relay",
            ),
            (
                docs("server_names = { a = [\"x.example\"], b = [\"x.example\"] }"),
                "docs.server_names.b: x.example is already the server name of docs:a",
            ),
            (
                docs("server_names = { web = [\"x.example\", \"X.example\"] }"),
                "already the server name of docs:web",
            ),
            (
                docs("server_names = { web = [\"bad_name\"] }"),
                "not a server name",
            ),
            (
                docs("server_names = { Web = [\"x.example\"] }"),
                "\"Web\" is not a service name",
            ),
            (
                docs("tls_default = { 443 = \"web\" }"),
                "docs.tls_default: cicada:ui is already the default for port 443",
            ),
            (
                docs("tls_default = { 8443 = \"web\", \"08443\" = \"api\" }"),
                "port 8443 is listed twice",
            ),
            (
                docs("tls_default = { 80 = \"web\" }"),
                "80/tls is not in the grant's publish",
            ),
            (
                docs("tls_default = { http = \"web\" }"),
                "\"http\" is not a port",
            ),
            (
                docs("tls_default = { 8443 = \"Web\" }"),
                "is not a service name",
            ),
            (docs("server_names = [\"x.example\"]"), "server_names"),
        ];
        for (docs, expected) in refused {
            let e = format!("{:#}", host(&format!("{cicada}{docs}")).unwrap_err());
            assert!(e.contains(expected), "{expected}: {e}");
        }
        let fine = docs(
            "server_names = { web = [\"docs.example.org\"] }\ntls_default = { 8443 = \"web\" }",
        );
        assert!(host(&format!("{cicada}{fine}")).is_ok());
    }

    // [spec:ars:req:stack.host+1/test]
    #[test]
    fn stack_uids_never_overlap_slot_and_sandbox_uids() {
        let mut rng = crate::stack::testing::Rng::new(13);
        for _ in 0..500 {
            let slot_base = rng.below(2_000_000) as u32;
            let pools = rng.below(3);
            let sandbox = rng.below(3);
            let stack_base = rng.below(2_000_000) as u32;
            let prefix = 22 + rng.below(9);
            let mut text = format!(
                "uid_base = {slot_base}\n[network]\nsubnet = \"10.0.0.0/16\"\n[stacks]\nkernel = \"k@sha256:{}\"\nsubnet = \"172.31.0.0/{prefix}\"\nuid_base = {stack_base}\n",
                "0".repeat(64)
            );
            let mut slots = 0u64;
            for p in 0..pools {
                let count = rng.below(40);
                slots += count;
                text += &format!("[pools.p{p}]\nimage = \"x\"\ncount = {count}\nmemory = \"1G\"\n");
            }
            if sandbox > 0 {
                slots += sandbox;
                text += &format!("[sandbox]\nmax_concurrent = {sandbox}\n");
            }
            let units = 1u64 << (30 - prefix);
            let (s0, s1) = (u64::from(slot_base), u64::from(slot_base) + slots);
            let (u0, u1) = (u64::from(stack_base), u64::from(stack_base) + units);
            let overlap = (s0..s1).any(|uid| (u0..u1).contains(&uid));
            let result = parse(&text);
            assert_eq!(result.is_err(), overlap, "{text}: {result:?}");
            if let Err(e) = result {
                assert!(format!("{e:#}").contains("overlaps the slots"), "{e:#}");
            }
        }
    }

    // [spec:ars:req:stack.network.reach/test]
    #[test]
    fn reach_needs_egress_and_avoids_host_address_space() -> Result<()> {
        struct Reach {
            granted: Vec<String>,
            refused: Vec<(String, String)>,
        }
        fn grant(fields: &str) -> Result<Config> {
            parse(&format!(
                r#"[mesh]
name = "arson-1"
[mesh.hosts]
arson-2 = "{}"
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = {{ arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28" }}
[stacks]
kernel = "ghcr.io/a/k@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
[stacks.grants.a]
vcpus = 2
memory = "1G"
{fields}
"#,
                "b2".repeat(32)
            ))
        }
        fn reach() -> Reach {
            let tailnet =
                "egress = true\nreach = [\"100.88.89.55\", \"100.64.0.0/10\", \"192.168.1.0/24\"]";
            let config = grant(tailnet).expect("a grant that reaches a tailnet and a LAN");
            let stacks = config.stacks.expect("a [stacks] table");
            let granted = stacks.grants["a"]
                .reach
                .iter()
                .map(ToString::to_string)
                .collect();
            let reach = "stacks.grants.a.reach";
            let refusals = [
                (
                    "reach = [\"100.88.89.55\"]",
                    format!("{reach}: only egress units reach further"),
                ),
                (
                    "egress = true\nreach = [\"127.0.0.1\"]",
                    format!("{reach}: 127.0.0.1/32 overlaps 127.0.0.0/8"),
                ),
                (
                    "egress = true\nreach = [\"0.0.0.0/0\"]",
                    format!("{reach}: 0.0.0.0/0 overlaps 0.0.0.0/8"),
                ),
                (
                    "egress = true\nreach = [\"169.254.0.0/16\"]",
                    format!("{reach}: 169.254.0.0/16 overlaps 169.254.0.0/16"),
                ),
                (
                    "egress = true\nreach = [\"224.0.0.251\"]",
                    format!("{reach}: 224.0.0.251/32 overlaps 224.0.0.0/4"),
                ),
                (
                    "egress = true\nreach = [\"255.255.255.255\"]",
                    format!("{reach}: 255.255.255.255/32 overlaps 240.0.0.0/4"),
                ),
                (
                    "egress = true\nreach = [\"172.30.0.0/15\"]",
                    format!("{reach}: 172.30.0.0/15 overlaps network.subnet 172.30.0.0/16"),
                ),
                (
                    "egress = true\nreach = [\"172.31.0.128/25\"]",
                    format!("{reach}: 172.31.0.128/25 overlaps stacks.subnet 172.31.0.0/24"),
                ),
                (
                    "egress = true\nreach = [\"10.0.0.0/8\"]",
                    format!("{reach}: 10.0.0.0/8 overlaps networks.fdb.subnet 10.77.0.0/24"),
                ),
                (
                    "egress = true\nreach = [\"100.64.0.0/33\"]",
                    "CIDR prefix must be 0..=32 in \"100.64.0.0/33\"".to_string(),
                ),
            ];
            let refused = refusals
                .into_iter()
                .map(|(fields, expected)| {
                    let refusal = grant(fields).err().map(|e| format!("{e:#}"));
                    (
                        expected,
                        refusal.unwrap_or_else(|| format!("{fields} was accepted")),
                    )
                })
                .collect();
            Reach { granted, refused }
        }
        fn check(Reach { granted, refused }: Reach) -> Result<()> {
            ensure!(
                granted == ["100.88.89.55/32", "100.64.0.0/10", "192.168.1.0/24"],
                "{granted:?}"
            );
            for (expected, refusal) in refused {
                ensure!(refusal.contains(&expected), "{expected}: {refusal}");
            }
            Ok(())
        }
        check(reach())
    }
}
