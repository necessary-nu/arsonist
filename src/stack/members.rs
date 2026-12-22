//! Units as members of the host's networks: what a stack file declares,
//! the names members go by, and what the host lets a stack join.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::file::{Stack, UnitKind};
use super::port::{PortProto, Protocol};
use crate::config::{Config, MAX_POOL_NAME, Named, NetworkDefinition, valid_pool_name};
use crate::net::Subnet;

/// A member's name on a network, `<member>.<host>`: the member part is
/// unique on its host for that network, and the host part is the host's
/// mesh name, so no host can name another's members.
// [spec:ars:def:network.names]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberName {
    pub member: String,
    pub host: String,
}

// [spec:ars:def:network.names]
impl FromStr for MemberName {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<MemberName> {
        let parts = text.split_once('.');
        match parts {
            Some((member, host)) if valid_pool_name(member) && valid_pool_name(host) => {
                Ok(MemberName {
                    member: member.to_string(),
                    host: host.to_string(),
                })
            }
            _ => bail!(
                "{text:?} is not a member name like fdb.arson-1: a member and a host, each up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            ),
        }
    }
}

impl fmt::Display for MemberName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{}", self.member, self.host)
    }
}

impl Serialize for MemberName {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MemberName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
    }
}

/// A link's target as a stack file writes it: a member name, or a name
/// from the network's `names` table, which has no dot and stands for the
/// member or members the host configuration maps it to.
// [spec:ars:req:network.aliases]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LinkTarget {
    Member(MemberName),
    Name(String),
}

/// What a link's target stands for on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// One member, at its own address.
    // [spec:ars:req:network.aliases]
    Member(&'a MemberName),
    /// A balanced name, at the address this host gives it, for whichever of
    /// `members` is live.
    // [spec:ars:syn:network.balanced]
    Balanced {
        name: &'a str,
        members: &'a [MemberName],
    },
}

impl<'a> Target<'a> {
    pub fn members(&self) -> &'a [MemberName] {
        match self {
            Target::Member(member) => std::slice::from_ref(*member),
            Target::Balanced { members, .. } => members,
        }
    }
}

impl LinkTarget {
    /// What it stands for on `network`; nothing for a name the network's
    /// `names` table does not hold.
    // [spec:ars:req:network.aliases]
    // [spec:ars:syn:network.balanced]
    pub fn on<'a>(&'a self, network: &'a NetworkDefinition) -> Option<Target<'a>> {
        match self {
            LinkTarget::Member(member) => Some(Target::Member(member)),
            LinkTarget::Name(name) => Some(match network.named(name)? {
                Named::Member(member) => Target::Member(member),
                Named::Balanced(members) => Target::Balanced { name, members },
            }),
        }
    }

    /// [`LinkTarget::on`] the host's network `network`.
    // [spec:ars:req:network.aliases]
    pub fn on_host<'a>(&'a self, config: &'a Config, network: &str) -> Option<Target<'a>> {
        self.on(config.networks.get(network)?)
    }
}

// [spec:ars:req:network.aliases]
impl FromStr for LinkTarget {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<LinkTarget> {
        if text.contains('.') {
            return Ok(LinkTarget::Member(text.parse()?));
        }
        if !valid_pool_name(text) {
            bail!(
                "{text:?} is not a member name like fdb.arson-1, nor a name like fdb from the network's names table: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            );
        }
        Ok(LinkTarget::Name(text.to_string()))
    }
}

impl fmt::Display for LinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            LinkTarget::Member(member) => member.fmt(f),
            LinkTarget::Name(name) => f.write_str(name),
        }
    }
}

impl Serialize for LinkTarget {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for LinkTarget {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
    }
}

/// A unit's `networks.<name>` entry in its stack file.
// [spec:ars:def:network.names]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    /// The member part of its name. Unset: the unit's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Pins its address, which must lie in this host's block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    /// The ports it accepts from the network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serve: Vec<PortProto>,
    /// The ports it may open on other members, by member name or a name
    /// from the network's `names` table.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub links: IndexMap<LinkTarget, Vec<PortProto>>,
}

impl Membership {
    pub fn member<'a>(&'a self, unit: &'a str) -> &'a str {
        self.name.as_deref().unwrap_or(unit)
    }

    /// Checks what needs nothing but the stack file.
    // [spec:ars:def:network.names]
    pub(crate) fn validate(&self, network: &str, field: &str) -> Result<()> {
        if !valid_pool_name(network) {
            bail!(
                "{field}: network names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            );
        }
        if let Some(name) = self.name.as_deref().filter(|n| !valid_pool_name(n)) {
            bail!(
                "{field}.name: {name:?} is not a member name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            );
        }
        Ok(())
    }
}

/// One unit's membership of one network.
#[derive(Debug, Clone, Copy)]
pub struct Joined<'a> {
    pub unit: &'a str,
    pub kind: UnitKind,
    pub network: &'a str,
    pub membership: &'a Membership,
}

impl<'a> Joined<'a> {
    pub fn member(&self) -> &'a str {
        self.membership.member(self.unit)
    }

    /// Where the stack file declares it, for errors.
    pub fn field(&self) -> String {
        format!(
            "{}.{}.networks.{}",
            self.kind.table(),
            self.unit,
            self.network
        )
    }
}

impl Stack {
    /// Every network membership of every unit, in [`Stack::units`] order.
    pub fn memberships(&self) -> impl Iterator<Item = Joined<'_>> {
        self.units().flat_map(|(unit, kind, u)| {
            u.networks.iter().map(move |(network, membership)| Joined {
                unit,
                kind,
                network,
                membership,
            })
        })
    }
}

/// Refuses a stack whose units join a network the host has no
/// `[networks.<name>]` for, one that does not list the host itself, or one
/// that `[stacks.grants.<stack>] networks` does not list; that link to a
/// name the network's `names` table does not hold, to a member on a host
/// the network does not list, or to a balanced name by anything but TCP; or
/// that has a unit named as one of the network's names. A link to the
/// member itself passes: the rules give it nothing, and one stack file then
/// serves every host the names list.
// [spec:ars:req:network.grant]
// [spec:ars:req:network.aliases]
// [spec:ars:req:network.self-link]
// [spec:ars:req:network.balanced.link]
pub fn check_network_grant(stack: &Stack, config: &Config) -> Result<()> {
    let Some(first) = stack.memberships().next() else {
        return Ok(());
    };
    let grant = config.stacks()?.grant(&stack.name)?;
    let host = &config
        .mesh
        .as_ref()
        .with_context(|| format!("{}: the host has no [mesh]", first.field()))?
        .name;
    for joined in stack.memberships() {
        let (field, network) = (joined.field(), joined.network);
        let definition = config
            .networks
            .get(network)
            .with_context(|| format!("{field}: the host has no [networks.{network}]"))?;
        if definition.block(host).is_none() {
            bail!("{field}: network {network} does not list this host, {host}");
        }
        if !grant.networks.iter().any(|n| n == network) {
            bail!(
                "{field}: [stacks.grants.{}] networks does not list {network}",
                stack.name
            );
        }
        check_unit_names(stack, network, definition)?;
        for (target, ports) in &joined.membership.links {
            let stands_for = target.on(definition).with_context(|| {
                format!("{field}.links.{target}: [networks.{network}] names has no {target}")
            })?;
            for member in stands_for.members() {
                if definition.block(&member.host).is_none() {
                    bail!(
                        "{field}.links.{target}: network {network} does not list host {}",
                        member.host
                    );
                }
            }
            let balanced = matches!(stands_for, Target::Balanced { .. });
            if let Some(port) = ports.iter().find(|p| balanced && p.proto != Protocol::Tcp) {
                bail!(
                    "{field}.links.{target}: {port}: {target} stands for several members, which only TCP connections can be spread over"
                );
            }
        }
    }
    Ok(())
}

/// Refuses a stack that joins `network` and has a unit named as one of
/// the network's names: the stack's names for its own units come first in
/// its units' `/etc/hosts`, so the network's name would not reach the
/// member it maps to.
// [spec:ars:req:network.aliases]
// [spec:ars:syn:network.balanced]
fn check_unit_names(stack: &Stack, network: &str, definition: &NetworkDefinition) -> Result<()> {
    for (unit, kind, _) in stack.units() {
        if let Some(named) = definition.named(unit) {
            bail!(
                "{}.{unit}: stack {} joins network {network}, whose names table maps {unit} to {named}; rename the unit, or the name on every host of the network",
                kind.table(),
                stack.name
            );
        }
    }
    Ok(())
}

/// Refuses a stack that gives two members of one network on this host the
/// same member part, between its own units or against another registered
/// stack's.
// [spec:ars:def:network.names]
pub fn check_member_names(stack: &Stack, registered: &[Stack]) -> Result<()> {
    let mut holders: BTreeMap<(&str, &str), String> = BTreeMap::new();
    for other in registered.iter().filter(|s| s.name != stack.name) {
        for joined in other.memberships() {
            let holder = format!("{}:{}", other.name, joined.unit);
            holders.insert((joined.network, joined.member()), holder);
        }
    }
    for joined in stack.memberships() {
        let holder = format!("{}:{}", stack.name, joined.unit);
        if let Some(earlier) = holders.insert((joined.network, joined.member()), holder) {
            bail!(
                "{}: member {} of network {} is already {earlier}",
                joined.field(),
                joined.member(),
                joined.network
            );
        }
    }
    Ok(())
}

/// The subnets of the networks the stack's units join, by field, for
/// [`super::host::check_networks_unused`].
pub fn joined_subnets(stack: &Stack, config: &Config) -> Vec<(String, Subnet)> {
    let mut subnets: Vec<(String, Subnet)> = vec![];
    for joined in stack.memberships() {
        let field = format!("networks.{}.subnet", joined.network);
        if let Some(network) = config.networks.get(joined.network)
            && !subnets.iter().any(|(f, _)| *f == field)
        {
            subnets.push((field, network.subnet));
        }
    }
    subnets
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use anyhow::ensure;

    use super::*;
    use crate::stack::testing::{DIGEST, Rng, network_host};

    fn stack(name: &str, units: &str) -> Result<Stack> {
        let text = units.replace("IMAGE", &format!("image = \"x@{DIGEST}\""));
        Stack::parse(
            &format!("name = \"{name}\"\n{text}"),
            Path::new("/srv/stack.toml"),
        )
    }

    fn design() -> (Stack, Stack) {
        let fdb = "[services.fdb]\nIMAGE\nnetworks.fdb = { serve = [\"4500/tcp\"], links = { \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n";
        let cicada = "[services.server]\nIMAGE\nnetworks.fdb = { links = { \"fdb.arson-1\" = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n";
        (stack("fdb", fdb).unwrap(), stack("cicada", cicada).unwrap())
    }

    fn grants(networks: &str) -> String {
        let grant = |s: &str| {
            format!("[stacks.grants.{s}]\nvcpus = 8\nmemory = \"8G\"\nnetworks = {networks}\n")
        };
        format!("{}{}", grant("fdb"), grant("cicada"))
    }

    fn pool_name_oracle(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && !name.starts_with('-')
            && !name.ends_with('-')
            && !name.contains("--")
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    }

    // [spec:ars:def:network.names/test]
    #[test]
    fn member_names_are_a_member_dot_host() {
        let mut rng = Rng::new(53);
        for _ in 0..4000 {
            let text = rng.string(b"az09-.A_", 40);
            let oracle = text
                .split_once('.')
                .is_some_and(|(m, h)| pool_name_oracle(m) && pool_name_oracle(h));
            let parsed = text.parse::<MemberName>();
            assert_eq!(parsed.is_ok(), oracle, "{text:?}");
            if let Ok(name) = parsed {
                assert_eq!(name.to_string(), text);
                assert_eq!(format!("{}.{}", name.member, name.host), text);
            }
        }
        let e = format!("{:#}", "fdb".parse::<MemberName>().unwrap_err());
        assert!(e.contains("like fdb.arson-1"), "{e}");
        let (_, cicada) = design();
        let e = format!(
            "{:#}",
            stack(
                "s",
                "[services.a]\nIMAGE\nnetworks.fdb = { links = { \"fdb.\" = [\"4500/tcp\"] } }"
            )
            .unwrap_err()
        );
        assert!(e.contains("\"fdb.\" is not a member name"), "{e}");
        let json = serde_json::to_string(&cicada).unwrap();
        assert!(json.contains("\"fdb.arson-1\":[\"4500/tcp\"]"), "{json}");
        assert_eq!(serde_json::from_str::<Stack>(&json).unwrap(), cicada);
    }

    /// The design's host with grants for fdb and cicada, and `names` as
    /// network fdb's names table.
    fn named_host(names: &str) -> Config {
        let grants = grants("[\"fdb\", \"spare\"]");
        network_host(&format!("{grants}[networks.fdb.names]\n{names}\n"))
    }

    // [spec:ars:req:network.aliases/test]
    #[test]
    fn link_targets_are_member_names_or_names() {
        let mut rng = Rng::new(71);
        for _ in 0..4000 {
            let text = rng.string(b"az09-.A_", 40);
            let member = text
                .split_once('.')
                .is_some_and(|(m, h)| pool_name_oracle(m) && pool_name_oracle(h));
            let name = !text.contains('.') && pool_name_oracle(&text);
            match text.parse::<LinkTarget>() {
                Ok(target @ LinkTarget::Member(_)) => {
                    assert!(member, "{text:?}");
                    assert_eq!(target.to_string(), text);
                }
                Ok(target @ LinkTarget::Name(_)) => {
                    assert!(name, "{text:?}");
                    assert_eq!(target.to_string(), text);
                }
                Err(_) => assert!(!member && !name, "{text:?}"),
            }
        }
        let e = format!("{:#}", "Fdb".parse::<LinkTarget>().unwrap_err());
        assert!(
            e.contains("nor a name like fdb from the network's names"),
            "{e}"
        );

        let s = stack(
            "s",
            "[services.a]\nIMAGE\nnetworks.fdb = { links = { fdb = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"4500/tcp\"] } }\n",
        )
        .unwrap();
        let links = &s.services["a"].networks["fdb"].links;
        let targets: Vec<&LinkTarget> = links.keys().collect();
        assert_eq!(
            targets,
            [
                &LinkTarget::Name("fdb".into()),
                &LinkTarget::Member("fdb-3.arson-3".parse().unwrap())
            ]
        );
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("{\"fdb\":[\"4500/tcp\"],"), "{json}");
        assert_eq!(serde_json::from_str::<Stack>(&json).unwrap(), s);

        let host = named_host("fdb = \"fdb.arson-1\"");
        let members: Vec<Option<String>> = targets
            .iter()
            .map(|t| t.on_host(&host, "fdb").map(|t| t.members()[0].to_string()))
            .collect();
        assert_eq!(
            members,
            [Some("fdb.arson-1".into()), Some("fdb-3.arson-3".into())]
        );
        assert_eq!(
            targets[0].on_host(&host, "spare"),
            None,
            "names are per network"
        );
        assert_eq!(targets[0].on_host(&host, "nowhere"), None);
        assert_eq!(LinkTarget::Name("db".into()).on_host(&host, "fdb"), None);
    }

    // [spec:ars:req:network.aliases/test]
    #[test]
    fn stack_up_refuses_units_named_as_names() {
        let host = named_host("fdb = \"fdb.arson-1\"\ndb3 = \"fdb-3.arson-3\"");
        let refusal =
            |stack: &Stack| format!("{:#}", check_network_grant(stack, &host).unwrap_err());
        let (fdb, cicada) = design();
        assert_eq!(
            refusal(&fdb),
            "services.fdb: stack fdb joins network fdb, whose names table maps fdb to fdb.arson-1; rename the unit, or the name on every host of the network"
        );
        check_network_grant(&cicada, &host).unwrap();
        // Any unit of a stack that joins the network, whether the unit
        // joins it or not.
        let server = "[services.server]\nIMAGE\nnetworks.fdb = { links = { fdb = [\"4500/tcp\"], db3 = [\"4500/tcp\"] } }\n";
        check_network_grant(&stack("cicada", server).unwrap(), &host).unwrap();
        let job = stack("cicada", &format!("{server}[jobs.db3]\nIMAGE\n")).unwrap();
        assert!(
            refusal(&job).starts_with("jobs.db3: stack cicada joins network fdb, whose names table maps db3 to fdb-3.arson-3;"),
            "{}",
            refusal(&job)
        );
        // A stack that joins only another network may have a unit fdb.
        let spare = stack("fdb", "[services.fdb]\nIMAGE\nnetworks.spare = {}\n").unwrap();
        check_network_grant(&spare, &host).unwrap();
        // FoundationDB under another unit name, as member fdb.arson-1.
        let renamed = stack(
            "fdb",
            "[services.foundationdb]\nIMAGE\nnetworks.fdb = { name = \"fdb\", serve = [\"4500/tcp\"], links = { db3 = [\"4500/tcp\"] } }\n",
        )
        .unwrap();
        check_network_grant(&renamed, &host).unwrap();

        let link = |member: &str, to: &str| {
            let units = format!(
                "[services.a]\nIMAGE\nnetworks.fdb = {{ name = \"{member}\", links = {{ {to} = [\"1/tcp\"] }} }}\n"
            );
            refusal(&stack("fdb", &units).unwrap())
        };
        assert_eq!(
            link("a", "db"),
            "services.a.networks.fdb.links.db: [networks.fdb] names has no db"
        );
    }

    // [spec:ars:req:network.balanced.link/test]
    // [spec:ars:syn:network.balanced/test]
    #[test]
    fn balanced_links_are_tcp_and_name_no_unit() -> Result<()> {
        struct Answers {
            tcp: Vec<String>,
            udp: String,
            unit: String,
        }
        fn ask() -> Answers {
            let ask = || -> Result<Answers> {
                let host = named_host("store = [\"store.arson-1\", \"store.arson-3\"]");
                let refusal = |units: &str| -> Result<String> {
                    match check_network_grant(&stack("cicada", units)?, &host) {
                        Ok(()) => bail!("accepted: {units}"),
                        Err(e) => Ok(format!("{e:#}")),
                    }
                };
                let client = |ports: &str| {
                    format!(
                        "[services.a]\nIMAGE\nnetworks.fdb = {{ links = {{ store = [{ports}] }} }}\n"
                    )
                };
                let tcp = stack("cicada", &client("\"80/tcp\", \"81/tcp\""))?;
                check_network_grant(&tcp, &host)?;
                let target = LinkTarget::Name("store".into());
                let target = target.on_host(&host, "fdb").context("no store")?;
                Ok(Answers {
                    tcp: target.members().iter().map(|m| m.to_string()).collect(),
                    udp: refusal(&client("\"80/tcp\", \"80/udp\""))?,
                    unit: refusal(&(client("\"80/tcp\"") + "[jobs.store]\nIMAGE\n"))?,
                })
            };
            ask().expect("the set-up")
        }
        fn check(Answers { tcp, udp, unit }: Answers) -> Result<()> {
            ensure!(tcp == ["store.arson-1", "store.arson-3"], "{tcp:?}");
            ensure!(
                udp == "services.a.networks.fdb.links.store: 80/udp: store stands for several members, which only TCP connections can be spread over",
                "{udp}"
            );
            ensure!(
                unit.contains("whose names table maps store to store.arson-1, store.arson-3;"),
                "{unit}"
            );
            Ok(())
        }
        check(ask())
    }

    // [spec:ars:def:network.names/test]
    #[test]
    fn the_design_stack_files_join_networks() {
        let (fdb, cicada) = design();
        let m = &fdb.services["fdb"].networks["fdb"];
        assert_eq!(
            (m.name.as_deref(), m.address, m.member("fdb")),
            (None, None, "fdb")
        );
        assert_eq!(m.serve, ["4500/tcp".parse().unwrap()]);
        let target: LinkTarget = "fdb-3.arson-3".parse().unwrap();
        assert_eq!(m.links[&target], ["4500/tcp".parse().unwrap()]);
        let joined: Vec<_> = cicada
            .memberships()
            .map(|j| (j.unit, j.network, j.member()))
            .collect();
        assert_eq!(joined, [("server", "fdb", "server")]);
        assert_eq!(
            cicada.memberships().next().unwrap().field(),
            "services.server.networks.fdb"
        );
        let toml_text = toml::to_string(&fdb).unwrap();
        assert_eq!(toml::from_str::<Stack>(&toml_text).unwrap(), fdb);

        let named = stack(
            "s",
            "[services.a]\nIMAGE\nnetworks.fdb = { name = \"fdb-1\", address = \"10.77.0.9\" }\nnetworks.spare = {}\n[jobs.b]\nIMAGE\nnetworks.fdb = {}\n",
        )
        .unwrap();
        let joined: Vec<_> = named
            .memberships()
            .map(|j| (j.field(), j.member(), j.membership.address))
            .collect();
        assert_eq!(
            joined,
            [
                (
                    "services.a.networks.fdb".into(),
                    "fdb-1",
                    Some(Ipv4Addr::new(10, 77, 0, 9))
                ),
                ("services.a.networks.spare".into(), "a", None),
                ("jobs.b.networks.fdb".into(), "b", None),
            ]
        );
        // Leaving the field out keeps a plain unit's definition hash.
        let plain = stack("p", "[services.a]\nIMAGE\n").unwrap();
        assert!(!serde_json::to_string(&plain).unwrap().contains("networks"));
    }

    // [spec:ars:def:network.names/test]
    #[test]
    fn memberships_a_file_cannot_hold_are_refused() {
        let cases = [
            (
                "networks.Fdb = {}",
                "services.a.networks.Fdb: network names",
            ),
            (
                "networks.fdb = { name = \"Fdb\" }",
                "services.a.networks.fdb.name: \"Fdb\"",
            ),
            ("networks.fdb = { name = \"a.b\" }", "is not a member name"),
            ("networks.fdb = { serve = [\"4500\"] }", "4500"),
            (
                "networks.fdb = { links = { \"x.y\" = [\"0/tcp\"] } }",
                "0/tcp",
            ),
            ("networks.fdb = { address = \"10.77.0\" }", "address"),
            ("networks.fdb = { ports = [] }", "ports"),
            ("networks.fdb = { links = { x.y = [\"1/tcp\"] } }", "links"),
        ];
        for (fields, expected) in cases {
            let e = format!(
                "{:#}",
                stack("s", &format!("[services.a]\nIMAGE\n{fields}\n")).unwrap_err()
            );
            assert!(e.contains(expected), "{expected}: {e}");
        }
    }

    // [spec:ars:req:network.grant/test]
    #[test]
    fn networks_outside_the_grant_are_refused() {
        let host = network_host(&grants("[\"fdb\", \"far\"]"));
        let (fdb, cicada) = design();
        check_network_grant(&fdb, &host).unwrap();
        check_network_grant(&cicada, &host).unwrap();
        let joined = |net: &str| format!("[services.a]\nIMAGE\nnetworks.{net} = {{}}\n");
        let link = |to: &str| {
            format!(
                "[services.a]\nIMAGE\nnetworks.fdb = {{ links = {{ \"{to}\" = [\"1/tcp\"] }} }}\n"
            )
        };
        let cases = [
            (
                joined("nope"),
                "services.a.networks.nope: the host has no [networks.nope]",
            ),
            (
                joined("far"),
                "network far does not list this host, arson-1",
            ),
            (
                joined("spare"),
                "[stacks.grants.fdb] networks does not list spare",
            ),
            (
                link("x.arson-4"),
                "links.x.arson-4: network fdb does not list host arson-4",
            ),
        ];
        for (units, expected) in cases {
            let e = format!(
                "{:#}",
                check_network_grant(&stack("fdb", &units).unwrap(), &host).unwrap_err()
            );
            assert!(e.contains(expected), "{expected}: {e}");
        }
        for ok in [
            link("b.arson-1"),
            link("a.arson-2"),
            link("a-1.arson-3"),
            link("a.arson-1"),
        ] {
            check_network_grant(&stack("fdb", &ok).unwrap(), &host).unwrap();
        }
        let bare = network_host(&grants("[]"));
        assert!(
            format!("{:#}", check_network_grant(&fdb, &bare).unwrap_err())
                .contains("does not list fdb")
        );
        let nobody = stack("nobody", &joined("fdb")).unwrap();
        assert!(
            format!("{:#}", check_network_grant(&nobody, &host).unwrap_err())
                .contains("[stacks.grants.nobody]")
        );
        // A stack that joins no network needs nothing from [mesh] or [networks].
        let plain = stack("nobody", "[services.a]\nIMAGE\n").unwrap();
        check_network_grant(&plain, &host).unwrap();
        assert!(joined_subnets(&plain, &host).is_empty());

        let both = stack("fdb", "[services.a]\nIMAGE\nnetworks.fdb = {}\n[services.b]\nIMAGE\nnetworks.fdb = {}\nnetworks.spare = {}\n").unwrap();
        let subnets: Vec<String> = joined_subnets(&both, &host)
            .iter()
            .map(|(f, s)| format!("{f} {s}"))
            .collect();
        assert_eq!(
            subnets,
            [
                "networks.fdb.subnet 10.77.0.0/24",
                "networks.spare.subnet 10.79.0.0/24"
            ]
        );
    }

    // [spec:ars:def:network.names/test]
    #[test]
    fn member_parts_are_unique_per_host_network() {
        let (fdb, cicada) = design();
        let registered = vec![fdb.clone(), cicada.clone()];
        check_member_names(&fdb, &registered).unwrap();
        check_member_names(&cicada, &registered).unwrap();
        let cases = [
            (
                "[services.fdb]\nIMAGE\nnetworks.fdb = {}\n",
                Some("member fdb of network fdb is already fdb:fdb"),
            ),
            (
                "[services.x]\nIMAGE\nnetworks.fdb = { name = \"server\" }\n",
                Some("is already cicada:server"),
            ),
            ("[services.fdb]\nIMAGE\nnetworks.spare = {}\n", None),
            (
                "[services.x]\nIMAGE\nnetworks.fdb = { name = \"fdb-3\" }\n",
                None,
            ),
            (
                "[services.a]\nIMAGE\nnetworks.spare = {}\n[jobs.b]\nIMAGE\nnetworks.spare = { name = \"a\" }\n",
                Some("jobs.b.networks.spare: member a of network spare is already other:a"),
            ),
        ];
        for (units, expected) in cases {
            let result = check_member_names(&stack("other", units).unwrap(), &registered);
            match expected {
                None => result.unwrap(),
                Some(text) => {
                    let e = format!("{:#}", result.unwrap_err());
                    assert!(e.contains(text), "{text}: {e}");
                }
            }
        }
        // A stack replacing its own registration does not collide with it.
        let mut renamed = fdb.clone();
        renamed.services["fdb"].networks["fdb"].serve.clear();
        check_member_names(&renamed, &registered).unwrap();
    }
}
