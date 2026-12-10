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
use super::port::PortProto;
use crate::config::{Config, MAX_POOL_NAME, valid_pool_name};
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
    /// The ports it may open on other members, by member name.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub links: IndexMap<MemberName, Vec<PortProto>>,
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
/// that `[stacks.grants.<stack>] networks` does not list; or that link to
/// a member on a host the network does not list, or to themselves.
// [spec:ars:req:network.grant]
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
        for target in joined.membership.links.keys() {
            if definition.block(&target.host).is_none() {
                bail!(
                    "{field}.links.{target}: network {network} does not list host {}",
                    target.host
                );
            }
            if target.member == joined.member() && target.host == *host {
                bail!("{field}.links.{target}: a member cannot link to itself");
            }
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
                "[services.a]\nIMAGE\nnetworks.fdb = { links = { \"fdb\" = [\"4500/tcp\"] } }"
            )
            .unwrap_err()
        );
        assert!(e.contains("\"fdb\" is not a member name"), "{e}");
        let json = serde_json::to_string(&cicada).unwrap();
        assert!(json.contains("\"fdb.arson-1\":[\"4500/tcp\"]"), "{json}");
        assert_eq!(serde_json::from_str::<Stack>(&json).unwrap(), cicada);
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
        let target: MemberName = "fdb-3.arson-3".parse().unwrap();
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
            (
                link("a.arson-1"),
                "links.a.arson-1: a member cannot link to itself",
            ),
        ];
        for (units, expected) in cases {
            let e = format!(
                "{:#}",
                check_network_grant(&stack("fdb", &units).unwrap(), &host).unwrap_err()
            );
            assert!(e.contains(expected), "{expected}: {e}");
        }
        for ok in [link("b.arson-1"), link("a.arson-2"), link("a-1.arson-3")] {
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
