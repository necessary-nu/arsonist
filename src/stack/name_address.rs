//! Which address of this host's block each balanced name has here. It is
//! this host's alone: its own units open it, its firewall sends each
//! connection on to a member, and no other host ever sees it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::file::Stack;
use super::member_address::{MemberAddresses, check_member_address, member_addresses};
use super::members::Target;
use crate::config::{Config, Named};

/// The address of each balanced name, by network and name.
/// [`super::Assignments`] keeps it beside the members' addresses.
// [spec:ars:req:network.balanced.address]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NameAddresses(BTreeMap<String, BTreeMap<String, Ipv4Addr>>);

impl NameAddresses {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, network: &str, name: &str) -> Option<Ipv4Addr> {
        self.0.get(network)?.get(name).copied()
    }

    pub fn holder(&self, network: &str, address: Ipv4Addr) -> Option<&str> {
        let names = self.0.get(network)?;
        let (name, _) = names.iter().find(|(_, held)| **held == address)?;
        Some(name)
    }

    pub fn on(&self, network: &str) -> impl Iterator<Item = Ipv4Addr> {
        self.0
            .get(network)
            .into_iter()
            .flat_map(|n| n.values().copied())
    }

    /// Gives every balanced name a unit of `registered` links to the highest
    /// address of this host's block that neither a member nor another name
    /// has, unless it has one there already, and takes the address back from
    /// every name the host's configuration lists no members for.
    /// Members take the lowest free address, so the two meet only in a full
    /// block. Returns why each name that got none did not.
    // [spec:ars:req:network.balanced.address]
    pub fn assign(
        &mut self,
        config: &Config,
        registered: &[Stack],
        members: &MemberAddresses,
    ) -> Vec<String> {
        let blocks = config.network_blocks();
        for (network, names) in &mut self.0 {
            names.retain(|name, address| {
                let named = config.networks.get(network).and_then(|n| n.named(name));
                matches!(named, Some(Named::Balanced(_)))
                    && blocks
                        .get(network)
                        .is_some_and(|block| check_member_address(*block, *address).is_ok())
            });
        }
        let mut failures = vec![];
        for (network, name) in linked(config, registered) {
            let Some(block) = blocks.get(&network) else {
                continue;
            };
            if self.get(&network, &name).is_some() {
                continue;
            }
            let taken: BTreeSet<Ipv4Addr> = members
                .network(&network)
                .into_iter()
                .flat_map(|m| m.values().flat_map(|held| held.addresses()))
                .chain(self.on(&network))
                .collect();
            match member_addresses(*block).rev().find(|a| !taken.contains(a)) {
                Some(address) => {
                    let names = self.0.entry(network).or_default();
                    names.insert(name, address);
                }
                None => failures.push(format!(
                    "this host's block {block} of network {network} has no free address left for the name {name}"
                )),
            }
        }
        self.0.retain(|_, names| !names.is_empty());
        failures
    }
}

/// Every balanced name a unit of `stacks` links to, by network and name.
fn linked(config: &Config, stacks: &[Stack]) -> BTreeSet<(String, String)> {
    let mut names = BTreeSet::new();
    for joined in stacks.iter().flat_map(Stack::memberships) {
        for target in joined.membership.links.keys() {
            if let Some(Target::Balanced { name, .. }) = target.on_host(config, joined.network) {
                names.insert((joined.network.to_string(), name.to_string()));
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use anyhow::{Result, ensure};

    use super::*;
    use crate::net::Subnet;
    use crate::stack::Assignments;
    use crate::stack::testing::{DIGEST, network_host};

    const NAMES: &str = "[networks.fdb.names]\n\
        store = [\"store.arson-1\", \"store.arson-2\"]\n\
        spare = [\"store.arson-3\"]\n\
        one = \"store.arson-1\"\n";

    fn stack(name: &str, network: &str) -> Stack {
        let text = format!(
            "name = \"{name}\"\n[services.a]\nimage = \"x@{DIGEST}\"\nnetworks.fdb = {{ {network} }}\n"
        );
        Stack::parse(&text, Path::new("/srv/stack.toml")).expect("a stack file")
    }

    fn client(name: &str, to: &str) -> Stack {
        stack(name, &format!("links = {{ {to} = [\"80/tcp\"] }}"))
    }

    fn addresses(names: &NameAddresses) -> Vec<(String, String)> {
        let names = names.0.values().flatten();
        names.map(|(n, a)| (n.clone(), a.to_string())).collect()
    }

    // [spec:ars:req:network.balanced.address/test]
    #[test]
    fn names_keep_the_top_of_the_block() -> Result<()> {
        struct Given {
            first: Vec<(String, String)>,
            longer_list: Vec<(String, String)>,
            stack_gone: Vec<(String, String)>,
            one_member: Vec<(String, String)>,
            failures: Vec<String>,
        }
        fn give() -> Given {
            let mut names = NameAddresses::default();
            let members = MemberAddresses::default();
            let config = network_host(NAMES);
            let stacks = [client("app", "store"), client("web", "one")];
            let mut failures = names.assign(&config, &stacks, &members);
            let first = addresses(&names);
            let longer = NAMES.replace("\"store.arson-2\"", "\"store.arson-2\", \"x.arson-3\"");
            failures.extend(names.assign(&network_host(&longer), &stacks, &members));
            let longer_list = addresses(&names);
            failures.extend(names.assign(&config, &[], &members));
            let stack_gone = addresses(&names);
            let single = NAMES.replace(
                "[\"store.arson-1\", \"store.arson-2\"]",
                "\"store.arson-1\"",
            );
            failures.extend(names.assign(&network_host(&single), &stacks, &members));
            Given {
                first,
                longer_list,
                stack_gone,
                one_member: addresses(&names),
                failures,
            }
        }
        fn check(
            Given {
                first,
                longer_list,
                stack_gone,
                one_member,
                failures,
            }: Given,
        ) -> Result<()> {
            // Only the balanced name a unit links to has an address.
            let store = [("store".to_string(), "10.77.0.14".to_string())];
            ensure!(first == store, "{first:?}");
            ensure!(longer_list == store, "{longer_list:?}");
            ensure!(stack_gone == store, "kept while listed: {stack_gone:?}");
            ensure!(one_member.is_empty(), "{one_member:?}");
            ensure!(failures.is_empty(), "{failures:?}");
            Ok(())
        }
        check(give())
    }

    // [spec:ars:req:network.balanced.address/test]
    #[test]
    fn members_and_names_never_share_an_address() -> Result<()> {
        struct Shared {
            pinned: String,
            full: Vec<String>,
            member: String,
        }
        fn share() -> Shared {
            let config = network_host(NAMES);
            let subnet = config.stacks().expect("[stacks]").subnet;
            let blocks = config.network_blocks();
            let app = client("app", "store");
            let mut assignments = Assignments::default();
            assignments.register(&app, subnet).expect("a block");
            assignments
                .register_members(&app, &blocks)
                .expect("an address");
            assignments.assign_names(&config, &[app]);
            let pinned = assignments
                .register_members(&stack("pin", "address = \"10.77.0.14\""), &blocks)
                .map_or_else(|e| format!("{e:#}"), |()| "accepted".into());

            // A block with room for the client's own address and one more,
            // which the first of two names takes.
            let narrow = "[networks.tiny]\nsubnet = \"10.80.0.0/24\"\ntransport = \"any\"\n\
                hosts = { arson-1 = \"10.80.0.0/30\" }\n\
                names = { a = [\"x.arson-1\"], b = [\"y.arson-1\"] }\n";
            let config = network_host(narrow);
            let both = Stack::parse(
                &format!(
                    "name = \"both\"\n[services.a]\nimage = \"x@{DIGEST}\"\n\
                     networks.tiny = {{ links = {{ a = [\"1/tcp\"], b = [\"1/tcp\"] }} }}\n"
                ),
                Path::new("/srv/stack.toml"),
            )
            .expect("a stack file");
            let mut assignments = Assignments::default();
            assignments
                .register_members(&both, &config.network_blocks())
                .expect("an address");
            let full = assignments.assign_names(&config, &[both]);
            let held = assignments.members().get("tiny", "a").expect("held");
            Shared {
                pinned,
                full,
                member: held.address.to_string(),
            }
        }
        fn check(
            Shared {
                pinned,
                full,
                member,
            }: Shared,
        ) -> Result<()> {
            ensure!(
                pinned == "services.a.networks.fdb.address: 10.77.0.14 belongs to the name store",
                "{pinned}"
            );
            let block: Subnet = "10.80.0.0/30".parse()?;
            ensure!(
                full == [format!(
                    "this host's block {block} of network tiny has no free address left for the name b"
                )],
                "{full:?}"
            );
            ensure!(member == "10.80.0.1", "{member}");
            Ok(())
        }
        check(share())
    }
}
