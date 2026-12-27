//! Which address of this host's block each of its network members holds.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::address::Slot;
use super::file::Stack;
use super::members::Joined;
use super::name_address::NameAddresses;
use crate::net::Subnet;

/// The first and last addresses of `block`, which no member holds, so
/// that a block reads as a subnet and neither the network's own first nor
/// its last address is ever a member's.
fn bounds(block: Subnet) -> (u32, u32) {
    let first = u32::from(block.base());
    (first, first + ((1u32 << (32 - block.prefix())) - 1))
}

/// The addresses a member may hold in `block`, lowest first.
// [spec:ars:req:network.addressing]
pub fn member_addresses(block: Subnet) -> impl DoubleEndedIterator<Item = Ipv4Addr> {
    let (first, last) = bounds(block);
    (first + 1..last).map(Ipv4Addr::from)
}

// [spec:ars:req:network.addressing]
pub fn check_member_address(block: Subnet, address: Ipv4Addr) -> Result<()> {
    if !block.contains(address) {
        bail!("{address} is not in this host's block {block}");
    }
    let (first, last) = bounds(block);
    if u32::from(address) == first || u32::from(address) == last {
        bail!("{address} is the first or last address of the block {block}, which no member holds");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldAddress {
    pub address: Ipv4Addr,
    /// Alternate member address for slot `b` of an `overlap` service.
    // [spec:ars:req:stack.deploy.slots]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby: Option<Ipv4Addr>,
    pub stack: String,
    pub unit: String,
}

impl HeldAddress {
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        std::iter::once(self.address).chain(self.standby)
    }

    // [spec:ars:req:stack.deploy.slots]
    pub fn address_for(&self, slot: Option<Slot>) -> Ipv4Addr {
        match slot {
            Some(Slot::B) => self.standby.unwrap_or(self.address),
            None | Some(Slot::A) => self.address,
        }
    }
}

/// The address each member of each network holds on this host, by network
/// and member part. [`super::Assignments`] keeps it beside the units'
/// blocks, so it is saved, restored and released with them.
// [spec:ars:req:network.addressing]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MemberAddresses(BTreeMap<String, BTreeMap<String, HeldAddress>>);

impl MemberAddresses {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, network: &str, member: &str) -> Option<&HeldAddress> {
        self.0.get(network)?.get(member)
    }

    /// This host's members of `network`, by member part.
    pub fn network(&self, network: &str) -> Option<&BTreeMap<String, HeldAddress>> {
        self.0.get(network)
    }

    fn holder(&self, network: &str, address: Ipv4Addr) -> Option<&HeldAddress> {
        self.0
            .get(network)?
            .values()
            .find(|h| h.address == address || h.standby == Some(address))
    }

    fn place(
        &mut self,
        joined: &Joined,
        stack: &str,
        address: Ipv4Addr,
        standby: Option<Ipv4Addr>,
    ) -> Result<()> {
        let members = self.0.entry(joined.network.to_string()).or_default();
        if let Some(held) = members.get(joined.member()) {
            bail!(
                "{}: member {} of network {} is already {}:{}",
                joined.field(),
                joined.member(),
                joined.network,
                held.stack,
                held.unit
            );
        }
        let held = HeldAddress {
            address,
            standby,
            stack: stack.to_string(),
            unit: joined.unit.to_string(),
        };
        members.insert(joined.member().to_string(), held);
        Ok(())
    }

    /// Frees every address the stack's members hold; false if they held
    /// none.
    // [spec:ars:req:network.addressing]
    pub fn release(&mut self, stack: &str) -> bool {
        let mut released = false;
        for members in self.0.values_mut() {
            let before = members.len();
            members.retain(|_, held| held.stack != stack);
            released |= members.len() != before;
        }
        self.0.retain(|_, members| !members.is_empty());
        released
    }

    /// Gives each of the stack's members the address its `address` pins,
    /// else the one it already holds, else the lowest free one in this
    /// host's block of its network, from `blocks`; and frees the addresses
    /// of members the stack does not declare. No member gets an address a
    /// balanced name has in `names`. On failure, nothing changes.
    // [spec:ars:req:network.addressing]
    // [spec:ars:req:network.balanced.address]
    pub fn register(
        &mut self,
        stack: &Stack,
        blocks: &BTreeMap<String, Subnet>,
        names: &NameAddresses,
    ) -> Result<()> {
        let mut next = self.clone();
        next.release(&stack.name);
        let mut wanted = vec![];
        for joined in stack.memberships() {
            let block = *blocks.get(joined.network).with_context(|| {
                format!(
                    "{}: this host has no block in network {}",
                    joined.field(),
                    joined.network
                )
            })?;
            if let Some(pin) = joined.membership.address {
                check_member_address(block, pin)
                    .with_context(|| format!("{}.address", joined.field()))?;
            }
            wanted.push((joined, block, false));
        }
        // Members staying where they are go first, so that a pinned
        // address cannot quietly take one a member of this stack holds.
        for (joined, block, placed) in &mut wanted {
            let held = self.get(joined.network, joined.member());
            let Some(held) = held.filter(|h| h.stack == stack.name) else {
                continue;
            };
            let stays = joined
                .membership
                .address
                .is_none_or(|pin| pin == held.address);
            if stays
                && check_member_address(*block, held.address).is_ok()
                && next.holder(joined.network, held.address).is_none()
            {
                let is_overlap = stack.unit(joined.unit).is_some_and(|(_, u)| u.is_overlap());
                let standby = if is_overlap {
                    held.standby.filter(|s| {
                        *s != held.address
                            && check_member_address(*block, *s).is_ok()
                            && next.holder(joined.network, *s).is_none()
                            && names.holder(joined.network, *s).is_none()
                    })
                } else {
                    None
                };
                next.place(joined, &stack.name, held.address, standby)?;
                *placed = true;
            }
        }
        for (joined, _, placed) in &mut wanted {
            let Some(pin) = joined.membership.address.filter(|_| !*placed) else {
                continue;
            };
            if let Some(holder) = next.holder(joined.network, pin) {
                bail!(
                    "{}.address: {pin} belongs to {}:{}",
                    joined.field(),
                    holder.stack,
                    holder.unit
                );
            }
            if let Some(name) = names.holder(joined.network, pin) {
                bail!(
                    "{}.address: {pin} belongs to the name {name}",
                    joined.field()
                );
            }
            next.place(joined, &stack.name, pin, None)?;
            *placed = true;
        }
        for (joined, block, _) in wanted.iter().filter(|(_, _, placed)| !placed) {
            let taken: BTreeSet<Ipv4Addr> = next
                .network(joined.network)
                .into_iter()
                .flat_map(|m| m.values().flat_map(HeldAddress::addresses))
                .chain(names.on(joined.network))
                .collect();
            let address = member_addresses(*block)
                .find(|a| !taken.contains(a))
                .with_context(|| {
                    format!(
                        "{}: this host's block {block} of network {} has no free address left",
                        joined.field(),
                        joined.network
                    )
                })?;
            next.place(joined, &stack.name, address, None)?;
        }
        // [spec:ars:req:stack.deploy.slots]
        for (joined, block, _) in &wanted {
            let is_overlap = stack.unit(joined.unit).is_some_and(|(_, u)| u.is_overlap());
            if !is_overlap {
                continue;
            }
            let has_standby = next
                .get(joined.network, joined.member())
                .is_some_and(|h| h.standby.is_some());
            if has_standby {
                continue;
            }
            let taken: BTreeSet<Ipv4Addr> = next
                .network(joined.network)
                .into_iter()
                .flat_map(|m| m.values().flat_map(HeldAddress::addresses))
                .chain(names.on(joined.network))
                .collect();
            let standby = member_addresses(*block)
                .find(|a| !taken.contains(a))
                .with_context(|| {
                    format!(
                        "{}: this host's block {block} of network {} has no free standby address left for overlap service",
                        joined.field(),
                        joined.network
                    )
                })?;
            if let Some(held) = next
                .0
                .get_mut(joined.network)
                .and_then(|m| m.get_mut(joined.member()))
            {
                held.standby = Some(standby);
            }
        }
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::testing::{DIGEST, Rng};

    /// A network, a member name if it sets one, and the last octet it pins.
    type Join<'a> = (&'a str, Option<&'a str>, Option<u8>);

    /// fdb: 10.77.0.0/29, so .1 through .6; spare: 10.79.0.16/28.
    fn blocks() -> BTreeMap<String, Subnet> {
        [("fdb", "10.77.0.0/29"), ("spare", "10.79.0.16/28")]
            .into_iter()
            .map(|(n, b)| (n.to_string(), b.parse().unwrap()))
            .collect()
    }

    fn stack(name: &str, units: &[(&str, &[Join])]) -> Stack {
        let mut text = format!("name = \"{name}\"\n");
        for (i, (unit, networks)) in units.iter().enumerate() {
            let table = if i % 2 == 0 { "services" } else { "jobs" };
            text += &format!("[{table}.{unit}]\nimage = \"x@{DIGEST}\"\n");
            for (network, member, octet) in *networks {
                let prefix = if *network == "fdb" {
                    "10.77.0"
                } else {
                    "10.79.0"
                };
                let mut fields = vec![];
                if let Some(m) = member {
                    fields.push(format!("name = \"{m}\""));
                }
                if let Some(o) = octet {
                    fields.push(format!("address = \"{prefix}.{o}\""));
                }
                text += &format!("networks.{network} = {{ {} }}\n", fields.join(", "));
            }
        }
        Stack::parse(&text, Path::new("/srv/stack.toml")).unwrap()
    }

    fn held(a: &MemberAddresses, network: &str) -> Vec<(String, String)> {
        a.network(network)
            .map(|m| {
                m.iter()
                    .map(|(member, h)| {
                        (
                            member.clone(),
                            format!("{} {}:{}", h.address, h.stack, h.unit),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(m, h)| (m.to_string(), h.to_string()))
            .collect()
    }

    // [spec:ars:req:network.addressing/test]
    #[test]
    fn members_skip_the_blocks_first_and_last() {
        let mut rng = Rng::new(59);
        for _ in 0..300 {
            let prefix = 18 + rng.below(13) as u32;
            let size = 1u64 << (32 - prefix);
            let base = (rng.next() as u32) & (u32::MAX << (32 - prefix));
            let block: Subnet = format!("{}/{prefix}", Ipv4Addr::from(base))
                .parse()
                .unwrap();
            let mut all = member_addresses(block);
            assert_eq!(all.next(), Some(Ipv4Addr::from(base + 1)));
            assert_eq!(
                all.last(),
                Some(Ipv4Addr::from((u64::from(base) + size - 2) as u32))
            );
            assert_eq!(member_addresses(block).count() as u64, size - 2);
            for _ in 0..20 {
                let offset = rng.below(size + 8) as u32;
                let address = Ipv4Addr::from(base.wrapping_add(offset));
                let usable = offset > 0 && u64::from(offset) < size - 1;
                assert_eq!(
                    check_member_address(block, address).is_ok(),
                    usable,
                    "{block} {address}"
                );
            }
        }
        let top: Subnet = "255.0.0.0/8".parse().unwrap();
        assert!(check_member_address(top, Ipv4Addr::new(255, 255, 255, 254)).is_ok());
        assert!(check_member_address(top, Ipv4Addr::BROADCAST).is_err());
        let block: Subnet = "10.77.0.0/28".parse().unwrap();
        let e = format!(
            "{:#}",
            check_member_address(block, Ipv4Addr::new(10, 77, 0, 15)).unwrap_err()
        );
        assert!(
            e.contains("first or last address of the block 10.77.0.0/28"),
            "{e}"
        );
        let e = format!(
            "{:#}",
            check_member_address(block, Ipv4Addr::new(10, 77, 0, 16)).unwrap_err()
        );
        assert!(e.contains("not in this host's block 10.77.0.0/28"), "{e}");
    }

    // [spec:ars:req:network.addressing/test]
    #[test]
    fn members_keep_addresses_until_they_leave() {
        let (mut a, b) = (MemberAddresses::default(), blocks());
        a.register(
            &stack(
                "one",
                &[
                    ("x", &[("fdb", None, None)]),
                    ("y", &[("fdb", None, None), ("spare", None, None)]),
                ],
            ),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        a.register(
            &stack("two", &[("p", &[("fdb", None, None)])]),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            held(&a, "fdb"),
            pairs(&[
                ("p", "10.77.0.3 two:p"),
                ("x", "10.77.0.1 one:x"),
                ("y", "10.77.0.2 one:y")
            ])
        );
        assert_eq!(held(&a, "spare"), pairs(&[("y", "10.79.0.17 one:y")]));

        // A unit added before the others, one removed, one renamed whose
        // member keeps its name, and one whose member is renamed.
        a.register(
            &stack(
                "one",
                &[
                    ("new", &[("fdb", None, None)]),
                    ("z", &[("fdb", Some("y"), None), ("spare", Some("w"), None)]),
                ],
            ),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            held(&a, "fdb"),
            pairs(&[
                ("new", "10.77.0.1 one:new"),
                ("p", "10.77.0.3 two:p"),
                ("y", "10.77.0.2 one:z")
            ])
        );
        assert_eq!(held(&a, "spare"), pairs(&[("w", "10.79.0.17 one:z")]));

        // A pin moves a member; dropping the pin keeps the address.
        a.register(
            &stack("one", &[("z", &[("fdb", Some("y"), Some(6))])]),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            a.get("fdb", "y").unwrap().address,
            Ipv4Addr::new(10, 77, 0, 6)
        );
        a.register(
            &stack("one", &[("z", &[("fdb", Some("y"), None)])]),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            a.get("fdb", "y").unwrap().address,
            Ipv4Addr::new(10, 77, 0, 6)
        );
        assert!(
            a.network("spare").is_none(),
            "released with the last member"
        );

        assert!(a.release("one"));
        assert!(!a.release("one"));
        assert_eq!(held(&a, "fdb"), pairs(&[("p", "10.77.0.3 two:p")]));
        a.register(
            &stack("three", &[("q", &[("fdb", None, None)])]),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            a.get("fdb", "q").unwrap().address,
            Ipv4Addr::new(10, 77, 0, 1)
        );

        // A block that moves takes its members' addresses with it.
        let moved = [("fdb".to_string(), "10.77.0.8/29".parse().unwrap())]
            .into_iter()
            .collect();
        a.register(
            &stack("two", &[("p", &[("fdb", None, None)])]),
            &moved,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            a.get("fdb", "p").unwrap().address,
            Ipv4Addr::new(10, 77, 0, 9)
        );
    }

    // [spec:ars:req:network.addressing/test]
    #[test]
    fn taken_or_outside_addresses_change_nothing() {
        let (mut a, b) = (MemberAddresses::default(), blocks());
        a.register(
            &stack(
                "one",
                &[
                    ("x", &[("fdb", None, None)]),
                    ("y", &[("fdb", None, Some(4))]),
                ],
            ),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        let before = a.clone();
        let cases = [
            (
                stack("two", &[("p", &[("fdb", None, Some(1))])]),
                "services.p.networks.fdb.address: 10.77.0.1 belongs to one:x",
            ),
            (
                stack(
                    "two",
                    &[
                        ("p", &[("fdb", None, None)]),
                        ("q", &[("fdb", None, Some(4))]),
                    ],
                ),
                "belongs to one:y",
            ),
            (
                stack(
                    "one",
                    &[
                        ("x", &[("fdb", None, None)]),
                        ("y", &[("fdb", None, Some(4))]),
                        ("z", &[("fdb", None, Some(1))]),
                    ],
                ),
                "belongs to one:x",
            ),
            (
                stack("two", &[("p", &[("fdb", None, Some(7))])]),
                "first or last address",
            ),
            (
                stack("two", &[("p", &[("fdb", None, Some(0))])]),
                "first or last address",
            ),
            (
                stack("two", &[("p", &[("fdb", None, Some(9))])]),
                "10.77.0.9 is not in this host's block 10.77.0.0/29",
            ),
            (
                stack("two", &[("x", &[("fdb", None, None)])]),
                "member x of network fdb is already one:x",
            ),
            (
                stack(
                    "two",
                    &[
                        ("p", &[("fdb", None, None)]),
                        ("q", &[("fdb", Some("p"), None)]),
                    ],
                ),
                "jobs.q.networks.fdb: member p of network fdb is already two:p",
            ),
        ];
        for (s, expected) in cases {
            let e = format!(
                "{:#}",
                a.register(&s, &b, &NameAddresses::default()).unwrap_err()
            );
            assert!(e.contains(expected), "{expected}: {e}");
            assert_eq!(a, before);
        }
        let far = stack("two", &[("p", &[("fdb", None, None)])]);
        let e = format!(
            "{:#}",
            a.register(&far, &BTreeMap::new(), &NameAddresses::default())
                .unwrap_err()
        );
        assert!(
            e.contains("services.p.networks.fdb: this host has no block in network fdb"),
            "{e}"
        );
        assert_eq!(a, before);

        // A member that gives its address up lets another take it at once.
        a.register(
            &stack(
                "one",
                &[
                    ("x", &[("fdb", None, Some(4))]),
                    ("y", &[("fdb", None, Some(1))]),
                ],
            ),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            held(&a, "fdb"),
            pairs(&[("x", "10.77.0.4 one:x"), ("y", "10.77.0.1 one:y")])
        );

        // A full block refuses new members until one leaves.
        let six: Vec<String> = (0..6).map(|i| format!("u{i}")).collect();
        let units: Vec<(&str, &[Join])> = six
            .iter()
            .map(|u| (u.as_str(), &[("fdb", None, None)][..]))
            .collect();
        let mut full = MemberAddresses::default();
        full.register(&stack("one", &units), &b, &NameAddresses::default())
            .unwrap();
        let before = full.clone();
        let e = format!(
            "{:#}",
            full.register(
                &stack("two", &[("p", &[("fdb", None, None)])]),
                &b,
                &NameAddresses::default()
            )
            .unwrap_err()
        );
        assert!(
            e.contains("block 10.77.0.0/29 of network fdb has no free address left"),
            "{e}"
        );
        assert_eq!(full, before);
        full.register(&stack("one", &units[1..]), &b, &NameAddresses::default())
            .unwrap();
        full.register(
            &stack("two", &[("p", &[("fdb", None, None)])]),
            &b,
            &NameAddresses::default(),
        )
        .unwrap();
        assert_eq!(
            full.get("fdb", "p").unwrap().address,
            Ipv4Addr::new(10, 77, 0, 1)
        );
    }

    // [spec:ars:req:network.addressing/test]
    #[test]
    fn random_member_registrations_keep_every_invariant() {
        let b = blocks();
        let names = ["a", "b", "c", "d", "e"];
        let mut rng = Rng::new(61);
        let mut a = MemberAddresses::default();
        for _ in 0..3000 {
            let stack_name = ["s1", "s2", "s3"][rng.below(3) as usize];
            if rng.chance(10) {
                a.release(stack_name);
                continue;
            }
            let mut units: Vec<(&str, Vec<Join>)> = vec![];
            for name in names {
                if !rng.chance(40) {
                    continue;
                }
                let mut networks = vec![];
                for network in ["fdb", "spare"] {
                    if rng.chance(60) {
                        let member = rng.chance(20).then(|| names[rng.below(5) as usize]);
                        let pin = rng.chance(15).then(|| {
                            1 + rng.below(6) as u8 + if network == "spare" { 16 } else { 0 }
                        });
                        networks.push((network, member, pin));
                    }
                }
                units.push((name, networks));
            }
            if units.is_empty() {
                continue;
            }
            let units: Vec<(&str, &[Join])> =
                units.iter().map(|(u, n)| (*u, n.as_slice())).collect();
            let s = stack(stack_name, &units);
            let before = a.clone();
            if a.register(&s, &b, &NameAddresses::default()).is_err() {
                assert_eq!(a, before);
                continue;
            }
            for joined in s.memberships() {
                let held = a.get(joined.network, joined.member()).unwrap();
                assert_eq!(
                    (held.stack.as_str(), held.unit.as_str()),
                    (stack_name, joined.unit)
                );
                let block = b[joined.network];
                assert!(check_member_address(block, held.address).is_ok());
                match (
                    joined.membership.address,
                    before.get(joined.network, joined.member()),
                ) {
                    (Some(pin), _) => assert_eq!(held.address, pin),
                    (None, Some(old)) if old.stack == stack_name => {
                        assert_eq!(held.address, old.address)
                    }
                    (None, _) => {
                        let taken: BTreeSet<Ipv4Addr> = a
                            .network(joined.network)
                            .unwrap()
                            .values()
                            .map(|h| h.address)
                            .collect();
                        assert!(
                            member_addresses(block)
                                .take_while(|x| *x != held.address)
                                .all(|x| taken.contains(&x))
                        );
                    }
                }
            }
            for (network, members) in &a.0 {
                let addresses: BTreeSet<Ipv4Addr> = members.values().map(|h| h.address).collect();
                assert_eq!(
                    addresses.len(),
                    members.len(),
                    "{network}: an address held twice"
                );
                let mine = members.values().filter(|h| h.stack == stack_name).count();
                let declared = s.memberships().filter(|j| j.network == network).count();
                assert_eq!(mine, declared, "{network}: freed what {stack_name} dropped");
            }
            for (network, members) in &before.0 {
                for (member, h) in members.iter().filter(|(_, h)| h.stack != stack_name) {
                    assert_eq!(
                        a.get(network, member),
                        Some(h),
                        "another stack's member moved"
                    );
                }
            }
        }
    }

    // [spec:ars:req:network.addressing/test]
    #[cfg(unix)]
    #[test]
    fn member_addresses_persist_beside_unit_blocks() {
        use std::os::unix::fs::PermissionsExt;

        use crate::stack::{Assignments, StacksLock, testing::temp_dir};

        let state = temp_dir("member-addresses");
        let lock = StacksLock::acquire(&state).unwrap();
        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let s = stack(
            "one",
            &[
                ("x", &[("fdb", None, None)]),
                ("y", &[("spare", Some("z"), None)]),
            ],
        );
        let mut a = Assignments::default();
        a.register(&s, subnet).unwrap();
        a.save(&lock).unwrap();
        let file = lock.dir().join("addresses.json");
        let before_networks = std::fs::read_to_string(&file).unwrap();
        assert!(!before_networks.contains("members"), "{before_networks}");
        assert_eq!(Assignments::load(&lock).unwrap(), a);

        a.register_members(&s, &blocks()).unwrap();
        a.save(&lock).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = Assignments::load(&lock).unwrap();
        assert_eq!(loaded, a);
        assert_eq!(
            loaded.members().get("spare", "z").unwrap().address,
            Ipv4Addr::new(10, 79, 0, 17)
        );
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(json["members"]["fdb"]["x"]["address"], "10.77.0.1");

        // Releasing the stack frees its members' addresses with its blocks.
        let mut released = loaded.clone();
        assert!(released.release("one"));
        assert!(released.members().is_empty() && released.stack("one").is_none());
        let mut only_members = loaded;
        only_members.release("nobody");
        let mut members_alone = Assignments::default();
        members_alone.register_members(&s, &blocks()).unwrap();
        assert!(members_alone.release("one"));
        drop(lock);
        std::fs::remove_dir_all(&state).unwrap();
    }
}
