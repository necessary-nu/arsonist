//! Which /30 of `stacks.subnet` each unit occupies, and so its tap and UID.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::StacksLock;
use super::file::Stack;
use super::member_address::MemberAddresses;
use super::name_address::NameAddresses;
use crate::config::Config;
use crate::config::Stacks;
use crate::net::{SlotAddress, Subnet};

/// Every unit's tap is this plus its block; the stack firewall matches on it.
pub use arsonist_base::net::STACK_TAP_PREFIX as TAP_PREFIX;

pub const ADDRESSES_FILE: &str = "addresses.json";

/// One of the two alternating slots (`a` or `b`) of an `overlap` service.
// [spec:ars:req:stack.deploy.slots]
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    #[default]
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    pub fn parse(s: &str) -> Option<Slot> {
        match s {
            "a" => Some(Slot::A),
            "b" => Some(Slot::B),
            _ => None,
        }
    }
}

/// Filesystem and jailer key for a unit slot. Uses `--` because valid unit
/// names only permit single hyphens, guaranteeing no collisions and staying
/// valid for Firecracker's `--id`.
// [spec:ars:req:stack.deploy.slots]
pub fn slot_unit_key(unit: &str, slot: Option<Slot>) -> String {
    match slot {
        None => unit.to_string(),
        Some(slot) => format!("{unit}--{}", slot.as_str()),
    }
}

/// Persistent dual-slot bookkeeping for an `overlap` service: slot `a` uses
/// the unit's primary block in `stacks`, and slot `b` uses `alternate_block`.
// [spec:ars:req:stack.deploy.slots]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlapSlotState {
    pub alternate_block: u32,
    #[serde(default)]
    pub active: Slot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<Slot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitAddress {
    pub block: u32,
    /// Firecracker and the tap run as this uid and gid.
    pub uid: u32,
    pub link: SlotAddress,
}

// [spec:ars:req:stack.address]
pub fn unit_address(stacks: &Stacks, block: u32) -> Result<UnitAddress> {
    let link = stacks
        .subnet
        .link(block, TAP_PREFIX)
        .with_context(|| format!("stacks.subnet {} has no block {block}", stacks.subnet))?;
    let uid = stacks
        .uid_base
        .checked_add(block)
        .context("stacks.uid_base leaves no uid for the unit")?;
    Ok(UnitAddress { block, uid, link })
}

// [spec:ars:req:stack.address]
pub fn guest_block(subnet: Subnet, address: Ipv4Addr) -> Result<u32> {
    if !subnet.contains(address) {
        bail!("{address} is not in stacks.subnet {subnet}");
    }
    let offset = u32::from(address) - u32::from(subnet.base());
    if offset % 4 != 2 {
        bail!(
            "{address} is not a unit's guest address: those are the second usable address of each /30 of {subnet}, such as {}",
            Ipv4Addr::from(u32::from(address) - offset % 4 + 2)
        );
    }
    Ok(offset / 4)
}

/// The host-wide record of which unit holds which block, kept in
/// `state_dir/stacks/addresses.json` for as long as each unit stays
/// registered. Blocks are indices into the subnet, so a unit keeps its tap
/// and UID if the subnet is widened.
// [spec:ars:req:stack.address]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignments {
    stacks: BTreeMap<String, BTreeMap<String, u32>>,
    #[serde(default, skip_serializing_if = "MemberAddresses::is_empty")]
    members: MemberAddresses,
    // [spec:ars:req:network.balanced.address]
    #[serde(default, skip_serializing_if = "NameAddresses::is_empty")]
    names: NameAddresses,
    /// The publish proxy's block, from the first tls publish on.
    // [spec:ars:req:stack.network.tls]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publish: Option<u32>,
    /// Alternate blocks and active/staging slots for `deploy = "overlap"` services.
    // [spec:ars:req:stack.deploy.slots]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    overlap: BTreeMap<String, BTreeMap<String, OverlapSlotState>>,
}

impl Assignments {
    /// What the state directory records; nothing if it records nothing yet.
    pub fn load(lock: &StacksLock) -> Result<Assignments> {
        let path = lock.dir().join(ADDRESSES_FILE);
        super::read_replaced(&path)
    }

    // [spec:ars:req:stack.address]
    pub fn save(&self, lock: &StacksLock) -> Result<()> {
        let json = serde_json::to_vec_pretty(self)?;
        super::write_private_file(&lock.dir().join(ADDRESSES_FILE), &json)
    }

    pub fn block(&self, stack: &str, unit: &str) -> Option<u32> {
        self.stacks.get(stack)?.get(unit).copied()
    }

    pub fn stack(&self, stack: &str) -> Option<&BTreeMap<String, u32>> {
        self.stacks.get(stack)
    }

    pub fn stacks(&self) -> impl Iterator<Item = &str> {
        self.stacks.keys().map(String::as_str)
    }

    // [spec:ars:req:stack.deploy.slots]
    pub fn overlap(&self, stack: &str, unit: &str) -> Option<&OverlapSlotState> {
        self.overlap.get(stack)?.get(unit)
    }

    pub fn overlap_mut(&mut self, stack: &str, unit: &str) -> Option<&mut OverlapSlotState> {
        self.overlap.get_mut(stack)?.get_mut(unit)
    }

    pub fn active_slot(&self, stack: &str, unit: &str) -> Option<Slot> {
        self.overlap(stack, unit).map(|o| o.active)
    }

    pub fn staging_slot(&self, stack: &str, unit: &str) -> Option<Slot> {
        self.overlap(stack, unit).and_then(|o| o.staging)
    }

    // [spec:ars:req:stack.deploy.slots]
    pub fn slot_block(&self, stack: &str, unit: &str, slot: Option<Slot>) -> Option<u32> {
        match slot {
            None | Some(Slot::A) => self.block(stack, unit),
            Some(Slot::B) => self.overlap(stack, unit).map(|o| o.alternate_block),
        }
    }

    pub fn active_block(&self, stack: &str, unit: &str) -> Option<u32> {
        self.slot_block(stack, unit, self.active_slot(stack, unit))
    }

    pub fn all_unit_blocks(&self, stack: &str, unit: &str) -> Vec<(Option<Slot>, u32)> {
        let Some(primary) = self.block(stack, unit) else {
            return vec![];
        };
        match self.overlap(stack, unit) {
            Some(o) => vec![(Some(Slot::A), primary), (Some(Slot::B), o.alternate_block)],
            None => vec![(None, primary)],
        }
    }

    /// Assigns each of the stack's units the block its `address` names,
    /// else the block it already holds, else the lowest free one, and frees
    /// the blocks of units the stack does not list. Overlap services also
    /// reserve a second alternate block. On failure, nothing changes.
    // [spec:ars:req:stack.address]
    // [spec:ars:req:stack.deploy.slots]
    pub fn register(&mut self, stack: &Stack, subnet: Subnet) -> Result<()> {
        let previous = self.stacks.get(&stack.name).cloned().unwrap_or_default();
        let previous_overlap = self.overlap.get(&stack.name).cloned().unwrap_or_default();
        let mut holders: BTreeMap<u32, String> = BTreeMap::new();
        if let Some(block) = self.publish {
            holders.insert(block, "the publish proxy".into());
        }
        for (other, units) in self.stacks.iter().filter(|(s, _)| **s != stack.name) {
            for (unit, &block) in units {
                holders.insert(block, format!("{other}:{unit}"));
            }
        }
        for (other, units) in self.overlap.iter().filter(|(s, _)| **s != stack.name) {
            for (unit, state) in units {
                holders.insert(state.alternate_block, format!("{other}:{unit}:b"));
            }
        }
        let mut wanted = BTreeMap::new();
        for (name, kind, unit) in stack.units() {
            if let Some(address) = unit.address {
                let block = guest_block(subnet, address)
                    .with_context(|| format!("{}.{name}.address", kind.table()))?;
                wanted.insert(name, (block, kind));
            }
        }

        let mut assigned: BTreeMap<String, u32> = BTreeMap::new();
        // Units staying where they are go first, so that an explicit address
        // cannot quietly take a block that a unit of this stack holds.
        for (name, _, _) in stack.units() {
            let Some(&held) = previous.get(name) else {
                continue;
            };
            let stays = wanted.get(name).is_none_or(|(block, _)| *block == held);
            if stays && held < subnet.blocks() && !holders.contains_key(&held) {
                holders.insert(held, format!("{}:{name}", stack.name));
                assigned.insert(name.to_string(), held);
            }
        }
        let mut assigned_overlap: BTreeMap<String, OverlapSlotState> = BTreeMap::new();
        for (name, _, unit) in stack.units() {
            if !unit.is_overlap() {
                continue;
            }
            if let Some(prev) = previous_overlap.get(name)
                && prev.alternate_block < subnet.blocks()
                && !holders.contains_key(&prev.alternate_block)
            {
                holders.insert(prev.alternate_block, format!("{}:{name}:b", stack.name));
                assigned_overlap.insert(name.to_string(), prev.clone());
            }
        }
        for (name, (block, kind)) in &wanted {
            if assigned.contains_key(*name) {
                continue;
            }
            if let Some(holder) = holders.get(block) {
                bail!(
                    "{}.{name}.address: {} belongs to {holder}",
                    kind.table(),
                    Ipv4Addr::from(u32::from(subnet.base()) + block * 4 + 2)
                );
            }
            holders.insert(*block, format!("{}:{name}", stack.name));
            assigned.insert(name.to_string(), *block);
        }
        for (name, _, _) in stack.units() {
            if assigned.contains_key(name) {
                continue;
            }
            let block = (0..subnet.blocks())
                .find(|b| !holders.contains_key(b))
                .with_context(|| {
                    format!(
                        "stacks.subnet {subnet} has no free block left for {}:{name}",
                        stack.name
                    )
                })?;
            holders.insert(block, format!("{}:{name}", stack.name));
            assigned.insert(name.to_string(), block);
        }
        for (name, _, unit) in stack.units() {
            if !unit.is_overlap() || assigned_overlap.contains_key(name) {
                continue;
            }
            let alt = (0..subnet.blocks())
                .find(|b| !holders.contains_key(b))
                .with_context(|| {
                    format!(
                        "stacks.subnet {subnet} has no free alternate block left for overlap service {}:{name}",
                        stack.name
                    )
                })?;
            holders.insert(alt, format!("{}:{name}:b", stack.name));
            assigned_overlap.insert(
                name.to_string(),
                OverlapSlotState {
                    alternate_block: alt,
                    active: Slot::A,
                    staging: None,
                },
            );
        }
        self.stacks.insert(stack.name.clone(), assigned);
        if assigned_overlap.is_empty() {
            self.overlap.remove(&stack.name);
        } else {
            self.overlap.insert(stack.name.clone(), assigned_overlap);
        }
        Ok(())
    }

    /// Frees every block the stack's units hold, and every network address
    /// its members hold; false if it held none.
    // [spec:ars:req:stack.address]
    // [spec:ars:req:network.addressing]
    // [spec:ars:req:stack.deploy.slots]
    pub fn release(&mut self, stack: &str) -> bool {
        let members = self.members.release(stack);
        let overlap = self.overlap.remove(stack).is_some();
        self.stacks.remove(stack).is_some() || overlap || members
    }

    pub fn members(&self) -> &MemberAddresses {
        &self.members
    }

    pub fn publish_block(&self) -> Option<u32> {
        self.publish
    }

    /// Gives the publish proxy the lowest block no unit holds, unless it
    /// has one already, and keeps it there: the proxy's address is where
    /// the firewall sends tls publishes, and its tap must never be a
    /// unit's.
    // [spec:ars:req:stack.network.tls]
    pub fn register_publish(&mut self, subnet: Subnet) -> Result<u32> {
        if let Some(block) = self.publish {
            return Ok(block);
        }
        let held: Vec<u32> = self
            .stacks
            .values()
            .flat_map(|u| u.values().copied())
            .chain(
                self.overlap
                    .values()
                    .flat_map(|u| u.values().map(|o| o.alternate_block)),
            )
            .collect();
        let block = (0..subnet.blocks())
            .find(|b| !held.contains(b))
            .with_context(|| {
                format!("stacks.subnet {subnet} has no free block left for the publish proxy")
            })?;
        self.publish = Some(block);
        Ok(block)
    }

    /// [`MemberAddresses::register`], for this host's `blocks` by network.
    // [spec:ars:req:network.addressing]
    pub fn register_members(
        &mut self,
        stack: &Stack,
        blocks: &BTreeMap<String, Subnet>,
    ) -> Result<()> {
        self.members.register(stack, blocks, &self.names)
    }

    pub fn names(&self) -> &NameAddresses {
        &self.names
    }

    /// [`NameAddresses::assign`], clear of the members' addresses.
    // [spec:ars:req:network.balanced.address]
    pub fn assign_names(&mut self, config: &Config, registered: &[Stack]) -> Vec<String> {
        self.names.assign(config, registered, &self.members)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    #[cfg(unix)]
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::stack::testing::{DIGEST, Rng};
    #[cfg(unix)]
    use crate::stack::testing::{cicada, temp_dir};

    fn stacks(subnet: &str) -> Stacks {
        let text = format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\nsubnet = \"{subnet}\"\n");
        Config::parse(&text, Path::new("c.toml"), 16)
            .unwrap()
            .stacks
            .unwrap()
    }

    /// A stack of `units`, each a name and maybe the last octet of an
    /// explicit address in 172.31.0.0/24.
    fn stack(name: &str, units: &[(&str, Option<u8>)]) -> Stack {
        let mut text = format!("name = \"{name}\"\n");
        for (i, (unit, octet)) in units.iter().enumerate() {
            let table = if i % 2 == 0 { "services" } else { "jobs" };
            text += &format!("[{table}.{unit}]\nimage = \"x@{DIGEST}\"\n");
            if let Some(o) = octet {
                text += &format!("address = \"172.31.0.{o}\"\n");
            }
        }
        Stack::parse(&text, Path::new("/srv/stack.toml")).unwrap()
    }

    fn blocks(a: &Assignments, stack: &str) -> Vec<(String, u32)> {
        a.stack(stack)
            .map(|units| units.iter().map(|(u, b)| (u.clone(), *b)).collect())
            .unwrap_or_default()
    }

    fn pairs(list: &[(&str, u32)]) -> Vec<(String, u32)> {
        let mut v: Vec<_> = list.iter().map(|(u, b)| (u.to_string(), *b)).collect();
        v.sort();
        v
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn block_gives_addresses_tap_and_uid() {
        let s = stacks("172.31.0.0/24");
        let first = unit_address(&s, 0).unwrap();
        assert_eq!(first.block, 0);
        assert_eq!(first.uid, 800_000);
        assert_eq!(first.link.tap, "arsvc0");
        assert_eq!(first.link.host_ip, Ipv4Addr::new(172, 31, 0, 1));
        assert_eq!(first.link.guest_ip, Ipv4Addr::new(172, 31, 0, 2));
        assert_eq!(first.link.netmask, Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(first.link.guest_mac, "06:00:ac:1f:00:02");
        let last = unit_address(&s, 63).unwrap();
        assert_eq!((last.uid, last.link.tap.as_str()), (800_063, "arsvc63"));
        assert_eq!(last.link.guest_ip, Ipv4Addr::new(172, 31, 0, 254));
        assert!(unit_address(&s, 64).is_err());
        let widest = stacks("10.0.0.0/8");
        let far = unit_address(&widest, (1 << 22) - 1).unwrap();
        assert!(far.link.tap.len() <= 15, "{}", far.link.tap);
        assert_eq!(far.link.guest_ip, Ipv4Addr::new(10, 255, 255, 254));
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn explicit_address_must_be_a_guest_address() {
        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut rng = Rng::new(23);
        for _ in 0..2000 {
            let address = Ipv4Addr::from(0xAC1F_0000 + rng.below(512) as u32);
            let [_, _, c, d] = address.octets();
            let expected = (c == 0 && d % 4 == 2).then_some(u32::from(d) / 4);
            assert_eq!(guest_block(subnet, address).ok(), expected, "{address}");
        }
        let e = format!(
            "{:#}",
            guest_block(subnet, Ipv4Addr::new(172, 31, 0, 9)).unwrap_err()
        );
        assert!(e.contains("such as 172.31.0.10"), "{e}");
        assert!(guest_block(subnet, Ipv4Addr::new(10, 0, 0, 2)).is_err());
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn the_proxy_keeps_a_block_of_its_own() {
        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut a = Assignments::default();
        a.register(&stack("one", &[("x", None), ("y", Some(10))]), subnet)
            .unwrap();
        assert_eq!(a.publish_block(), None);
        assert_eq!(a.register_publish(subnet).unwrap(), 1);
        assert_eq!(a.register_publish(subnet).unwrap(), 1, "kept");
        a.register(&stack("two", &[("p", None), ("q", None)]), subnet)
            .unwrap();
        assert_eq!(blocks(&a, "two"), pairs(&[("p", 3), ("q", 4)]));
        let e = format!(
            "{:#}",
            a.register(&stack("three", &[("r", Some(6))]), subnet)
                .unwrap_err()
        );
        assert!(e.contains("172.31.0.6 belongs to the publish proxy"), "{e}");
        assert!(a.release("one") && a.release("two"));
        assert_eq!(a.publish_block(), Some(1));
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Assignments>(&json).unwrap(), a);
        let full: Subnet = "172.31.0.0/30".parse().unwrap();
        let mut b = Assignments::default();
        b.register(&stack("one", &[("x", None)]), full).unwrap();
        assert!(b.register_publish(full).is_err());
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn units_keep_their_blocks_across_edits_until_removed() {
        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut a = Assignments::default();
        a.register(&stack("one", &[("x", None), ("y", None)]), subnet)
            .unwrap();
        a.register(&stack("two", &[("p", None)]), subnet).unwrap();
        assert_eq!(blocks(&a, "one"), pairs(&[("x", 0), ("y", 1)]));
        assert_eq!(a.block("two", "p"), Some(2));

        // Edits: a unit added before the others, one removed, one renamed.
        a.register(&stack("one", &[("new", None), ("y", None)]), subnet)
            .unwrap();
        assert_eq!(blocks(&a, "one"), pairs(&[("new", 0), ("y", 1)]));
        a.register(
            &stack("one", &[("y", None), ("z", None), ("w", None)]),
            subnet,
        )
        .unwrap();
        // Services come before jobs: y and w are services, z a job.
        assert_eq!(blocks(&a, "one"), pairs(&[("y", 1), ("w", 0), ("z", 3)]));

        // An explicit address moves a unit; dropping it keeps the block.
        a.register(
            &stack("one", &[("y", Some(42)), ("z", None), ("w", None)]),
            subnet,
        )
        .unwrap();
        assert_eq!(a.block("one", "y"), Some(10));
        a.register(
            &stack("one", &[("y", None), ("z", None), ("w", None)]),
            subnet,
        )
        .unwrap();
        assert_eq!(a.block("one", "y"), Some(10));

        assert!(a.release("one"));
        assert!(!a.release("one"));
        assert_eq!(a.stacks().collect::<Vec<_>>(), ["two"]);
        a.register(&stack("three", &[("q", None)]), subnet).unwrap();
        assert_eq!(a.block("three", "q"), Some(0));
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn held_address_is_refused_without_changes() {
        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut a = Assignments::default();
        a.register(&stack("one", &[("x", None), ("y", Some(10))]), subnet)
            .unwrap();
        assert_eq!(blocks(&a, "one"), pairs(&[("x", 0), ("y", 2)]));
        let before = a.clone();
        let cases = [
            (
                stack("two", &[("p", Some(2))]),
                "172.31.0.2 belongs to one:x",
            ),
            (
                stack("two", &[("p", None), ("q", Some(10))]),
                "belongs to one:y",
            ),
            (
                stack("one", &[("x", None), ("y", Some(10)), ("z", Some(2))]),
                "belongs to one:x",
            ),
            (
                stack("one", &[("x", None), ("y", Some(6)), ("z", Some(6))]),
                "belongs to one:y",
            ),
            (
                stack("two", &[("p", Some(1))]),
                "not a unit's guest address",
            ),
            (
                stack("two", &[("p", Some(0))]),
                "not a unit's guest address",
            ),
        ];
        for (s, expected) in cases {
            let e = format!("{:#}", a.register(&s, subnet).unwrap_err());
            assert!(e.contains(expected), "{expected}: {e}");
            assert_eq!(a, before);
        }
        let outside = Stack::parse(
            &format!(
                "name = \"two\"\n[services.p]\nimage = \"x@{DIGEST}\"\naddress = \"10.0.0.2\"\n"
            ),
            Path::new("/srv/stack.toml"),
        )
        .unwrap();
        let e = format!("{:#}", a.register(&outside, subnet).unwrap_err());
        assert!(
            e.contains("services.p.address: 10.0.0.2 is not in stacks.subnet"),
            "{e}"
        );
        assert_eq!(a, before);

        // A unit that gives its block up lets another take it at once.
        a.register(&stack("one", &[("x", Some(6)), ("y", Some(2))]), subnet)
            .unwrap();
        assert_eq!(blocks(&a, "one"), pairs(&[("x", 1), ("y", 0)]));
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn a_full_subnet_refuses_new_units() {
        let subnet: Subnet = "172.31.0.0/29".parse().unwrap();
        let mut a = Assignments::default();
        a.register(&stack("one", &[("x", None), ("y", None)]), subnet)
            .unwrap();
        let before = a.clone();
        let e = format!(
            "{:#}",
            a.register(&stack("two", &[("p", None)]), subnet)
                .unwrap_err()
        );
        assert!(e.contains("no free block left for two:p"), "{e}");
        assert_eq!(a, before);
        a.register(&stack("one", &[("y", None)]), subnet).unwrap();
        a.register(&stack("two", &[("p", None)]), subnet).unwrap();
        assert_eq!(a.block("two", "p"), Some(0));

        // Narrowing the subnet reassigns the blocks outside it.
        let wide: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut b = Assignments::default();
        let many: Vec<(String, Option<u8>)> = (0..5).map(|i| (format!("u{i}"), None)).collect();
        let many: Vec<(&str, Option<u8>)> = many.iter().map(|(n, o)| (n.as_str(), *o)).collect();
        b.register(&stack("s", &many[..4]), wide).unwrap();
        b.register(&stack("s", &many[2..]), wide).unwrap();
        assert_eq!(blocks(&b, "s"), pairs(&[("u2", 1), ("u3", 3), ("u4", 0)]));
        b.register(&stack("s", &many[3..]), subnet).unwrap();
        assert_eq!(blocks(&b, "s"), pairs(&[("u3", 1), ("u4", 0)]));
    }

    // [spec:ars:req:stack.address/test]
    #[test]
    fn random_registrations_keep_every_invariant() {
        let subnet: Subnet = "172.31.0.0/27".parse().unwrap();
        let names = ["a", "b", "c", "d", "e", "f"];
        let mut rng = Rng::new(29);
        let mut a = Assignments::default();
        for _ in 0..3000 {
            let stack_name = ["s1", "s2", "s3"][rng.below(3) as usize];
            if rng.chance(10) {
                a.release(stack_name);
                assert!(a.stack(stack_name).is_none());
                continue;
            }
            let mut units: Vec<(&str, Option<u8>)> = vec![];
            for name in names {
                if rng.chance(40) {
                    let octet = rng.chance(15).then(|| 2 + 4 * rng.below(8) as u8);
                    units.push((name, octet));
                }
            }
            if units.is_empty() {
                continue;
            }
            let s = stack(stack_name, &units);
            let before = a.clone();
            match a.register(&s, subnet) {
                Err(_) => assert_eq!(a, before),
                Ok(()) => {
                    let mine = a.stack(stack_name).unwrap();
                    let wanted: BTreeSet<&str> = units.iter().map(|(n, _)| *n).collect();
                    assert_eq!(
                        mine.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                        wanted
                    );
                    for (name, octet) in &units {
                        let block = mine[*name];
                        match octet {
                            Some(o) => assert_eq!(block, u32::from(*o) / 4),
                            None => {
                                if let Some(old) = before.block(stack_name, name) {
                                    assert_eq!(block, old, "{name} kept its block");
                                } else {
                                    // The lowest free block: everything below it is held.
                                    let held: BTreeSet<u32> = a
                                        .stacks
                                        .values()
                                        .flat_map(|u| u.values().copied())
                                        .collect();
                                    assert!(
                                        (0..block).all(|b| held.contains(&b)),
                                        "{name} {block}"
                                    );
                                }
                            }
                        }
                    }
                    let all: Vec<u32> = a
                        .stacks
                        .values()
                        .flat_map(|u| u.values().copied())
                        .collect();
                    let unique: BTreeSet<u32> = all.iter().copied().collect();
                    assert_eq!(all.len(), unique.len(), "a block held twice");
                    assert!(all.iter().all(|b| *b < subnet.blocks()));
                    for other in a.stacks.keys().filter(|s| *s != stack_name) {
                        assert_eq!(a.stack(other), before.stack(other));
                    }
                }
            }
        }
    }

    // [spec:ars:req:stack.address/test]
    #[cfg(unix)]
    #[test]
    fn assignments_persist_privately_in_state_dir() {
        use std::os::unix::fs::PermissionsExt;

        let state = temp_dir("addresses");
        let lock = StacksLock::acquire(&state).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(lock.dir()), 0o700);
        assert_eq!(Assignments::load(&lock).unwrap(), Assignments::default());

        let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
        let mut a = Assignments::default();
        a.register(
            &Stack::parse(&cicada(), Path::new("/srv/stack.toml")).unwrap(),
            subnet,
        )
        .unwrap();
        assert_eq!(a.block("cicada", "fdb"), Some(0));
        a.save(&lock).unwrap();
        let file = lock.dir().join("addresses.json");
        assert_eq!(mode(&file), 0o600);
        assert!(!lock.dir().join("addresses.new").exists());
        assert_eq!(Assignments::load(&lock).unwrap(), a);

        // Another holder waits; the lock is free again once dropped.
        let other = fs::File::open(lock.dir().join("stacks.lock")).unwrap();
        assert!(other.try_lock().is_err());
        drop(lock);
        other.try_lock().unwrap();
        drop(other);

        let lock = StacksLock::acquire(&state).unwrap();
        fs::write(&file, "{ not json").unwrap();
        assert!(Assignments::load(&lock).is_err());
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:stack.deploy.slots/test]
    #[test]
    fn overlap_reserves_alternate_block_and_standby_network_address() -> Result<()> {
        struct Facts {
            distinct_primary_and_alt_blocks: bool,
            publish_and_other_stack_avoid_alt_block: bool,
            standby_network_addr_distinct: bool,
            primary_kept_on_switch_to_replace_and_alt_freed: bool,
        }
        fn produce() -> Facts {
            let subnet: Subnet = "172.31.0.0/24".parse().unwrap();
            let ov = Stack::parse(
                &format!(
                    "name = \"app\"\n[services.web]\nimage = \"x@{DIGEST}\"\ndeploy = \"overlap\"\nready = {{ tcp = 8080 }}\nnetworks.net = {{}}\n"
                ),
                Path::new("/srv/app.toml"),
            )
            .unwrap();
            let mut a = Assignments::default();
            a.register(&ov, subnet).unwrap();
            let b_a = a.slot_block("app", "web", Some(Slot::A)).unwrap();
            let b_b = a.slot_block("app", "web", Some(Slot::B)).unwrap();
            let distinct_primary_and_alt_blocks =
                b_a != b_b && a.active_slot("app", "web") == Some(Slot::A);

            let pub_block = a.register_publish(subnet).unwrap();
            let other = stack("other", &[("svc", None)]);
            a.register(&other, subnet).unwrap();
            let other_b = a.block("other", "svc").unwrap();
            let publish_and_other_stack_avoid_alt_block =
                pub_block != b_a && pub_block != b_b && other_b != b_a && other_b != b_b;

            let mut net_blocks = BTreeMap::new();
            net_blocks.insert("net".to_string(), "10.77.0.0/29".parse().unwrap());
            a.register_members(&ov, &net_blocks).unwrap();
            let held = a.members().get("net", "web").unwrap();
            let standby_network_addr_distinct = held.standby.is_some_and(|s| s != held.address);

            let repl = Stack::parse(
                &format!(
                    "name = \"app\"\n[services.web]\nimage = \"x@{DIGEST}\"\nready = {{ tcp = 8080 }}\nnetworks.net = {{}}\n"
                ),
                Path::new("/srv/app.toml"),
            )
            .unwrap();
            a.register(&repl, subnet).unwrap();
            a.register_members(&repl, &net_blocks).unwrap();
            let primary_kept_on_switch_to_replace_and_alt_freed = a.block("app", "web")
                == Some(b_a)
                && a.overlap("app", "web").is_none()
                && a.members().get("net", "web").unwrap().standby.is_none();

            Facts {
                distinct_primary_and_alt_blocks,
                publish_and_other_stack_avoid_alt_block,
                standby_network_addr_distinct,
                primary_kept_on_switch_to_replace_and_alt_freed,
            }
        }
        fn check(
            Facts {
                distinct_primary_and_alt_blocks,
                publish_and_other_stack_avoid_alt_block,
                standby_network_addr_distinct,
                primary_kept_on_switch_to_replace_and_alt_freed,
            }: Facts,
        ) -> Result<()> {
            anyhow::ensure!(distinct_primary_and_alt_blocks);
            anyhow::ensure!(publish_and_other_stack_avoid_alt_block);
            anyhow::ensure!(standby_network_addr_distinct);
            anyhow::ensure!(primary_kept_on_switch_to_replace_and_alt_freed);
            Ok(())
        }
        check(produce())
    }
}
