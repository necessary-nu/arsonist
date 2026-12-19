//! One node's setup run: its layout, its peers and the cluster's quorum,
//! then, on the node that leads, the keys and buckets.
//!
//! A cluster's nodes each run the setup job. Only the node the setup file
//! lists first writes what the whole cluster shares. Two nodes that each
//! applied a first layout would leave the cluster with two layouts of one
//! version, which Garage never reconciles, and two creators of one global
//! bucket name race. Every run connects its node to the others,
//! `<id>@<name>:<port>`, since Garage's configuration names no peer.
//!
//! A single node, whose setup file lists no nodes, lays itself out
//! (`garage server --single-node`), and its run waits for that layout.
//!
//! A run checks before it writes, so once everything holds it changes
//! nothing. It never changes a layout Garage holds.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::admin::{Admin, Health, Layout};
use crate::keys::{self, Change};
use crate::setup_file::{Node, Setup};

/// How often a waiting run looks again.
pub const POLL: Duration = Duration::from_secs(2);

/// How often a waiting run dials again the nodes it has not reached, which
/// may have started since.
pub const REDIAL: Duration = Duration::from_secs(30);

/// How long a run waits, and how often it looks again and dials again.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub wait: Duration,
    pub poll: Duration,
    pub redial: Duration,
}

/// What a run found and did.
#[derive(Debug)]
pub struct Report {
    /// The node ID Garage answered with.
    pub id: String,
    /// The node as the file lists it; `None` for a single node.
    pub node: Option<Node>,
    /// Whether this run set up the keys and buckets.
    pub leads: bool,
    pub reached: Vec<String>,
    pub unreached: BTreeMap<String, String>,
    pub layout: u64,
    pub applied: bool,
    pub health: Health,
    pub changes: Vec<Change>,
}

/// The nodes a run dials, and who has answered.
struct Peers<'a> {
    nodes: Vec<&'a Node>,
    port: u16,
    reached: BTreeSet<String>,
    unreached: BTreeMap<String, String>,
}

impl Peers<'_> {
    /// Dials each node not yet reached and records who answered. A dial
    /// that fails is no failure of the run, whose quorum may not need that
    /// node: Garage answers it once its own attempts end, a handshake after
    /// up to a minute.
    fn dial(&mut self, admin: &impl Admin) {
        let pending: Vec<&Node> = self
            .nodes
            .iter()
            .copied()
            .filter(|p| !self.reached.contains(&p.name))
            .collect();
        if pending.is_empty() {
            return;
        }
        let addresses: Vec<String> = pending
            .iter()
            .map(|peer| format!("{}@{}:{}", peer.id, peer.name, self.port))
            .collect();
        let answers = admin.connect(&addresses).and_then(|answers| {
            if answers.len() == pending.len() {
                Ok(answers)
            } else {
                Err(format!(
                    "ConnectClusterNodes answered {} of {} nodes",
                    answers.len(),
                    pending.len()
                ))
            }
        });
        let answers = answers.unwrap_or_else(|error| vec![Some(error); pending.len()]);
        for (peer, answer) in pending.into_iter().zip(answers) {
            match answer {
                None => {
                    self.unreached.remove(&peer.name);
                    self.reached.insert(peer.name.clone());
                }
                Some(error) => {
                    self.unreached.insert(peer.name.clone(), error);
                }
            }
        }
    }

    fn note(&self) -> String {
        if self.unreached.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = self.unreached.keys().map(String::as_str).collect();
            format!(" (not reached: {})", names.join(", "))
        }
    }
}

/// Waits, dialing the unreached nodes again every `timing.redial`, until
/// `ready` answers something, or fails with its last reason once the wait
/// is over.
fn wait_until<T>(
    admin: &impl Admin,
    peers: &mut Peers<'_>,
    timing: Timing,
    deadline: Instant,
    mut ready: impl FnMut() -> Result<Result<T, String>, String>,
) -> Result<T, String> {
    let mut dialed = Instant::now();
    loop {
        match ready()? {
            Ok(found) => return Ok(found),
            Err(late) if Instant::now() >= deadline => {
                return Err(format!(
                    "{late} within {}s{}",
                    timing.wait.as_secs(),
                    peers.note()
                ));
            }
            Err(_) => {}
        }
        std::thread::sleep(timing.poll);
        if dialed.elapsed() >= timing.redial {
            peers.dial(admin);
            dialed = Instant::now();
        }
    }
}

/// Brings this node to what `setup` asks of it, writing only what is
/// missing. Every refusal of the layout comes before any change to it, and
/// every refusal of a key before any change to a key or bucket.
// [spec:ars:req:garage.setup.cluster]
// [spec:ars:req:garage.setup.single]
pub fn converge(
    admin: &impl Admin,
    setup: &Setup,
    port: u16,
    timing: Timing,
) -> Result<Report, String> {
    let deadline = Instant::now() + timing.wait;
    let id = admin.node_id()?;
    let node = if setup.nodes.is_empty() {
        None
    } else {
        Some(setup.node_by_id(&id).cloned().ok_or_else(|| {
            format!(
                "this node, {}, is not one of the nodes the setup file lists: its node key \
                 is not the one the file names it by",
                short(&id)
            )
        })?)
    };
    let leads = setup.nodes.first().is_none_or(|first| first.id == id);
    let mut peers = Peers {
        nodes: setup.nodes.iter().filter(|n| n.id != id).collect(),
        port,
        reached: BTreeSet::new(),
        unreached: BTreeMap::new(),
    };
    peers.dial(admin);

    let mut layout = admin.layout()?;
    let mut applied = false;
    if layout.version == 0 && node.is_some() && leads {
        check_staged(&layout, setup)?;
        let staged = admin.stage(&setup.roles())?;
        check_staged(&staged, setup)?;
        layout = admin.apply(staged.version + 1)?;
        applied = true;
    }
    if layout.version == 0 {
        let from = match setup.nodes.first() {
            Some(first) => format!("from the first node, {} ({})", first.name, short(&first.id)),
            None => "from Garage's single-node setup".to_string(),
        };
        layout = wait_until(admin, &mut peers, timing, deadline, || {
            let layout = admin.layout()?;
            Ok(if layout.version == 0 {
                Err(format!("no layout reached this node {from}"))
            } else {
                Ok(layout)
            })
        })?;
    }
    if node.is_some() {
        check_layout(&layout, setup)?;
    } else {
        check_alone(&layout, &id)?;
    }
    let health = wait_until(admin, &mut peers, timing, deadline, || {
        let health = admin.health()?;
        Ok(if health.has_quorum() {
            Ok(health)
        } else {
            Err(format!(
                "the cluster had no write quorum ({} of {} storage nodes up, {})",
                health.storage_nodes_up, health.storage_nodes, health.status
            ))
        })
    })?;
    let changes = if leads {
        keys::ensure(admin, setup)?
    } else {
        Vec::new()
    };
    Ok(Report {
        id,
        node,
        leads,
        reached: peers.reached.into_iter().collect(),
        unreached: peers.unreached,
        layout: layout.version,
        applied,
        health,
        changes,
    })
}

/// A layout's staged changes may only be those the file asks for: changes
/// staged by hand for other nodes or roles would go into the first layout.
fn check_staged(layout: &Layout, setup: &Setup) -> Result<(), String> {
    for staged in &layout.staged_role_changes {
        let matches = setup.node_by_id(&staged.id).is_some_and(|node| {
            !staged.remove
                && staged.zone.as_deref() == Some(node.zone.as_str())
                && staged.capacity == Some(node.capacity)
        });
        if !matches {
            return Err(format!(
                "Garage holds a staged layout change for node {} that the setup file does \
                 not ask for: revert it before the cluster is laid out",
                short(&staged.id)
            ));
        }
    }
    Ok(())
}

/// The layout Garage holds must be the one the file asks for: the same
/// nodes, each in its zone with its capacity.
fn check_layout(layout: &Layout, setup: &Setup) -> Result<(), String> {
    let mut differences = Vec::new();
    for role in &layout.roles {
        match setup.node_by_id(&role.id) {
            None => differences.push(format!(
                "node {} is in it but not in the setup file",
                short(&role.id)
            )),
            Some(node) if role.zone != node.zone || role.capacity != Some(node.capacity) => {
                differences.push(format!(
                    "{} is in zone {} with capacity {} in it, {} with {} in the file",
                    node.name,
                    role.zone,
                    role.capacity
                        .map_or_else(|| "none".to_string(), |c| c.to_string()),
                    node.zone,
                    node.capacity
                ));
            }
            Some(_) => {}
        }
    }
    for node in &setup.nodes {
        if !layout.roles.iter().any(|role| role.id == node.id) {
            differences.push(format!("{} is in the setup file but not in it", node.name));
        }
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Garage's layout (version {}) is not the setup file's: {}; a run never changes a \
             layout Garage holds",
            layout.version,
            differences.join("; ")
        ))
    }
}

/// A single node's layout holds that node alone.
fn check_alone(layout: &Layout, id: &str) -> Result<(), String> {
    match layout.roles.as_slice() {
        [role] if role.id == id => Ok(()),
        roles => {
            let ids: Vec<&str> = roles.iter().map(|role| short(&role.id)).collect();
            Err(format!(
                "Garage's layout (version {}) holds nodes {} rather than this node, {}, alone: \
                 a setup file without [[node]] sets up a single node",
                layout.version,
                ids.join(", "),
                short(id)
            ))
        }
    }
}

/// The first sixteen hex digits of a node ID, as Garage's own log shows it.
pub fn short(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

/// The run's outcome, a line for each thing it found or did.
pub fn render(report: &Report, setup: &Setup) -> String {
    let mut lines = vec![match &report.node {
        Some(node) => format!(
            "this node is {} ({}), in zone {}",
            node.name,
            short(&node.id),
            node.zone
        ),
        None => format!("this node, {}, runs alone", short(&report.id)),
    }];
    if !report.reached.is_empty() {
        lines.push(format!("reached {}", report.reached.join(", ")));
    }
    for (name, error) in &report.unreached {
        lines.push(format!("did not reach {name}: {error}"));
    }
    lines.push(if report.applied {
        let roles: Vec<String> = setup
            .nodes
            .iter()
            .map(|n| format!("{} in {} ({} bytes)", n.name, n.zone, n.capacity))
            .collect();
        format!(
            "applied layout version {}: {}",
            report.layout,
            roles.join(", ")
        )
    } else if report.node.is_some() {
        format!("layout version {} is the setup file's", report.layout)
    } else {
        format!("layout version {} holds this node alone", report.layout)
    });
    let health = &report.health;
    lines.push(format!(
        "the cluster has a write quorum: {} of {} storage nodes up ({})",
        health.storage_nodes_up, health.storage_nodes, health.status
    ));
    if !report.leads {
        if let Some(first) = setup.nodes.first() {
            lines.push(format!(
                "{} ({}) sets up the cluster's keys and buckets",
                first.name,
                short(&first.id)
            ));
        }
    } else if report.changes.is_empty() {
        lines.push(format!(
            "nothing to change: {} keys and {} buckets are as the setup file has them",
            setup.keys.len(),
            setup.buckets.len()
        ));
    } else {
        lines.extend(report.changes.iter().map(Change::line));
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::admin::{Rights, Role, StagedRole};
    use crate::fake::{ALL, FakeGarage, holds};
    use crate::setup_file::{Bucket, Key, MIN_CAPACITY, Parsed};

    /// A case's name, outcome and the writes it made.
    type Case = (&'static str, Result<Report, String>, Vec<String>);

    const SERVER: &str = "GK00000000000000000000beef";
    const SECRET: &str = "the-control-planes-secret";

    fn id(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn setup_with(nodes: bool) -> Setup {
        let mut text = String::new();
        for n in (1..=3).filter(|_| nodes) {
            writeln!(
                text,
                "[[node]]\nname = \"garage-{n}\"\nid = \"{}\"\nzone = \"dc{n}\"\ncapacity = \"{n}G\"\n",
                id(n)
            )
            .unwrap_or_default();
        }
        let nodes = Parsed::parse(&text).map(|p| p.nodes).unwrap_or_default();
        Setup {
            nodes,
            keys: vec![Key {
                name: "cicada".into(),
                id: SERVER.into(),
                secret: SECRET.into(),
            }],
            buckets: vec![Bucket {
                name: "cicada".into(),
                grants: vec![("cicada".into(), ALL)],
            }],
        }
    }

    fn quick() -> Timing {
        Timing {
            wait: Duration::from_millis(200),
            poll: Duration::from_millis(1),
            redial: Duration::ZERO,
        }
    }

    fn role(n: u8) -> Role {
        Role {
            id: id(n),
            zone: format!("dc{n}"),
            capacity: Some(u64::from(n) * 1_000_000_000),
        }
    }

    fn laid_out() -> Layout {
        Layout {
            version: 1,
            roles: vec![role(1), role(2), role(3)],
            staged_role_changes: Vec::new(),
        }
    }

    fn healthy(nodes: usize) -> Health {
        Health {
            status: "healthy".into(),
            storage_nodes: nodes,
            storage_nodes_up: nodes,
            partitions: 256,
            partitions_quorum: 256,
        }
    }

    // The first node of a fresh cluster dials the other two, stages the
    // file's three roles and applies them as the first layout, then, with a
    // write quorum, sets up the keys and buckets. A rerun applies no layout
    // and writes no key, bucket or right.
    // [spec:ars:req:garage.setup.cluster/test]
    #[test]
    fn the_first_node_lays_the_cluster_out_once() -> Result<(), String> {
        struct LaidOut {
            first: Result<Report, String>,
            writes: Vec<String>,
            roles: Vec<Role>,
            server: Rights,
            again: Result<Report, String>,
            again_writes: Vec<String>,
            again_text: String,
        }
        fn lay_out_twice() -> LaidOut {
            let garage = FakeGarage::node(&id(1));
            garage.health_is(healthy(3));
            let setup = setup_with(true);
            let first = converge(&garage, &setup, 3901, quick());
            let writes = garage.writes.borrow().clone();
            let bucket = garage.bucket_id("cicada").unwrap_or_default();
            let again = converge(&garage, &setup, 3901, quick());
            let again_text = again
                .as_ref()
                .map(|report| render(report, &setup))
                .unwrap_or_default();
            let again_writes = garage.writes.borrow()[writes.len()..].to_vec();
            LaidOut {
                first,
                roles: garage.layout.borrow().roles.clone(),
                server: garage.rights_of(&bucket, SERVER),
                writes,
                again,
                again_writes,
                again_text,
            }
        }
        fn laid_out_once(
            LaidOut {
                first,
                writes,
                roles,
                server,
                again,
                again_writes,
                again_text,
            }: LaidOut,
        ) -> Result<(), String> {
            let first = first?;
            holds(
                first.leads && first.applied && first.layout == 1 && first.changes.len() == 3,
                format!("the first run: {first:?}"),
            )?;
            holds(
                first.reached == ["garage-2", "garage-3"],
                format!("reached {:?}", first.reached),
            )?;
            let opening = [
                format!("connect {}@garage-2:3901 {}@garage-3:3901", id(2), id(3)),
                format!(
                    "stage {}/dc1/1000000000 {}/dc2/2000000000 {}/dc3/3000000000",
                    id(1),
                    id(2),
                    id(3)
                ),
                "apply 1".to_string(),
            ];
            holds(
                writes.get(..3) == Some(&opening[..]),
                format!("the writes: {writes:?}"),
            )?;
            holds(
                roles == [role(1), role(2), role(3)],
                format!("the layout: {roles:?}"),
            )?;
            holds(server == ALL, format!("the key: {server:?}"))?;
            let again = again?;
            holds(
                !again.applied && again.changes.is_empty(),
                format!("the rerun: {again:?}"),
            )?;
            holds(
                again_writes.iter().all(|w| w.starts_with("connect")),
                format!("the rerun wrote {again_writes:?}"),
            )?;
            holds(
                again_text.contains("layout version 1 is the setup file's")
                    && again_text.contains("nothing to change: 1 keys and 1 buckets"),
                again_text,
            )
        }
        laid_out_once(lay_out_twice())
    }

    // Any other node waits until the first node's layout reaches it, and a
    // write quorum, then ends without a layout, key or bucket of its own
    // making. A node it could not reach is dialed again while it waits.
    // [spec:ars:req:garage.setup.cluster/test]
    #[test]
    fn the_other_nodes_join_the_first_nodes_layout() -> Result<(), String> {
        struct Joined {
            report: Result<Report, String>,
            writes: Vec<String>,
            bucket: Option<String>,
            text: String,
        }
        fn join() -> Joined {
            let garage = FakeGarage::node(&id(3));
            garage.unreachable.borrow_mut().insert("garage-1".into());
            garage.layout_after(3, laid_out());
            garage.health_is(Health {
                status: "degraded".into(),
                storage_nodes_up: 2,
                ..healthy(3)
            });
            let timing = Timing {
                wait: Duration::from_secs(5),
                ..quick()
            };
            let setup = setup_with(true);
            let report = converge(&garage, &setup, 3901, timing);
            let text = report
                .as_ref()
                .map(|report| render(report, &setup))
                .unwrap_or_default();
            Joined {
                report,
                writes: garage.writes.borrow().clone(),
                bucket: garage.bucket_id("cicada"),
                text,
            }
        }
        fn joined_without_writing(
            Joined {
                report,
                writes,
                bucket,
                text,
            }: Joined,
        ) -> Result<(), String> {
            let report = report?;
            holds(
                !report.leads && !report.applied && report.layout == 1,
                format!("{report:?}"),
            )?;
            holds(
                report.reached == ["garage-2"] && report.unreached.contains_key("garage-1"),
                format!("reached {:?}, not {:?}", report.reached, report.unreached),
            )?;
            holds(
                writes.iter().all(|w| w.starts_with("connect")),
                format!("{writes:?}"),
            )?;
            holds(
                writes.iter().filter(|w| w.contains("@garage-1:")).count() > 1,
                format!("garage-1 was not dialed again: {writes:?}"),
            )?;
            holds(bucket.is_none(), format!("made a bucket {bucket:?}"))?;
            holds(
                text.contains("garage-1 (0101010101010101) sets up")
                    && text.contains("2 of 3 storage nodes up (degraded)"),
                text,
            )
        }
        joined_without_writing(join())
    }

    // A node whose ID the file does not list, a layout Garage holds that is
    // not the file's, and changes staged for other nodes before the first
    // layout are each refused before any change to a layout, key or bucket;
    // a cluster that never gets a write quorum fails once the wait is over,
    // naming the nodes it did not reach, with no key made.
    // [spec:ars:req:garage.setup.cluster/test]
    #[test]
    fn a_foreign_layout_or_no_quorum_writes_nothing() -> Result<(), String> {
        struct Refusals {
            cases: Vec<Case>,
        }
        fn refuse() -> Refusals {
            let stranger = FakeGarage::node(&id(9));
            let moved = FakeGarage::node(&id(1));
            let mut layout = laid_out();
            layout.roles[1].zone = "dc9".into();
            *moved.layout.borrow_mut() = layout;
            moved.health_is(healthy(3));
            let staged = FakeGarage::node(&id(1));
            staged
                .layout
                .borrow_mut()
                .staged_role_changes
                .push(StagedRole {
                    id: id(9),
                    zone: Some("dc9".into()),
                    capacity: Some(MIN_CAPACITY),
                    remove: false,
                });
            let alone = FakeGarage::node(&id(1));
            alone
                .unreachable
                .borrow_mut()
                .extend(["garage-2".into(), "garage-3".into()]);
            alone.health_is(Health {
                status: "unavailable".into(),
                storage_nodes_up: 1,
                partitions_quorum: 0,
                ..healthy(3)
            });
            let mut cases = Vec::new();
            for (says, garage) in [
                ("is not one of the nodes", &stranger),
                ("garage-2 is in zone dc9", &moved),
                ("staged layout change", &staged),
                ("no write quorum (1 of 3", &alone),
            ] {
                let outcome = converge(garage, &setup_with(true), 3901, quick());
                cases.push((says, outcome, garage.writes.borrow().clone()));
            }
            Refusals { cases }
        }
        fn refused_unchanged(Refusals { cases }: Refusals) -> Result<(), String> {
            for (says, outcome, writes) in cases {
                let error = outcome.err().unwrap_or_default();
                holds(error.contains(says), format!("{says}: {error:?}"))?;
                let laid_out = says.starts_with("no write quorum");
                holds(
                    writes.iter().all(|w| {
                        w.starts_with("connect")
                            || (laid_out && (w.starts_with("stage") || w.starts_with("apply")))
                    }),
                    format!("{says} wrote {writes:?}"),
                )?;
                if laid_out {
                    holds(
                        error.contains("not reached: garage-2, garage-3"),
                        format!("no quorum: {error:?}"),
                    )?;
                }
            }
            Ok(())
        }
        refused_unchanged(refuse())
    }

    // A single node dials nobody and writes no layout: it waits for the
    // layout Garage's single-node setup applies, refuses one that holds
    // other nodes, and sets up the keys and buckets once it has a quorum.
    // [spec:ars:req:garage.setup.single/test]
    #[test]
    fn a_single_node_sets_its_keys_up_alone() -> Result<(), String> {
        struct Alone {
            report: Result<Report, String>,
            writes: Vec<String>,
            server: Rights,
            text: String,
            in_a_cluster: Result<Report, String>,
            in_a_cluster_writes: Vec<String>,
        }
        fn run_alone() -> Alone {
            let garage = FakeGarage::node(&id(1));
            garage.layout_after(
                2,
                Layout {
                    version: 1,
                    roles: vec![role(1)],
                    staged_role_changes: Vec::new(),
                },
            );
            garage.health_is(healthy(1));
            let setup = setup_with(false);
            let report = converge(&garage, &setup, 3901, quick());
            let text = report
                .as_ref()
                .map(|report| render(report, &setup))
                .unwrap_or_default();
            let bucket = garage.bucket_id("cicada").unwrap_or_default();
            let clustered = FakeGarage::node(&id(1));
            *clustered.layout.borrow_mut() = laid_out();
            clustered.health_is(healthy(3));
            let in_a_cluster = converge(&clustered, &setup, 3901, quick());
            Alone {
                report,
                writes: garage.writes.borrow().clone(),
                server: garage.rights_of(&bucket, SERVER),
                text,
                in_a_cluster,
                in_a_cluster_writes: clustered.writes.borrow().clone(),
            }
        }
        fn alone_with_its_keys(
            Alone {
                report,
                writes,
                server,
                text,
                in_a_cluster,
                in_a_cluster_writes,
            }: Alone,
        ) -> Result<(), String> {
            let report = report?;
            holds(
                report.leads && !report.applied && report.node.is_none() && report.layout == 1,
                format!("{report:?}"),
            )?;
            holds(
                !writes.iter().any(|w| {
                    w.starts_with("connect") || w.starts_with("stage") || w.starts_with("apply")
                }),
                format!("{writes:?}"),
            )?;
            holds(server == ALL, format!("the key: {server:?}"))?;
            holds(
                text.contains("runs alone") && text.contains("holds this node alone"),
                text,
            )?;
            let error = in_a_cluster.err().unwrap_or_default();
            holds(
                error.contains("rather than this node, 0101010101010101, alone"),
                format!("in a cluster: {error:?}"),
            )?;
            holds(
                in_a_cluster_writes.is_empty(),
                format!("in a cluster wrote {in_a_cluster_writes:?}"),
            )
        }
        alone_with_its_keys(run_alone())
    }
}
