use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use arsonist_mesh::link::{PathKind, PeerLink};

use bytes::Bytes;

use super::keeper::loses;
use super::*;
use crate::mesh::run::table_of;
use crate::stack::Stack;
use crate::stack::address::{ADDRESSES_FILE, Assignments};
use crate::stack::boots::{RUN_LOCK, unit_dir};
use crate::stack::live::{LIVE_FILE, MemberState};
use crate::stack::networks::{DIRECTORY_FILE, RemoteMembers};
use crate::stack::testing::{DIGEST, chain, network_host, temp_dir};

const LISTS: &str = "[networks.fdb.names]\n\
    db = [\"db.arson-1\", \"db.arson-2\", \"db.arson-3\"]\n\
    spare = [\"db.arson-3\"]\n\
    one = \"db.arson-1\"\n";

const NAME: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 14);
const HERE: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const TWO: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 17);
const THREE: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 33);

fn stack() -> Result<Stack> {
    let text = format!(
        "name = \"app\"\n[services.db]\nimage = \"x@{DIGEST}\"\nnetworks.fdb = {{ serve = [\"80/tcp\"], links = {{ db = [\"80/tcp\"] }} }}\n\
         [services.client]\nimage = \"x@{DIGEST}\"\nnetworks.fdb = {{ links = {{ db = [\"80/tcp\"] }} }}\n"
    );
    Stack::parse(&text, Path::new("/srv/stack.toml"))
}

/// arson-1 with [`LISTS`], whose own db is at [`HERE`] and whose peers'
/// are at [`TWO`] and [`THREE`]; nothing runs anywhere.
fn host() -> Result<(Balance, Files)> {
    let config = network_host(LISTS);
    let table = Arc::new(table_of(&config)?);
    let stack = stack()?;
    let mut assignments = Assignments::default();
    assignments.register(&stack, config.stacks()?.subnet)?;
    assignments.register_members(&stack, &config.network_blocks())?;
    let failures = assignments.assign_names(&config, &[stack]);
    ensure!(failures.is_empty(), "{failures:?}");
    let remote = [("db.arson-2", TWO), ("db.arson-3", THREE)]
        .into_iter()
        .map(|(name, address)| Ok((name.parse()?, address)))
        .collect::<Result<_>>()?;
    let files = Files {
        assignments,
        remote: RemoteMembers::from([("fdb".to_string(), remote)]),
    };
    Ok((Balance::new(&config, table), files))
}

fn states(list: &[(&str, MemberState)]) -> Result<States> {
    let members = list.iter().map(|(name, state)| Ok((name.parse()?, *state)));
    let members = members.collect::<Result<_>>()?;
    Ok(States::from([("fdb".to_string(), members)]))
}

/// How db's members are on arson-1, and the rules for it.
struct Seen {
    how: Vec<String>,
    rules: NameRules,
}

/// `own`, `two` and `three` are how each host's db is; `cut` the peers that
/// cannot be reached, by index.
fn see(
    held: &mut Held,
    now: Instant,
    own: Option<MemberState>,
    [two, three]: [Option<MemberState>; 2],
    cut: &[(usize, Reason)],
) -> Result<Seen> {
    let (balance, files) = host()?;
    let told = |name: &str, state: Option<MemberState>| match state {
        Some(state) => states(&[(name, state)]),
        None => Ok(States::new()),
    };
    let peers = [told("db.arson-2", two)?, told("db.arson-3", three)?];
    let sights = balance.see(
        &files,
        &told("db.arson-1", own)?,
        &peers,
        &|_, peer| match cut.iter().find(|(p, _)| *p == peer) {
            Some((_, reason)) => Err(*reason),
            None => Ok(()),
        },
    );
    let report = balance.report(&files, &sights).remove(0);
    ensure!(report.name == "db" && report.address == Some(NAME));
    let mut rules = balance.rules(&files, &sights, held, now);
    // No unit links to `spare`, so it has no address and no rules.
    ensure!(rules.len() == 1, "{rules:?}");
    let how = report.members.into_iter();
    Ok(Seen {
        how: how
            .map(|m| m.why.unwrap_or_else(|| "live".into()))
            .collect(),
        rules: rules.remove(0),
    })
}

// [spec:ars:def:network.balanced.live-member/test]
// [spec:ars:req:network.balanced.status/test]
#[test]
fn each_member_is_live_or_says_why() -> Result<()> {
    use MemberState::*;
    struct Hosts {
        all_live: Seen,
        none_known: Seen,
        ailing: Seen,
        unreachable: Seen,
    }
    fn look() -> Hosts {
        let look = || -> Result<Hosts> {
            let now = Instant::now();
            let see = |own, others, cut: &[_]| see(&mut Held::default(), now, own, others, cut);
            Ok(Hosts {
                all_live: see(Some(Live), [Some(Live); 2], &[])?,
                none_known: see(Some(Stopped), [None, Some(Unfollowed)], &[])?,
                ailing: see(Some(Starting), [Some(Failing), Some(Stopping)], &[])?,
                unreachable: see(
                    Some(Failing),
                    [Some(Live); 2],
                    &[(0, Reason::RelayOnDirect), (1, Reason::NoConnection)],
                )?,
            })
        };
        look().expect("the set-up")
    }
    fn check(
        Hosts {
            all_live,
            none_known,
            ailing,
            unreachable,
        }: Hosts,
    ) -> Result<()> {
        ensure!(all_live.how == ["live"; 3], "{:?}", all_live.how);
        let rules = &all_live.rules;
        ensure!(rules.here == [HERE] && rules.elsewhere == [TWO, THREE]);
        ensure!(rules.own == [HERE] && rules.kept == [HERE, TWO, THREE]);
        let unfollowed =
            "running since before a balanced name listed it; restart it to have it checked";
        ensure!(
            none_known.how == ["not running", "arson-2 has not said how it is", unfollowed],
            "{:?}",
            none_known.how
        );
        ensure!(none_known.rules.kept == [THREE], "{:?}", none_known.rules);
        ensure!(
            ailing.how == ["not ready yet", "its ready check fails", "stopping"],
            "{:?}",
            ailing.how
        );
        // A failing or stopping member keeps its connections and gets none.
        let rules = &ailing.rules;
        ensure!(rules.here.is_empty() && rules.elsewhere.is_empty());
        ensure!(rules.kept == [TWO, THREE], "{rules:?}");
        ensure!(
            unreachable.how
                == [
                    "its ready check fails",
                    "only a relay path to arson-2, on a direct network",
                    "no path to arson-3",
                ],
            "{:?}",
            unreachable.how
        );
        ensure!(unreachable.rules.kept == [HERE], "{:?}", unreachable.rules);
        Ok(())
    }
    check(look())
}

// [spec:ars:req:network.balanced.lost/test]
#[test]
fn a_lost_host_has_a_second_of_grace() -> Result<()> {
    use MemberState::*;
    struct Kept {
        at_start: Vec<Ipv4Addr>,
        after_start: Vec<Ipv4Addr>,
        lost: Vec<Ipv4Addr>,
        reconnected: Vec<Ipv4Addr>,
        still_lost: Vec<Ipv4Addr>,
        stopped: Vec<Ipv4Addr>,
        mesh_stopping: Vec<Ipv4Addr>,
    }
    fn follow() -> Kept {
        let follow = || -> Result<Kept> {
            let t0 = Instant::now();
            let at = |ms| t0 + Duration::from_millis(ms);
            let gone = [(0, Reason::NoConnection), (1, Reason::NoConnection)];
            let mut held = Held::starting(t0);
            let mut kept = |ms, others, cut: &[_]| {
                see(&mut held, at(ms), Some(Live), others, cut).map(|seen| seen.rules.kept)
            };
            let live = [Some(Live); 2];
            Ok(Kept {
                at_start: kept(500, [None; 2], &gone)?,
                after_start: kept(1_000, [None; 2], &gone)?,
                lost: {
                    kept(5_000, live, &[])?;
                    kept(5_999, live, &gone[..1])?
                },
                // Connected again, and yet to say how its member is.
                reconnected: kept(5_999, [None, Some(Live)], &[])?,
                still_lost: kept(6_000, live, &gone[..1])?,
                stopped: kept(6_001, [Some(Stopped), Some(Live)], &[])?,
                mesh_stopping: see(&mut Held::default(), t0, Some(Live), live, &gone)?
                    .rules
                    .kept,
            })
        };
        follow().expect("the set-up")
    }
    fn check(
        Kept {
            at_start,
            after_start,
            lost,
            reconnected,
            still_lost,
            stopped,
            mesh_stopping,
        }: Kept,
    ) -> Result<()> {
        let all = [HERE, TWO, THREE];
        ensure!(at_start == all, "{at_start:?}");
        ensure!(after_start == [HERE], "{after_start:?}");
        ensure!(
            lost == all && reconnected == all,
            "{lost:?} {reconnected:?}"
        );
        ensure!(still_lost == [HERE, THREE], "{still_lost:?}");
        ensure!(stopped == [HERE, THREE], "{stopped:?}");
        ensure!(mesh_stopping == [HERE], "{mesh_stopping:?}");
        Ok(())
    }
    check(follow())
}

// [spec:ars:req:network.balanced.choice+1/test]
// [spec:ars:req:network.balanced.lost/test]
#[test]
fn the_table_sends_connections_to_live_members() -> Result<()> {
    struct Tables {
        all_live: String,
        only_others: String,
        none: String,
        no_names: String,
    }
    fn write() -> Tables {
        let name = |here: &[Ipv4Addr], elsewhere: &[Ipv4Addr]| {
            rules::ruleset(&[NameRules {
                address: NAME,
                here: here.to_vec(),
                elsewhere: elsewhere.to_vec(),
                kept: [here, elsewhere].concat(),
                own: vec![HERE],
            }])
        };
        Tables {
            all_live: name(&[HERE], &[TWO, THREE]),
            only_others: name(&[], &[TWO]),
            none: name(&[], &[]),
            no_names: rules::ruleset(&[]),
        }
    }
    fn check(
        Tables {
            all_live,
            only_others,
            none,
            no_names,
        }: Tables,
    ) -> Result<()> {
        let answer = r#"iifname "arsvc*" ip daddr { 10.77.0.14 } meta l4proto tcp ct state new reject with tcp reset"#;
        let choose = chain(&all_live, "choose");
        ensure!(
            choose
                == [
                    r#"iifname "arsvc*" ip saddr 10.77.0.2 ip daddr 10.77.0.14 meta l4proto tcp dnat to numgen random mod 2 map { 0 : 10.77.0.17, 1 : 10.77.0.33 }"#,
                    r#"iifname "arsvc*" ip daddr 10.77.0.14 meta l4proto tcp dnat to 10.77.0.2"#,
                ],
            "{choose:#?}"
        );
        let gone = chain(&all_live, "gone");
        ensure!(
            gone == [
                "ct original ip daddr 10.77.0.14 ct direction original ip daddr != { 10.77.0.14, 10.77.0.2, 10.77.0.17, 10.77.0.33 } meta l4proto tcp reject with tcp reset",
                answer,
            ],
            "{gone:#?}"
        );
        let stray = chain(&all_live, "stray");
        ensure!(stray == ["ip saddr { 10.77.0.14 } notrack"], "{stray:?}");
        let choose = chain(&only_others, "choose");
        ensure!(
            choose
                .iter()
                .all(|rule| rule.ends_with("dnat to 10.77.0.17"))
        );
        // Left for the chain `gone` to refuse.
        let choose = chain(&none, "choose");
        ensure!(choose.iter().all(|rule| rule.ends_with("tcp accept")));
        ensure!(chain(&none, "gone")[1] == answer, "{none}");
        let removed = "table ip arsonist_balance\ndelete table ip arsonist_balance\n";
        ensure!(no_names == removed, "{no_names}");
        Ok(())
    }
    check(write())
}

// [spec:ars:req:network.balanced.failover/test]
// [spec:ars:req:network.balanced.live/test]
#[test]
fn own_states_need_no_stacks_lock() -> Result<()> {
    struct Read {
        nothing: States,
        live: States,
        released: States,
        mode: u32,
    }
    fn read() -> Read {
        let read = || -> Result<Read> {
            let (mut balance, files) = host()?;
            let state = temp_dir("balance-files");
            let lock = crate::stack::StacksLock::acquire(&state)?;
            balance.stacks = stacks_dir(&state);
            let mut follow = Follow::default();
            follow.look(&balance.stacks);
            let nothing = balance.own_states(&follow.read);

            // The stacks lock stays held throughout, as a slow boot holds it.
            files.assignments.save(&lock)?;
            let dir = unit_dir(&balance.stacks, "app", "db");
            fs::create_dir_all(&dir)?;
            let running = fs::File::create(dir.join(RUN_LOCK))?;
            running.lock()?;
            fs::write(dir.join(LIVE_FILE), "live\n")?;
            follow.look(&balance.stacks);
            let live = balance.own_states(&follow.read);

            let mut assignments = files.assignments.clone();
            assignments.release("app");
            assignments.save(&lock)?;
            follow.look(&balance.stacks);
            let addresses = fs::metadata(balance.stacks.join(ADDRESSES_FILE))?;
            Ok(Read {
                nothing,
                live,
                released: balance.own_states(&follow.read),
                mode: addresses.permissions().mode() & 0o777,
            })
        };
        read().expect("the set-up")
    }
    fn check(
        Read {
            nothing,
            live,
            released,
            mode,
        }: Read,
    ) -> Result<()> {
        ensure!(nothing.is_empty(), "{nothing:?}");
        let expected = states(&[("db.arson-1", MemberState::Live)])?;
        ensure!(live == expected, "{live:?}");
        ensure!(released.is_empty(), "{released:?}");
        ensure!(mode == 0o600, "{mode:o}");
        Ok(())
    }
    check(read())
}

// [spec:ars:req:network.balanced.lost/test]
#[test]
fn only_a_lost_member_starts_the_search() -> Result<()> {
    struct Searches {
        found: Vec<(&'static str, bool)>,
    }
    fn compare() -> Searches {
        let compare = || -> Result<Searches> {
            let name = |kept: &[Ipv4Addr], here: &[Ipv4Addr]| NameRules {
                address: NAME,
                here: here.to_vec(),
                elsewhere: vec![],
                kept: kept.to_vec(),
                own: vec![],
            };
            let before = [name(&[HERE, TWO], &[HERE])];
            let first = before.first().context("a name")?;
            Ok(Searches {
                found: vec![
                    ("unchanged", loses(&before, &before)),
                    ("failing", loses(&before, &[name(&first.kept, &[])])),
                    (
                        "one more",
                        loses(&before, &[name(&[HERE, TWO, THREE], &[])]),
                    ),
                    ("one gone", loses(&before, &[name(&[HERE], &[HERE])])),
                    ("name gone", loses(&before, &[])),
                ],
            })
        };
        compare().expect("the set-up")
    }
    fn check(Searches { found }: Searches) -> Result<()> {
        let lost: Vec<_> = found.iter().filter(|(_, lost)| *lost).collect();
        ensure!(lost == [&("one gone", true)], "{found:?}");
        Ok(())
    }
    check(compare())
}

/// A link that carries fdb, network 0, alone.
struct Path0(PathKind);

impl PeerLink for Path0 {
    fn path(&self) -> Option<PathKind> {
        Some(self.0)
    }
    fn max_packet(&self) -> Option<usize> {
        Some(1414)
    }
    fn carries(&self, network: usize) -> bool {
        network == 0
    }
    fn send(&self, packets: &[Bytes]) -> usize {
        packets.len()
    }
}

// [spec:ars:def:network.balanced.live-member/test]
#[test]
fn only_a_usable_path_reaches_members() -> Result<()> {
    struct Paths {
        found: Vec<(&'static str, Result<(), Reason>)>,
    }
    fn look() -> Paths {
        let (balance, _) = host().expect("arson-1");
        // fdb is a direct network that all three hosts share.
        let reach = |network, peer| reach(&balance.table, &balance.links, network, peer);
        let mut found = vec![("never connected", reach(0, 0))];
        balance
            .links
            .set(0, Some(Arc::new(Path0(PathKind::Direct))));
        found.push(("direct", reach(0, 0)));
        found.push(("a network not agreed on", reach(1, 0)));
        found.push(("the other peer", reach(0, 1)));
        balance.links.set(0, Some(Arc::new(Path0(PathKind::Relay))));
        found.push(("a relay", reach(0, 0)));
        balance.links.set(0, None);
        found.push(("lost", reach(0, 0)));
        Paths { found }
    }
    fn check(Paths { found }: Paths) -> Result<()> {
        let expected = [
            ("never connected", Err(Reason::NoConnection)),
            ("direct", Ok(())),
            ("a network not agreed on", Err(Reason::NotCarried)),
            ("the other peer", Err(Reason::NoConnection)),
            ("a relay", Err(Reason::RelayOnDirect)),
            ("lost", Err(Reason::NoConnection)),
        ];
        ensure!(found == expected, "{found:?}");
        Ok(())
    }
    check(look())
}

// [spec:ars:syn:network.balanced/test]
#[test]
fn only_lists_on_this_hosts_networks_balance() -> Result<()> {
    struct Names {
        found: Vec<(usize, String, usize)>,
    }
    fn find() -> Names {
        // network_host's far lists arson-2 alone.
        let far = "[networks.far.names]\ngone = [\"x.arson-2\"]\n";
        let config = network_host(&format!("{LISTS}{far}"));
        let table = Arc::new(table_of(&config).expect("a table"));
        let names = Balance::new(&config, table).names.into_iter();
        Names {
            found: names
                .map(|n| (n.network, n.name, n.members.len()))
                .collect(),
        }
    }
    fn check(Names { mut found }: Names) -> Result<()> {
        found.sort();
        let expected = [(0, "db".to_string(), 3), (0, "spare".to_string(), 1)];
        ensure!(found == expected, "{found:?}");
        Ok(())
    }
    check(find())
}

// [spec:ars:req:network.balanced.failover/test]
#[test]
fn a_broken_file_keeps_the_last_reading() -> Result<()> {
    struct Readings {
        first: Files,
        broken: Files,
        warned: String,
        mended: Files,
    }
    fn read() -> Readings {
        let read = || -> Result<Readings> {
            let stacks = temp_dir("balance-broken");
            let (_, files) = host()?;
            let mut follow = Follow::default();
            let addresses = serde_json::to_string(&files.assignments)?;
            fs::write(stacks.join(ADDRESSES_FILE), &addresses)?;
            follow.look(&stacks);
            let first = follow.read.clone();
            fs::write(stacks.join(DIRECTORY_FILE), "{ \"fdb\":")?;
            follow.look(&stacks);
            let (broken, warned) = (follow.read.clone(), follow.failed.clone());
            let remote = serde_json::to_string(&files.remote)?;
            fs::write(stacks.join(DIRECTORY_FILE), remote)?;
            follow.look(&stacks);
            ensure!(follow.read == files && follow.failed.is_empty());
            Ok(Readings {
                first,
                broken,
                warned,
                mended: follow.read,
            })
        };
        read().expect("the set-up")
    }
    fn check(
        Readings {
            first,
            broken,
            warned,
            mended,
        }: Readings,
    ) -> Result<()> {
        ensure!(first.remote.is_empty() && broken == first, "{broken:?}");
        ensure!(warned.contains("directory.json"), "{warned}");
        ensure!(mended.remote["fdb"].len() == 2, "{:?}", mended.remote);
        Ok(())
    }
    check(read())
}
