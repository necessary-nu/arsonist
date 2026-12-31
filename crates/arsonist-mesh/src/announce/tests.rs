use anyhow::ensure;

use super::*;

fn name(text: &str) -> MemberName {
    text.parse().unwrap()
}

fn entry(address: &str, serve: &[&str]) -> Entry {
    Entry {
        address: address.parse().unwrap(),
        serve: serve.iter().map(|p| p.parse().unwrap()).collect(),
    }
}

/// arson-2's blocks in fdb and spare, the networks a host carries with it.
fn arson_2() -> BTreeMap<String, Subnet> {
    [("fdb", "10.77.0.16/28"), ("spare", "10.79.0.16/28")]
        .into_iter()
        .map(|(n, b)| (n.to_string(), b.parse().unwrap()))
        .collect()
}

fn accept_from_arson_2(message: &str) -> Accepted {
    let blocks = arson_2();
    let from = Announcer {
        host: "arson-2",
        blocks: &blocks,
    };
    accept(message.as_bytes(), &from).unwrap()
}

// [spec:ars:req:network.directory/test]
#[test]
fn announcements_round_trip_with_their_ports() {
    let mut announced = Announcement::new();
    let fdb = announced.entry("fdb".into()).or_default();
    fdb.insert(
        name("fdb.arson-2"),
        entry("10.77.0.17", &["4500/tcp", "4500/udp"]),
    );
    fdb.insert(name("client.arson-2"), entry("10.77.0.18", &[]));
    announced
        .entry("spare".into())
        .or_default()
        .insert(name("s3.arson-2"), entry("10.79.0.30", &["3901/tcp"]));
    announced.insert("empty".into(), Members::new());
    let (message, omitted) = encode(&announced, &States::new());
    assert_eq!(omitted, 0);
    let text = String::from_utf8(message).unwrap();
    assert_eq!(
        text,
        "arsonist-directory 1\nnetwork fdb\nmember client.arson-2 10.77.0.18\n\
         member fdb.arson-2 10.77.0.17 4500/tcp 4500/udp\n\
         network spare\nmember s3.arson-2 10.79.0.30 3901/tcp\n"
    );
    let accepted = accept_from_arson_2(&text);
    announced.remove("empty");
    assert_eq!(accepted.members, announced);
    assert_eq!(accepted.refused_count, 0);
    let (empty, _) = encode(&Announcement::new(), &States::new());
    assert!(
        accept_from_arson_2(std::str::from_utf8(&empty).unwrap())
            .members
            .is_empty()
    );
}

// [spec:ars:req:network.directory/test]
#[test]
fn forged_entries_are_refused_and_others_kept() {
    let message = "arsonist-directory 1\n\
        network fdb\n\
        member fdb.arson-2 10.77.0.17 4500/tcp\n\
        member forged.arson-1 10.77.0.18\n\
        member outside.arson-2 10.77.0.34\n\
        member first.arson-2 10.77.0.16\n\
        member last.arson-2 10.77.0.31\n\
        member fdb.arson-2 10.77.0.19\n\
        member twin.arson-2 10.77.0.17\n\
        network logs\n\
        member logs.arson-2 10.78.0.18\n\
        network spare\n\
        member s3.arson-2 10.79.0.20 3901/tcp\n";
    let accepted = accept_from_arson_2(message);
    let kept: Vec<String> = accepted
        .members
        .iter()
        .flat_map(|(n, m)| m.keys().map(move |k| format!("{n} {k}")))
        .collect();
    assert_eq!(kept, ["fdb fdb.arson-2", "spare s3.arson-2"]);
    assert_eq!(accepted.refused_count, 7);
    let refused = accepted.refused.join("\n");
    for why in [
        "forged.arson-1 on network fdb: the name is not under arson-2",
        "outside.arson-2 at 10.77.0.34 on network fdb: not a member address of arson-2's block 10.77.0.16/28",
        "first.arson-2 at 10.77.0.16",
        "last.arson-2 at 10.77.0.31",
        "fdb.arson-2 on network fdb: named twice",
        "twin.arson-2 on network fdb: 10.77.0.17 is fdb.arson-2's already",
        "logs.arson-2 on network logs: the two hosts do not both carry it",
    ] {
        assert!(refused.contains(why), "{why} in {refused}");
    }
}

#[test]
fn malformed_lines_are_refused_alone() {
    let message = "arsonist-directory 1\n\
        member early.arson-2 10.77.0.17\n\
        network fdb\n\
        member a.arson-2 10.77.0.17 4500/sctp\n\
        member b.arson-2 10.77.0.300\n\
        member c.arson-2\n\
        member d 10.77.0.20\n\
        member e.arson-2  10.77.0.21\n\
        gossip\n\
        network\n\
        member f.arson-2 10.77.0.22\n\
        network fdb\n\
        member g.arson-2 10.77.0.23\n";
    let accepted = accept_from_arson_2(message);
    let kept: Vec<&MemberName> = accepted.members["fdb"].keys().collect();
    assert_eq!(kept, [&name("g.arson-2")]);
    assert_eq!(accepted.refused_count, 9);
    assert_eq!(accepted.refused.len(), MAX_REASONS);
    assert!(accepted.refused[0].contains("line 2: a member of no network"));
}

#[test]
fn messages_of_another_kind_are_refused_whole() {
    let blocks = arson_2();
    let from = Announcer {
        host: "arson-2",
        blocks: &blocks,
    };
    for message in [
        &b""[..],
        b"arsonist-directory 2\n",
        b"arsonist-mesh 1\nboot 0000000000000001\n",
        &[0xff, 0xfe],
    ] {
        assert!(accept(message, &from).is_err(), "{message:?}");
    }
    let long = format!("{MAGIC}\n{}", "#".repeat(MAX_MESSAGE));
    assert!(accept(long.as_bytes(), &from).is_err());
}

// [spec:ars:req:network.directory/test]
#[test]
fn entries_beyond_the_bound_are_not_kept() {
    let blocks: BTreeMap<String, Subnet> = [("big".to_string(), "10.0.0.0/8".parse().unwrap())]
        .into_iter()
        .collect();
    let from = Announcer {
        host: "arson-2",
        blocks: &blocks,
    };
    let mut announced = Announcement::new();
    let big = announced.entry("big".into()).or_default();
    for i in 1..=MAX_ENTRIES as u32 + 10 {
        let address = std::net::Ipv4Addr::from(0x0a00_0000 + i);
        big.insert(
            name(&format!("m{i}.arson-2")),
            entry(&address.to_string(), &[]),
        );
    }
    let (message, omitted) = encode(&announced, &States::new());
    assert_eq!(omitted, 10, "what does not fit is left out, not sent");
    assert!(message.len() <= MAX_MESSAGE);
    assert_eq!(
        accept(&message, &from).unwrap().members["big"].len(),
        MAX_ENTRIES
    );

    // A sender that ignores the bound has the excess refused.
    let mut text = String::from_utf8(message).unwrap();
    text += "member extra.arson-2 10.255.0.1\nmember more.arson-2 10.255.0.2\n";
    let accepted = accept(text.as_bytes(), &from).unwrap();
    assert_eq!(accepted.members["big"].len(), MAX_ENTRIES);
    assert_eq!(accepted.refused_count, 2);

    // Nor can ports make a message longer than the bound.
    let mut wide = Announcement::new();
    let ports: Vec<String> = (1..=u16::MAX)
        .flat_map(|p| [format!("{p}/tcp"), format!("{p}/udp")])
        .collect();
    let ports: Vec<&str> = ports.iter().map(String::as_str).collect();
    wide.entry("big".into())
        .or_default()
        .insert(name("wide.arson-2"), entry("10.0.0.1", &ports));
    let (message, omitted) = encode(&wide, &States::new());
    assert_eq!((omitted, message.len()), (1, MAGIC.len() + 1));
}

// [spec:ars:req:network.balanced.live/test]
#[test]
fn a_host_speaks_only_for_its_own_members() -> Result<()> {
    struct Heard {
        sent: String,
        states: States,
        refused: Vec<String>,
        round_trip: bool,
    }
    fn hear() -> Heard {
        let hear = || -> Result<Heard> {
            let mut states = States::new();
            let fdb = states.entry("fdb".into()).or_default();
            fdb.insert("a.arson-2".parse()?, MemberState::Live);
            fdb.insert("b.arson-2".parse()?, MemberState::Failing);
            let (message, _) = encode(&Announcement::new(), &states);
            let sent = String::from_utf8(message)?;
            let forged = [
                "state fdb a.arson-1 live",
                "state logs a.arson-2 live",
                "state fdb a.arson-2 lively",
                "state fdb a.arson-2",
            ];
            let accepted = accept_from_arson_2(&(sent.clone() + &forged.join("\n")));
            Ok(Heard {
                sent,
                round_trip: accepted.states == states,
                states: accepted.states,
                refused: accepted.refused,
            })
        };
        hear().expect("the set-up")
    }
    fn check(
        Heard {
            sent,
            states,
            refused,
            round_trip,
        }: Heard,
    ) -> Result<()> {
        ensure!(
            sent == "arsonist-directory 1\nstate fdb a.arson-2 live\nstate fdb b.arson-2 failing\n",
            "{sent}"
        );
        ensure!(round_trip, "{states:?}");
        let whys = [
            "a.arson-1 on network fdb: the name is not under arson-2",
            "a.arson-2 on network logs: the two hosts do not both carry it",
            "\"lively\" is not a member's state",
            "no state",
        ];
        ensure!(refused.len() == whys.len(), "{refused:?}");
        for (why, expected) in refused.iter().zip(whys) {
            ensure!(why.contains(expected), "{why}");
        }
        Ok(())
    }
    check(hear())
}

// [spec:ars:req:network.balanced.live/test]
#[test]
fn states_share_the_bound_on_entries() -> Result<()> {
    struct Bounded {
        omitted: usize,
        kept: usize,
        excess_refused: usize,
    }
    fn fill() -> Bounded {
        let state = |i: usize| (name(&format!("m{i}.arson-2")), MemberState::Live);
        let states = (0..MAX_ENTRIES + 3).map(state).collect();
        let states = States::from([("fdb".to_string(), states)]);
        let (message, omitted) = encode(&Announcement::new(), &states);
        let text = String::from_utf8(message).expect("text");
        let accepted = accept_from_arson_2(&(text + "state fdb extra.arson-2 live\n"));
        Bounded {
            omitted,
            kept: accepted.states["fdb"].len(),
            excess_refused: accepted.refused_count,
        }
    }
    fn check(
        Bounded {
            omitted,
            kept,
            excess_refused,
        }: Bounded,
    ) -> Result<()> {
        ensure!(omitted == 3, "{omitted}");
        ensure!(kept == MAX_ENTRIES, "{kept}");
        ensure!(excess_refused == 1, "{excess_refused}");
        Ok(())
    }
    check(fill())
}
