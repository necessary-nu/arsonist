use super::*;

fn offer(entries: &[(&str, u8)]) -> Vec<(String, [u8; 32])> {
    entries
        .iter()
        .map(|(n, d)| (n.to_string(), [*d; 32]))
        .collect()
}

// [spec:ars:req:network.agreement/test]
#[test]
fn hellos_round_trip() {
    let hello = Hello {
        boot: 0x0123_4567_89ab_cdef,
        wireguard: None,
        networks: offer(&[("fdb", 1), ("garage", 0xfe)]),
    };
    let bytes = hello.encode();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.starts_with("arsonist-mesh 1\nboot 0123456789abcdef\nnetwork fdb 0101"));
    assert_eq!(Hello::decode(&bytes).unwrap(), hello);
    let empty = Hello {
        boot: 0,
        wireguard: None,
        networks: vec![],
    };
    assert_eq!(Hello::decode(&empty.encode()).unwrap(), empty);
}

#[test]
fn malformed_hellos_are_refused() {
    let good = String::from_utf8(
        Hello {
            boot: 7,
            wireguard: None,
            networks: offer(&[("fdb", 1)]),
        }
        .encode(),
    )
    .unwrap();
    let digest = "01".repeat(32);
    let cases = [
        good.replace("arsonist-mesh 1", "arsonist-mesh 2"),
        good.replace("boot ", "boat "),
        good.replace("boot 0000000000000007", "boot 7"),
        good.replace(&digest, &digest[2..]),
        good.replace(&digest, &digest.to_uppercase().replace('0', "A")),
        good.replace("network fdb", "network  fdb"),
        good.replace("network fdb", "net fdb"),
        format!("{good}network fdb {digest}\n"),
        format!("{good}extra\n"),
        format!("{good}network x {digest} y\n"),
        String::new(),
    ];
    for text in cases {
        assert!(Hello::decode(text.as_bytes()).is_err(), "{text:?}");
    }
    assert!(Hello::decode(&[0xff, 0xfe]).is_err());
    assert!(Hello::decode(&vec![b'a'; MAX_HELLO + 1]).is_err());
}

// [spec:ars:req:network.wireguard/test]
#[test]
fn hellos_carry_the_wireguard_key_and_port() {
    let hello = Hello {
        boot: 9,
        wireguard: Some(WireGuard {
            public_key: [0xab; 32],
            port: 7844,
        }),
        networks: offer(&[("fdb", 1)]),
    };
    let text = String::from_utf8(hello.encode()).unwrap();
    let key = "ab".repeat(32);
    assert!(text.contains(&format!(
        "\nboot 0000000000000009\nwireguard {key} 7844\nnetwork fdb "
    )));
    assert_eq!(Hello::decode(text.as_bytes()).unwrap(), hello);
    let line = format!("wireguard {key} 7844\n");
    let cases = [
        text.replace(&line, &format!("wireguard {} 7844\n", &key[2..])),
        text.replace(&line, &format!("wireguard {key} 0\n")),
        text.replace(&line, &format!("wireguard {key} 07844\n")),
        text.replace(&line, &format!("wireguard {key} 65536\n")),
        text.replace(&line, &format!("wireguard {key}\n")),
        text.replace(&line, &format!("wireguard {key} 7844 x\n")),
        text.replace(&line, &format!("wireguard  {key} 7844\n")),
        // Only once, and only before the networks.
        format!("{text}{line}"),
        text.replace(&line, "") + &line,
    ];
    for case in cases {
        assert!(Hello::decode(case.as_bytes()).is_err(), "{case:?}");
    }
}

// [spec:ars:req:network.agreement/test]
#[test]
fn only_networks_both_define_alike_are_carried() {
    let ours = offer(&[("fdb", 1), ("garage", 2), ("spare", 3)]);
    let theirs = offer(&[("spare", 3), ("garage", 9), ("logs", 4)]);
    let agreement = agree(&ours, &theirs);
    assert_eq!(agreement.carried, ["spare"]);
    assert_eq!(
        agreement.refused,
        [
            ("fdb".to_string(), Disagreement::PeerLacks),
            ("garage".to_string(), Disagreement::Differs),
            ("logs".to_string(), Disagreement::WeLack),
        ]
    );
    // Each side reaches the mirror image of the other's verdict.
    let back = agree(&theirs, &ours);
    assert_eq!(back.carried, ["spare"]);
    assert!(
        back.refused
            .contains(&("fdb".to_string(), Disagreement::WeLack))
    );
    assert!(agree(&[], &[]).refused.is_empty());
    assert!(Disagreement::Differs.to_string().contains("differently"));
}
