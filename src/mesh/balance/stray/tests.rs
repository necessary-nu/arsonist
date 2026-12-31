use anyhow::ensure;
use arsonist_mesh::packet::testing::valid;

use super::*;

/// A nested attribute holding `parts`.
fn nest(msg: &mut Msg, ty: u16, parts: &mut dyn FnMut(&mut Msg) -> Result<()>) -> Result<()> {
    let at = msg.begin(ty)?;
    parts(msg)?;
    msg.end(at);
    Ok(())
}

/// A conntrack entry as the kernel sends it, after its header.
fn entry(
    proto: u8,
    tuples: [(SocketAddrV4, SocketAddrV4); 2],
    state: Option<u8>,
) -> Result<Vec<u8>> {
    let mut msg = Msg::with_header(CT_GET, 0, 1, &[]);
    for (ty, (from, to)) in [CTA_TUPLE_ORIG, CTA_TUPLE_REPLY].into_iter().zip(tuples) {
        nest(&mut msg, ty, &mut |msg| {
            nest(msg, CTA_TUPLE_IP, &mut |msg| {
                msg.attr(CTA_IP_V4_SRC, &from.ip().octets())?;
                msg.attr(CTA_IP_V4_DST, &to.ip().octets())
            })?;
            nest(msg, CTA_TUPLE_PROTO, &mut |msg| {
                msg.attr(CTA_PROTO_NUM, &[proto])?;
                msg.attr(CTA_PROTO_SRC_PORT, &from.port().to_be_bytes())?;
                msg.attr(CTA_PROTO_DST_PORT, &to.port().to_be_bytes())
            })
        })?;
    }
    if let Some(state) = state {
        nest(&mut msg, CTA_PROTOINFO, &mut |msg| {
            nest(msg, CTA_PROTOINFO_TCP, &mut |msg| {
                msg.attr(CTA_PROTOINFO_TCP_STATE, &[state])
            })
        })?;
    }
    Ok(msg.finish()[16..].to_vec())
}

// [spec:ars:req:network.balanced.lost/test]
#[test]
fn only_open_connections_to_lost_members_count() -> Result<()> {
    struct Found {
        opened: Option<Opened>,
        lost: Vec<&'static str>,
    }
    fn find() -> Found {
        let find = || -> Result<Found> {
            let client: SocketAddrV4 = "10.78.0.2:40000".parse()?;
            let name: SocketAddrV4 = "10.78.0.14:3900".parse()?;
            let to = |member: &str| -> Result<_> { Ok(SocketAddrV4::new(member.parse()?, 3900)) };
            let (gone, kept) = (to("10.78.0.17")?, to("10.78.0.33")?);
            let other: SocketAddrV4 = "10.78.0.13:3900".parse()?;
            let opened = |member| [(client, name), (member, client)];
            let entries = [
                ("established", entry(PROTO_TCP, opened(gone), Some(3))?),
                ("closing", entry(PROTO_TCP, opened(gone), Some(4))?),
                ("in time wait", entry(PROTO_TCP, opened(gone), Some(7))?),
                ("closed", entry(PROTO_TCP, opened(gone), Some(8))?),
                ("to a kept member", entry(PROTO_TCP, opened(kept), Some(3))?),
                ("to no member", entry(PROTO_TCP, opened(name), Some(1))?),
                ("not TCP", entry(17, opened(gone), None)?),
                (
                    "to another address",
                    entry(PROTO_TCP, [(client, other), (gone, client)], Some(3))?,
                ),
                (
                    "cut short",
                    entry(PROTO_TCP, opened(gone), Some(3))?[..20].to_vec(),
                ),
            ];
            let rules = NameRules {
                address: *name.ip(),
                here: vec![],
                elsewhere: vec![*kept.ip()],
                kept: vec![*kept.ip()],
                own: vec![],
            };
            let names = BTreeMap::from([(rules.address, &rules)]);
            Ok(Found {
                opened: connection(&entries[0].1),
                lost: entries
                    .iter()
                    .filter(|(_, e)| connection(e).is_some_and(|opened| lost(&names, &opened)))
                    .map(|(what, _)| *what)
                    .collect(),
            })
        };
        find().expect("the set-up")
    }
    fn check(Found { opened, lost }: Found) -> Result<()> {
        let expected = Opened {
            client: "10.78.0.2:40000".parse()?,
            name: "10.78.0.14:3900".parse()?,
            member: "10.78.0.17".parse()?,
        };
        ensure!(opened == Some(expected), "{opened:?}");
        ensure!(lost == ["established", "closing"], "{lost:?}");
        Ok(())
    }
    check(find())
}

// [spec:ars:req:network.balanced.lost/test]
#[test]
fn a_stray_segment_comes_from_the_name() -> Result<()> {
    struct Segment {
        bytes: Vec<u8>,
    }
    fn make() -> Segment {
        let make = || -> Result<Segment> {
            let (name, client) = ("10.78.0.14:3900".parse()?, "10.78.0.2:40000".parse()?);
            Ok(Segment {
                bytes: stray_ack(name, client, 0x0102_0304, 0x0506_0708),
            })
        };
        make().expect("the set-up")
    }
    fn check(Segment { bytes }: Segment) -> Result<()> {
        ensure!(valid(&bytes), "{bytes:02x?}");
        ensure!(bytes[12..20] == [10, 78, 0, 14, 10, 78, 0, 2], "{bytes:?}");
        ensure!(bytes[20..24] == [0x0f, 0x3c, 0x9c, 0x40], "{bytes:02x?}");
        ensure!(bytes[24..32] == [1, 2, 3, 4, 5, 6, 7, 8], "{bytes:?}");
        // An acknowledgement and nothing else: no SYN, FIN or RST.
        ensure!(bytes[33] == 0x10, "{:#x}", bytes[33]);
        Ok(())
    }
    check(make())
}
