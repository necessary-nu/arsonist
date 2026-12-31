//! The routes to a peer's blocks through `arswg0`, added and taken away
//! over the kernel's routing netlink (`NETLINK_ROUTE`), asking for what
//! `ip route replace` and `ip route del` ask for, from the mesh's own
//! thread: a pair that falls back to the carriage waits for no process to
//! start before its routes move.

use std::ffi::CString;
use std::io;

use anyhow::{Context, Result};
use arsonist_base::net::Subnet;

use super::DEVICE;
use super::netlink::{Msg, Socket};
use crate::mesh::device::WIREGUARD_ROUTE_METRIC;

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
/// The length of `struct rtmsg`, which follows a routing request's
/// netlink header.
const RTMSG_LEN: usize = 12;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_METRICS: u16 = 8;
const RTAX_MTU: u16 = 2;

/// Routes `blocks`, a peer's, to the mesh's WireGuard device at
/// [`WIREGUARD_ROUTE_METRIC`] and `mtu`; again with another `mtu` when the
/// path's changes.
// [spec:ars:req:network.wireguard]
// [spec:ars:req:network.mtu]
pub fn up(blocks: &[Subnet], mtu: u32) -> Result<()> {
    let (mut socket, index) = open()?;
    for block in blocks {
        let seq = socket.next_seq();
        let request = request(seq, *block, index, WIREGUARD_ROUTE_METRIC, Some(mtu))?;
        socket.call(request, |_| {}).with_context(|| {
            format!("routing {block} to {DEVICE} at metric {WIREGUARD_ROUTE_METRIC}, MTU {mtu}")
        })?;
    }
    Ok(())
}

/// Takes the routes [`up`] added for `blocks` away, leaving those to the
/// mesh's TUN device. One already gone is no error.
// [spec:ars:req:network.wireguard]
pub fn down(blocks: &[Subnet]) -> Result<()> {
    let (mut socket, index) = open()?;
    let mut failed = None;
    for block in blocks {
        let seq = socket.next_seq();
        let request = request(seq, *block, index, WIREGUARD_ROUTE_METRIC, None)?;
        if let Err(e) = gone(socket.call(request, |_| {})) {
            let e = e.context(format!(
                "removing the route to {block} from {DEVICE} at metric {WIREGUARD_ROUTE_METRIC}"
            ));
            failed.get_or_insert(e);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// A routing netlink socket, and the index of the mesh's WireGuard device.
fn open() -> Result<(Socket, u32)> {
    let socket = Socket::with_protocol(libc::NETLINK_ROUTE, RTMSG_LEN)
        .and_then(|socket| socket.explain_refusals().map(|()| socket))
        .context("opening a routing netlink socket")?;
    let name = CString::new(DEVICE).expect("a device name without NUL");
    // SAFETY: `name` is a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("finding {DEVICE}"));
    }
    Ok((socket, index))
}

/// A request for the route to `block` through the device numbered `index`
/// at `metric`. With an MTU, what `ip route replace <block> dev <device>
/// metric <metric> mtu <mtu>` sends: a unicast route in the main table,
/// of scope link and protocol boot, added or put in place of the one there
/// at that metric. Without, what `ip route del <block> dev <device> metric
/// <metric>` sends, which takes away only that route.
// [spec:ars:req:network.wireguard]
// [spec:ars:req:network.mtu]
fn request(seq: u32, block: Subnet, index: u32, metric: u32, mtu: Option<u32>) -> Result<Msg> {
    let (ty, flags, protocol, scope, kind) = match mtu {
        Some(_) => (
            RTM_NEWROUTE,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            RTPROT_BOOT,
            RT_SCOPE_LINK,
            RTN_UNICAST,
        ),
        None => (RTM_DELROUTE, NLM_F_ACK, 0, RT_SCOPE_NOWHERE, 0),
    };
    // struct rtmsg: family, destination and source prefix lengths, TOS,
    // table, protocol, scope, type, and 32 bits of flags.
    let family = libc::AF_INET as u8;
    let header = [
        family,
        block.prefix(),
        0,
        0,
        RT_TABLE_MAIN,
        protocol,
        scope,
        kind,
        0,
        0,
        0,
        0,
    ];
    let mut m = Msg::with_header(ty, flags, seq, &header);
    m.attr(RTA_DST, &block.base().octets())?;
    m.attr(RTA_OIF, &index.to_ne_bytes())?;
    m.attr(RTA_PRIORITY, &metric.to_ne_bytes())?;
    if let Some(mtu) = mtu {
        let metrics = m.begin(RTA_METRICS)?;
        m.attr(RTAX_MTU, &mtu.to_ne_bytes())?;
        m.end(metrics);
    }
    Ok(m)
}

/// What taking a route away came to: one the kernel does not have (`ESRCH`,
/// which `ip` reports as "No such process") was gone already.
// [spec:ars:req:network.wireguard]
fn gone(removed: Result<()>) -> Result<()> {
    match removed {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::ESRCH) =>
        {
            Ok(())
        }
        removed => removed,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;
    use crate::mesh::wireguard::netlink::attrs;

    /// A finished request: its netlink header's type, flags and sequence
    /// number, its `struct rtmsg`, and its attributes.
    struct Parts {
        ty: u16,
        flags: u16,
        seq: u32,
        len: usize,
        sent: usize,
        rtmsg: Vec<u8>,
        found: Vec<(u16, Vec<u8>)>,
    }

    fn parts(m: Msg) -> Parts {
        let b = m.finish();
        Parts {
            ty: u16::from_ne_bytes(b[4..6].try_into().unwrap()),
            flags: u16::from_ne_bytes(b[6..8].try_into().unwrap()),
            seq: u32::from_ne_bytes(b[8..12].try_into().unwrap()),
            len: u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize,
            sent: b.len(),
            rtmsg: b[16..16 + RTMSG_LEN].to_vec(),
            found: attrs(&b[16 + RTMSG_LEN..])
                .map(|(t, v)| (t, v.to_vec()))
                .collect(),
        }
    }

    fn block() -> Subnet {
        "10.77.0.16/28".parse().unwrap()
    }

    /// The attributes both requests carry for `block()` through device 42
    /// at metric 10.
    fn named() -> [(u16, Vec<u8>); 3] {
        [
            (RTA_DST, vec![10, 77, 0, 16]),
            (RTA_OIF, 42u32.to_ne_bytes().to_vec()),
            (RTA_PRIORITY, 10u32.to_ne_bytes().to_vec()),
        ]
    }

    // [spec:ars:req:network.wireguard/test]
    // [spec:ars:req:network.mtu/test]
    #[test]
    fn added_routes_match_ip_route_replace() -> Result<()> {
        fn added() -> Parts {
            parts(request(7, block(), 42, 10, Some(8920)).expect("a request"))
        }
        fn check(
            Parts {
                ty,
                flags,
                seq,
                len,
                sent,
                rtmsg,
                found,
            }: Parts,
        ) -> Result<()> {
            ensure!(len == sent, "{len} {sent}");
            ensure!((ty, seq) == (RTM_NEWROUTE, 7), "{ty} {seq}");
            // NLM_F_REQUEST, NLM_F_ACK, NLM_F_REPLACE and NLM_F_CREATE.
            ensure!(flags == 0x1 | 0x4 | 0x100 | 0x400, "{flags:#x}");
            // AF_INET, /28, main table, protocol boot, scope link, unicast.
            ensure!(
                rtmsg == [2, 28, 0, 0, 254, 3, 253, 1, 0, 0, 0, 0],
                "{rtmsg:?}"
            );
            ensure!(found[..3] == named(), "{found:?}");
            ensure!(found.len() == 4 && found[3].0 == RTA_METRICS, "{found:?}");
            let metrics: Vec<_> = attrs(&found[3].1).collect();
            ensure!(
                metrics == [(RTAX_MTU, &8920u32.to_ne_bytes()[..])],
                "{metrics:?}"
            );
            Ok(())
        }
        check(added())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn deleting_names_the_device_and_metric_alone() -> Result<()> {
        fn deleted() -> Parts {
            parts(request(8, block(), 42, 10, None).expect("a request"))
        }
        fn check(
            Parts {
                ty,
                flags,
                seq,
                len,
                sent,
                rtmsg,
                found,
            }: Parts,
        ) -> Result<()> {
            ensure!(len == sent, "{len} {sent}");
            ensure!(
                (ty, flags, seq) == (RTM_DELROUTE, 0x1 | 0x4, 8),
                "{ty} {flags:#x} {seq}"
            );
            // No protocol, scope or type to match: any route to the block
            // through that device at that metric.
            ensure!(
                rtmsg == [2, 28, 0, 0, 254, 0, 255, 0, 0, 0, 0, 0],
                "{rtmsg:?}"
            );
            ensure!(found == named(), "{found:?}");
            Ok(())
        }
        check(deleted())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_route_already_gone_is_no_error() -> Result<()> {
        struct Removed {
            ok: Result<()>,
            gone: Result<()>,
            said_gone: Result<()>,
            down: Result<()>,
        }
        fn removed() -> Removed {
            let refused = |errno| Err(anyhow::Error::new(io::Error::from_raw_os_error(errno)));
            Removed {
                ok: gone(Ok(())),
                gone: gone(refused(libc::ESRCH)),
                said_gone: gone(refused(libc::ESRCH).context("No route found")),
                down: gone(refused(libc::ENETDOWN).context("Nexthop device is not up")),
            }
        }
        fn check(
            Removed {
                ok,
                gone,
                said_gone,
                down,
            }: Removed,
        ) -> Result<()> {
            ensure!(ok.is_ok(), "{ok:?}");
            ensure!(gone.is_ok(), "{gone:?}");
            ensure!(said_gone.is_ok(), "{said_gone:?}");
            let down = down.err().map(|e| format!("{e:#}"));
            let said = "Nexthop device is not up: Network is down (os error 100)";
            ensure!(down.as_deref() == Some(said), "{down:?}");
            Ok(())
        }
        check(removed())
    }
}
