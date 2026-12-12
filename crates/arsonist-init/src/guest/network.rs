//! A member's networks inside its guest: its network address on `eth0`, a
//! route for each network's subnet and, when a network carries more than
//! `eth0` booted with, `eth0`'s MTU, set over rtnetlink, since an image
//! need not ship `ip`. The kernel's `ip=` argument has already given
//! `eth0` the unit's own address, its link route and the default route,
//! and brought it up.

use std::ffi::CString;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};

use arsonist_boot::NetworkGuest;

/// The guest's one network device, which the kernel's `ip=` argument names.
pub(super) const DEVICE: &str = "eth0";

/// A request that creates its object, or replaces one already there, and
/// asks the kernel to acknowledge it.
const CREATE: u16 =
    (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
/// A request the kernel acknowledges once it has answered or acted on it.
/// A link request must not ask to replace: the kernel refuses that for a
/// link that exists.
const ACK: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
const DUMP: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
const HEADER_LEN: usize = 16;
const ALIGN: usize = 4;
/// The lengths of `struct rtmsg` and `struct ifinfomsg`.
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;
/// An attribute's type without its nested and byte-order flags.
const NLA_TYPE_MASK: u16 = 0x3fff;

/// The smallest MTU an IPv4 link may have.
const MIN_MTU: u32 = 68;
/// The route metric that is its MTU, `RTAX_MTU` in `linux/rtnetlink.h`,
/// which the libc crate does not name.
const RTAX_MTU: u16 = 2;
/// The one route flag a request may carry back: the kernel sets others,
/// such as a link being down, itself and refuses them in a request.
const RTNH_F_ONLINK: u32 = 4;
/// The attributes a route given an MTU of its own is remade with: those
/// the kernel finds it by (destination, table, metric) and routes with
/// (device, gateway, source). The rest of a dump's, such as cache
/// information, are the kernel's alone.
const KEPT: [u16; 6] = [
    libc::RTA_DST,
    libc::RTA_OIF,
    libc::RTA_GATEWAY,
    libc::RTA_PRIORITY,
    libc::RTA_PREFSRC,
    libc::RTA_TABLE,
];

fn align(len: usize) -> usize {
    len.div_ceil(ALIGN) * ALIGN
}

/// One netlink message under construction: its header, the family's own
/// header, then attributes, each padded to four bytes.
struct Message(Vec<u8>);

impl Message {
    fn new(kind: u16, flags: u16, seq: u32) -> Message {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&seq.to_ne_bytes());
        // The sender's port: zero lets the kernel fill in the socket's.
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        Message(bytes)
    }

    fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
        self.0.resize(align(self.0.len()), 0);
    }

    fn attr(&mut self, kind: u16, data: &[u8]) {
        let len = u16::try_from(4 + data.len()).expect("attributes here are short");
        self.0.extend_from_slice(&len.to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.push(data);
    }

    /// An attribute holding the attributes `fill` adds.
    fn nested(&mut self, kind: u16, fill: impl FnOnce(&mut Message)) {
        let start = self.0.len();
        self.attr(kind, &[]);
        fill(self);
        let len = u16::try_from(self.0.len() - start).expect("attributes here are short");
        self.0[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        self.0
    }
}

/// `ip address replace <address>/32 dev <index>`.
// [spec:ars:req:network.guest+1]
fn add_address(index: u32, address: Ipv4Addr, seq: u32) -> Vec<u8> {
    let mut message = Message::new(libc::RTM_NEWADDR, CREATE, seq);
    // struct ifaddrmsg: family, prefix length, flags, scope, index.
    let mut ifaddrmsg = vec![libc::AF_INET as u8, 32, 0, libc::RT_SCOPE_UNIVERSE];
    ifaddrmsg.extend_from_slice(&index.to_ne_bytes());
    message.push(&ifaddrmsg);
    message.attr(libc::IFA_LOCAL, &address.octets());
    message.attr(libc::IFA_ADDRESS, &address.octets());
    message.finish()
}

/// `ip route replace <subnet>/<prefix> via <gateway> dev <index>
/// src <address> mtu <mtu>`, in the main table.
// [spec:ars:req:network.guest+1]
fn add_route(index: u32, network: &NetworkGuest, seq: u32) -> Vec<u8> {
    let mut message = Message::new(libc::RTM_NEWROUTE, CREATE, seq);
    // struct rtmsg: family, destination and source prefix lengths, TOS,
    // table, protocol, scope, type, then 32 bits of flags.
    message.push(&[
        libc::AF_INET as u8,
        network.prefix,
        0,
        0,
        libc::RT_TABLE_MAIN,
        libc::RTPROT_BOOT,
        libc::RT_SCOPE_UNIVERSE,
        libc::RTN_UNICAST,
        0,
        0,
        0,
        0,
    ]);
    message.attr(libc::RTA_DST, &network.subnet.octets());
    message.attr(libc::RTA_GATEWAY, &network.gateway.octets());
    message.attr(libc::RTA_PREFSRC, &network.address.octets());
    message.attr(libc::RTA_OIF, &index.to_ne_bytes());
    message.nested(libc::RTA_METRICS, |metrics| {
        metrics.attr(RTAX_MTU, &network.mtu.to_ne_bytes());
    });
    message.finish()
}

/// Each whole message in `reply`: its type, its sequence number and what
/// follows its header. A cut message ends them.
fn messages(reply: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    let mut rest = reply;
    std::iter::from_fn(move || {
        let word = |at: usize| u32::from_ne_bytes(rest[at..at + 4].try_into().expect("4 bytes"));
        if rest.len() < HEADER_LEN {
            return None;
        }
        let len = word(0) as usize;
        if len < HEADER_LEN || len > rest.len() {
            return None;
        }
        let (kind, seq) = (u16::from_ne_bytes([rest[4], rest[5]]), word(8));
        let body = &rest[HEADER_LEN..len];
        rest = &rest[align(len).min(rest.len())..];
        Some((kind, seq, body))
    })
}

/// Each attribute in `bytes`: its type and its data. A cut attribute ends
/// them.
fn attributes(bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut rest = bytes;
    std::iter::from_fn(move || {
        if rest.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        if len < 4 || len > rest.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & NLA_TYPE_MASK;
        let data = &rest[4..len];
        rest = &rest[align(len).min(rest.len())..];
        Some((kind, data))
    })
}

/// The kernel's answer to request `seq` among the messages of `reply`:
/// its acknowledgement or error, or the end of a dump. The messages
/// before it, which a query answers with, go to `found`. `None` if
/// `reply` does not hold the answer.
fn take_answer(reply: &[u8], seq: u32, found: &mut Vec<Vec<u8>>) -> Option<Result<(), Errno>> {
    for (kind, _, body) in messages(reply).filter(|&(_, s, _)| s == seq) {
        let code = body
            .get(..4)
            .map(|code| i32::from_ne_bytes(code.try_into().expect("4 bytes")));
        match (i32::from(kind), code) {
            (libc::NLMSG_ERROR, None) => {}
            (libc::NLMSG_ERROR | libc::NLMSG_DONE, Some(code)) if code < 0 => {
                return Some(Err(Errno::from_raw(-code)));
            }
            (libc::NLMSG_ERROR | libc::NLMSG_DONE, _) => return Some(Ok(())),
            _ => found.push(body.to_vec()),
        }
    }
    None
}

/// Sends `message`, request `seq`, and waits for its answer: the
/// messages the kernel answered a query or a dump with, if it is one.
fn request(socket: &OwnedFd, message: &[u8], seq: u32) -> Result<Vec<Vec<u8>>, Errno> {
    sendto(
        socket.as_raw_fd(),
        message,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    // Larger than any one datagram of a dump, which would be cut short.
    let mut buf = vec![0u8; 64 << 10];
    let mut found = vec![];
    loop {
        let len = recv(socket.as_raw_fd(), &mut buf, MsgFlags::empty())?;
        if let Some(result) = take_answer(&buf[..len], seq, &mut found) {
            return result.map(|()| found);
        }
    }
}

/// `struct ifinfomsg` for device `index`: family, padding, type, index,
/// flags and the flags to change, all zero but the index.
fn ifinfomsg(index: u32) -> [u8; IFINFOMSG_LEN] {
    let mut header = [0; IFINFOMSG_LEN];
    header[4..8].copy_from_slice(&index.to_ne_bytes());
    header
}

/// `ip link show dev <index>`, which the kernel answers with the link.
fn get_link(index: u32, seq: u32) -> Vec<u8> {
    let mut message = Message::new(libc::RTM_GETLINK, ACK, seq);
    message.push(&ifinfomsg(index));
    message.finish()
}

/// `ip link set dev <index> mtu <mtu>`.
// [spec:ars:req:network.guest+1]
fn set_link_mtu(index: u32, mtu: u32, seq: u32) -> Vec<u8> {
    let mut message = Message::new(libc::RTM_NEWLINK, ACK, seq);
    message.push(&ifinfomsg(index));
    message.attr(libc::IFLA_MTU, &mtu.to_ne_bytes());
    message.finish()
}

/// The MTU a link message from the kernel gives.
fn mtu_of(link: &[u8]) -> Option<u32> {
    attributes(link.get(IFINFOMSG_LEN..)?)
        .find(|&(kind, data)| kind == libc::IFLA_MTU && data.len() == 4)
        .map(|(_, data)| u32::from_ne_bytes(data.try_into().expect("4 bytes")))
}

/// `ip -4 route show table all`, which the kernel answers route by route.
fn dump_routes(seq: u32) -> Vec<u8> {
    let mut message = Message::new(libc::RTM_GETROUTE, DUMP, seq);
    let mut rtmsg = [0; RTMSG_LEN];
    rtmsg[0] = libc::AF_INET as u8;
    message.push(&rtmsg);
    message.finish()
}

/// The request that replaces `route`, a message of a route dump, with the
/// same route carrying `mtu`: `None` unless it is a unicast IPv4 route in
/// the main table through device `index` without an MTU of its own.
// [spec:ars:req:network.guest+1]
fn pin_mtu(route: &[u8], index: u32, mtu: u32, seq: u32) -> Option<Vec<u8>> {
    let header = route.get(..RTMSG_LEN)?;
    let (family, table, kind) = (header[0], header[4], header[7]);
    if i32::from(family) != libc::AF_INET
        || table != libc::RT_TABLE_MAIN
        || kind != libc::RTN_UNICAST
    {
        return None;
    }
    let attrs: Vec<_> = attributes(&route[RTMSG_LEN..]).collect();
    let device = attrs.iter().find(|&&(kind, _)| kind == libc::RTA_OIF)?.1;
    let metrics = attrs
        .iter()
        .find(|&&(kind, _)| kind == libc::RTA_METRICS)
        .map_or(&[][..], |&(_, data)| data);
    if device != index.to_ne_bytes() || attributes(metrics).any(|(kind, _)| kind == RTAX_MTU) {
        return None;
    }
    let flags = u32::from_ne_bytes(header[8..].try_into().expect("4 bytes")) & RTNH_F_ONLINK;
    let mut message = Message::new(libc::RTM_NEWROUTE, CREATE, seq);
    message.push(&[&header[..8], &flags.to_ne_bytes()].concat());
    for &(kind, data) in attrs.iter().filter(|(kind, _)| KEPT.contains(kind)) {
        message.attr(kind, data);
    }
    message.nested(libc::RTA_METRICS, |nested| {
        for (kind, data) in attributes(metrics) {
            nested.attr(kind, data);
        }
        nested.attr(RTAX_MTU, &mtu.to_ne_bytes());
    });
    Some(message.finish())
}

/// Raises `device`'s MTU to `mtu`, first giving every route through it
/// that has no MTU of its own the MTU the device booted with, so that
/// those routes (the link's own and the default, which `ip=` made) keep
/// it and only the networks' routes carry more. Leaves a device whose MTU
/// is `mtu` or more as it is.
// [spec:ars:req:network.guest+1]
fn raise_mtu(socket: &OwnedFd, device: &str, index: u32, mtu: u32, seq: &mut u32) -> Result<()> {
    *seq += 1;
    let link = request(socket, &get_link(index, *seq), *seq)
        .with_context(|| format!("reading {device}'s MTU"))?;
    let booted = link
        .iter()
        .find_map(|link| mtu_of(link))
        .with_context(|| format!("the kernel gave no MTU for {device}"))?;
    if booted >= mtu {
        return Ok(());
    }
    *seq += 1;
    let routes = request(socket, &dump_routes(*seq), *seq).context("listing the routes")?;
    for route in routes {
        *seq += 1;
        if let Some(pinned) = pin_mtu(&route, index, booted, *seq) {
            request(socket, &pinned, *seq)
                .with_context(|| format!("keeping {device}'s routes at MTU {booted}"))?;
        }
    }
    *seq += 1;
    request(socket, &set_link_mtu(index, mtu, *seq), *seq)
        .with_context(|| format!("raising {device}'s MTU from {booted} to {mtu}"))?;
    Ok(())
}

/// Refuses what the kernel would refuse less clearly, or not at all.
// [spec:ars:req:network.guest+1]
fn check(network: &NetworkGuest) -> Result<()> {
    let name = &network.network;
    if network.prefix > 32 {
        bail!("network {name}: /{} is not a prefix length", network.prefix);
    }
    let mask = u32::MAX
        .checked_shl(32 - u32::from(network.prefix))
        .unwrap_or(0);
    if u32::from(network.subnet) & !mask != 0 {
        bail!(
            "network {name}: {}/{} is not a subnet",
            network.subnet,
            network.prefix
        );
    }
    if u32::from(network.address) & mask != u32::from(network.subnet) {
        bail!(
            "network {name}: {} is outside {}/{}",
            network.address,
            network.subnet,
            network.prefix
        );
    }
    if network.mtu < MIN_MTU {
        bail!("network {name}: an MTU of {} is too small", network.mtu);
    }
    Ok(())
}

/// Raises `device` to `mtu`, if given, as [`raise_mtu`] does, then gives
/// it each network's address and the route for its subnet, from that
/// address through the gateway with the network's MTU. The address goes
/// first: the kernel takes a route's source only once it is one of the
/// device's own.
// [spec:ars:req:network.guest+1]
pub(super) fn join(device: &str, networks: &[NetworkGuest], mtu: Option<u32>) -> Result<()> {
    if networks.is_empty() && mtu.is_none() {
        return Ok(());
    }
    for network in networks {
        check(network)?;
    }
    if let Some(mtu) = mtu.filter(|&mtu| mtu < MIN_MTU) {
        bail!("{device}: an MTU of {mtu} is too small");
    }
    let name = CString::new(device).context("a device name has no NUL")?;
    // SAFETY: `name` is a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(Errno::last()).with_context(|| format!("finding {device}"));
    }
    let socket = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .context("opening a route netlink socket")?;
    let mut seq = 0;
    if let Some(mtu) = mtu {
        raise_mtu(&socket, device, index, mtu, &mut seq)?;
    }
    for network in networks {
        let what = format!("network {}", network.network);
        seq += 1;
        request(&socket, &add_address(index, network.address, seq), seq)
            .with_context(|| format!("{what}: adding {}/32 to {device}", network.address))?;
        seq += 1;
        request(&socket, &add_route(index, network, seq), seq).with_context(|| {
            format!(
                "{what}: routing {}/{} via {} src {} mtu {}",
                network.subnet, network.prefix, network.gateway, network.address, network.mtu
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn fdb() -> NetworkGuest {
        NetworkGuest {
            network: "fdb".into(),
            address: Ipv4Addr::new(10, 77, 0, 2),
            subnet: Ipv4Addr::new(10, 77, 0, 0),
            prefix: 24,
            gateway: Ipv4Addr::new(172, 31, 0, 9),
            mtu: 1414,
            hosts: vec![],
        }
    }

    fn header(kind: u16, flags: u16, seq: u32, len: u32) -> Vec<u8> {
        [
            &len.to_ne_bytes()[..],
            &kind.to_ne_bytes(),
            &flags.to_ne_bytes(),
            &seq.to_ne_bytes(),
            &0u32.to_ne_bytes(),
        ]
        .concat()
    }

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = [
            &(4 + data.len() as u16).to_ne_bytes()[..],
            &kind.to_ne_bytes(),
            data,
        ]
        .concat();
        bytes.resize(align(bytes.len()), 0);
        bytes
    }

    const FLAGS: u16 = 0x1 | 0x4 | 0x400 | 0x100;

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn address_request_adds_a_host_address() {
        let message = add_address(3, Ipv4Addr::new(10, 77, 0, 2), 7);
        let expected = [
            header(20, FLAGS, 7, 40),
            vec![2, 32, 0, 0],
            3u32.to_ne_bytes().to_vec(),
            attr(2, &[10, 77, 0, 2]),
            attr(1, &[10, 77, 0, 2]),
        ]
        .concat();
        assert_eq!(message, expected);
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn route_request_carries_gateway_source_and_mtu() {
        let message = add_route(3, &fdb(), 8);
        let metrics = [
            12u16.to_ne_bytes().to_vec(),
            8u16.to_ne_bytes().to_vec(),
            attr(2, &1414u32.to_ne_bytes()),
        ]
        .concat();
        let expected = [
            header(24, FLAGS, 8, 72),
            vec![2, 24, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0],
            attr(1, &[10, 77, 0, 0]),
            attr(5, &[172, 31, 0, 9]),
            attr(7, &[10, 77, 0, 2]),
            attr(4, &3u32.to_ne_bytes()),
            metrics,
        ]
        .concat();
        assert_eq!(message, expected);
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn answers_are_found_by_sequence_number() {
        let error = |seq: u32, code: i32| {
            let mut bytes = header(2, 0, seq, 36);
            bytes.extend_from_slice(&code.to_ne_bytes());
            bytes.extend_from_slice(&header(24, FLAGS, seq, 16));
            bytes
        };
        let done =
            |seq: u32, code: i32| [header(3, 2, seq, 20), code.to_ne_bytes().to_vec()].concat();
        let link = [header(16, 2, 7, 20), vec![1, 2, 3, 4]].concat();
        let reply = [
            error(4, 0),
            error(5, -libc::EEXIST),
            link.clone(),
            done(7, 0),
            done(8, -libc::EINTR),
        ]
        .concat();
        let mut found = vec![];
        assert_eq!(take_answer(&reply, 4, &mut found), Some(Ok(())));
        assert_eq!(take_answer(&reply, 5, &mut found), Some(Err(Errno::EEXIST)));
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(
            take_answer(&reply, 7, &mut found),
            Some(Ok(())),
            "a dump's end"
        );
        assert_eq!(found, [vec![1, 2, 3, 4]], "what came before it");
        assert_eq!(take_answer(&reply, 8, &mut found), Some(Err(Errno::EINTR)));
        assert_eq!(take_answer(&reply, 6, &mut found), None);
        assert_eq!(take_answer(&link, 7, &mut found), None, "not answered yet");
        assert_eq!(
            take_answer(&reply[..20], 4, &mut found),
            None,
            "a cut message answers nothing"
        );
    }

    fn ifinfomsg_of(index: u32) -> Vec<u8> {
        [vec![0; 4], index.to_ne_bytes().to_vec(), vec![0; 8]].concat()
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn link_requests_read_and_set_the_mtu() {
        const ACKED: u16 = 0x1 | 0x4;
        assert_eq!(
            get_link(3, 4),
            [header(18, ACKED, 4, 32), ifinfomsg_of(3)].concat()
        );
        assert_eq!(
            set_link_mtu(3, 8914, 5),
            [
                header(16, ACKED, 5, 40),
                ifinfomsg_of(3),
                attr(4, &8914u32.to_ne_bytes())
            ]
            .concat()
        );
        let link = [
            ifinfomsg_of(3),
            attr(3, b"eth0\0"),
            attr(4, &1500u32.to_ne_bytes()),
        ]
        .concat();
        assert_eq!(mtu_of(&link), Some(1500));
        assert_eq!(mtu_of(&link[..24]), None, "a cut link has no MTU");
        assert_eq!(mtu_of(&[0; 8]), None);
        assert_eq!(
            dump_routes(6),
            [header(26, 0x1 | 0x300, 6, 28), vec![2], vec![0; 11]].concat()
        );
    }

    /// A route as a dump gives it: `struct rtmsg` with `table`,
    /// `protocol`, `scope`, `kind` and `flags`, then `attrs`.
    fn dumped(
        table: u8,
        protocol: u8,
        scope: u8,
        kind: u8,
        flags: u32,
        attrs: &[Vec<u8>],
    ) -> Vec<u8> {
        let rtmsg = [2, 0, 0, 0, table, protocol, scope, kind];
        [&rtmsg[..], &flags.to_ne_bytes(), &attrs.concat()].concat()
    }

    fn metrics(attrs: &[Vec<u8>]) -> Vec<u8> {
        let inner = attrs.concat();
        [
            ((4 + inner.len()) as u16).to_ne_bytes().to_vec(),
            8u16.to_ne_bytes().to_vec(),
            inner,
        ]
        .concat()
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn routes_through_eth0_keep_the_booted_mtu() {
        let (eth0, gateway) = (3u32.to_ne_bytes(), [172, 31, 0, 9]);
        let main = attr(15, &254u32.to_ne_bytes());
        let mtu = |mtu: u32| attr(2, &mtu.to_ne_bytes());
        let default = [main.clone(), attr(5, &gateway), attr(4, &eth0)];
        let pinned = pin_mtu(&dumped(254, 3, 0, 1, 0, &default), 3, 1500, 9);
        let expected = [
            header(24, FLAGS, 9, 64),
            vec![2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0],
            default.concat(),
            metrics(&[mtu(1500)]),
        ]
        .concat();
        assert_eq!(pinned, Some(expected), "the default route");

        let cache = attr(12, &[0; 16]);
        let link = [
            main.clone(),
            attr(1, &[172, 31, 0, 8]),
            attr(7, &[172, 31, 0, 10]),
            attr(4, &eth0),
            cache,
        ];
        let advmss = attr(8, &1460u32.to_ne_bytes());
        let with_metrics = [link.to_vec(), vec![metrics(std::slice::from_ref(&advmss))]].concat();
        let pinned = pin_mtu(
            &dumped(254, 2, 253, 1, 0x10 | 0x4, &with_metrics),
            3,
            1500,
            9,
        );
        let expected = [
            header(24, FLAGS, 9, 80),
            vec![2, 0, 0, 0, 254, 2, 253, 1, 4, 0, 0, 0],
            link[..4].concat(),
            metrics(&[advmss, mtu(1500)]),
        ]
        .concat();
        assert_eq!(
            pinned,
            Some(expected),
            "the link's own route keeps its metrics and onlink flag, not its cache information or link-down flag"
        );

        let network = [main.clone(), attr(4, &eth0), metrics(&[mtu(8914)])];
        let other_device = [
            main.clone(),
            attr(5, &gateway),
            attr(4, &4u32.to_ne_bytes()),
        ];
        for (route, what) in [
            (
                dumped(254, 3, 0, 1, 0, &network),
                "a route with an MTU of its own",
            ),
            (
                dumped(254, 3, 0, 1, 0, &other_device),
                "a route through another device",
            ),
            (dumped(255, 2, 254, 2, 0, &default), "a local route"),
            (
                dumped(254, 3, 0, 1, 0, &default[..2]),
                "a route through no device",
            ),
            (
                dumped(254, 3, 0, 1, 0, &default)[..8].to_vec(),
                "a cut route",
            ),
        ] {
            assert_eq!(pin_mtu(&route, 3, 1500, 9), None, "{what}");
        }
        let mut ipv6 = dumped(254, 3, 0, 1, 0, &default);
        ipv6[0] = 10;
        assert_eq!(pin_mtu(&ipv6, 3, 1500, 9), None, "an IPv6 route");
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn networks_that_the_kernel_would_misread_are_refused() {
        assert!(check(&fdb()).is_ok());
        let refused = [
            (
                NetworkGuest {
                    prefix: 33,
                    ..fdb()
                },
                "/33 is not a prefix length",
            ),
            (
                NetworkGuest {
                    subnet: Ipv4Addr::new(10, 77, 0, 1),
                    ..fdb()
                },
                "10.77.0.1/24 is not a subnet",
            ),
            (
                NetworkGuest {
                    address: Ipv4Addr::new(10, 78, 0, 2),
                    ..fdb()
                },
                "10.78.0.2 is outside 10.77.0.0/24",
            ),
            (NetworkGuest { mtu: 0, ..fdb() }, "an MTU of 0 is too small"),
        ];
        for (network, message) in refused {
            let e = check(&network).unwrap_err().to_string();
            assert_eq!(e, format!("network fdb: {message}"));
        }
        let everything = NetworkGuest {
            subnet: Ipv4Addr::UNSPECIFIED,
            prefix: 0,
            ..fdb()
        };
        assert!(check(&everything).is_ok());
        let e = join("nothing0", &[], Some(67)).unwrap_err();
        assert_eq!(e.to_string(), "nothing0: an MTU of 67 is too small");
        join("nothing0", &[], None).expect("nothing to do, so no device to find");
    }

    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().expect("running ip");
        assert!(out.status.success(), "ip {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// Run by [`joins_a_dummy_device_in_a_namespace`] as root of a user and
    /// network namespace of its own.
    #[test]
    #[ignore = "needs a network namespace of its own"]
    fn join_in_this_namespace() {
        ip(&["link", "add", "member0", "type", "dummy"]);
        ip(&["link", "set", "member0", "up"]);
        ip(&["address", "add", "172.31.0.10/30", "dev", "member0"]);
        ip(&[
            "route",
            "add",
            "default",
            "via",
            "172.31.0.9",
            "dev",
            "member0",
        ]);
        let garage = NetworkGuest {
            network: "garage".into(),
            address: Ipv4Addr::new(10, 78, 0, 17),
            subnet: Ipv4Addr::new(10, 78, 0, 0),
            prefix: 16,
            ..fdb()
        };
        join("member0", &[fdb(), garage.clone()], None).unwrap();
        join("member0", &[fdb()], None).expect("joining again replaces what is there");

        let addresses = ip(&["-4", "-o", "address", "show", "dev", "member0"]);
        for address in ["172.31.0.10/30", "10.77.0.2/32", "10.78.0.17/32"] {
            assert!(
                addresses.contains(&format!("inet {address} ")),
                "{addresses}"
            );
        }
        let has_routes = |wanted: &[&str]| {
            let routes = ip(&["-4", "route", "show", "dev", "member0"]);
            for route in wanted {
                assert!(routes.lines().any(|l| l.trim() == *route), "{routes}");
            }
        };
        has_routes(&[
            "default via 172.31.0.9",
            "10.77.0.0/24 via 172.31.0.9 src 10.77.0.2 mtu 1414",
            "10.78.0.0/16 via 172.31.0.9 src 10.78.0.17 mtu 1414",
            "172.31.0.8/30 proto kernel scope link src 172.31.0.10",
        ]);
        let chosen = ip(&["-4", "route", "get", "10.77.0.33"]);
        assert!(
            chosen.contains("via 172.31.0.9 dev member0 src 10.77.0.2"),
            "{chosen}"
        );

        let jumbo = NetworkGuest { mtu: 8914, ..fdb() };
        join("member0", std::slice::from_ref(&jumbo), Some(8914)).unwrap();
        join("member0", &[jumbo], Some(8914)).expect("raising it again changes nothing");
        let link = ip(&["link", "show", "dev", "member0"]);
        assert!(link.contains(" mtu 8914 "), "{link}");
        has_routes(&[
            "default via 172.31.0.9 mtu 1500",
            "10.77.0.0/24 via 172.31.0.9 src 10.77.0.2 mtu 8914",
            "10.78.0.0/16 via 172.31.0.9 src 10.78.0.17 mtu 1414",
            "172.31.0.8/30 proto kernel scope link src 172.31.0.10 mtu 1500",
        ]);
        let e = join("nothing0", &[fdb()], None).unwrap_err();
        assert!(format!("{e:#}").starts_with("finding nothing0"), "{e:#}");
    }

    /// The same calls init makes, against a dummy device in an
    /// unprivileged namespace. Where the host lets no user create one, it
    /// says so and checks nothing.
    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn joins_a_dummy_device_in_a_namespace() {
        let usable = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--net",
                "ip",
                "link",
                "add",
                "probe0",
            ])
            .args(["type", "dummy"])
            .output()
            .is_ok_and(|out| out.status.success());
        if !usable {
            eprintln!("skipped: no unprivileged network namespace with dummy devices here");
            return;
        }
        let test = std::env::current_exe().unwrap();
        let out = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net"])
            .arg(test)
            .args(["--exact", "guest::network::tests::join_in_this_namespace"])
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
