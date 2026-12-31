//! Ending the connection of a unit that only waits to receive. The table
//! resets a segment such a unit sends, but it sends none, and a reset made
//! up here would need the sequence number the unit expects next, which only
//! the lost member's host knew. So each such connection, found in
//! conntrack, gets one segment that fits no connection. The unit answers it
//! with an acknowledgement, which the table resets.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result};
use arsonist_mesh::packet::{PROTO_TCP, stray_ack};
use arsonist_mesh::wireguard::netlink::{Msg, Socket, attrs};

use super::rules::NameRules;

const NLM_F_DUMP: u16 = 0x300;
/// `IPCTNL_MSG_CT_GET` of `NFNL_SUBSYS_CTNETLINK`.
const CT_GET: u16 = 1 << 8 | 1;
/// The length of `struct nfgenmsg`, which follows the netlink header.
const NFGENMSG_LEN: usize = 4;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_PROTOINFO: u16 = 4;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
/// `TCP_CONNTRACK_TIME_WAIT` and `TCP_CONNTRACK_CLOSE`.
const ENDED: [u8; 2] = [7, 8];

/// A TCP connection a unit opened to a balanced name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    pub client: SocketAddrV4,
    /// The name's address and the port the unit opened.
    pub name: SocketAddrV4,
    pub member: Ipv4Addr,
}

fn nested(bytes: &[u8], ty: u16) -> Option<&[u8]> {
    attrs(bytes).find(|(t, _)| *t == ty).map(|(_, body)| body)
}

/// One end of a tuple, from the attributes of its address and its port.
fn end(ip: Option<&[u8]>, port: Option<&[u8]>) -> Option<SocketAddrV4> {
    let ip: [u8; 4] = ip?.try_into().ok()?;
    let port: [u8; 2] = port?.try_into().ok()?;
    Some(SocketAddrV4::new(ip.into(), u16::from_be_bytes(port)))
}

fn tuple(bytes: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4)> {
    let (ip, proto) = (
        nested(bytes, CTA_TUPLE_IP)?,
        nested(bytes, CTA_TUPLE_PROTO)?,
    );
    if nested(proto, CTA_PROTO_NUM)? != [PROTO_TCP] {
        return None;
    }
    let from = end(nested(ip, CTA_IP_V4_SRC), nested(proto, CTA_PROTO_SRC_PORT))?;
    let to = end(nested(ip, CTA_IP_V4_DST), nested(proto, CTA_PROTO_DST_PORT))?;
    Some((from, to))
}

/// The TCP connection a conntrack entry describes, unless it has ended.
fn connection(entry: &[u8]) -> Option<Opened> {
    let (client, name) = tuple(nested(entry, CTA_TUPLE_ORIG)?)?;
    let (member, _) = tuple(nested(entry, CTA_TUPLE_REPLY)?)?;
    let state = nested(entry, CTA_PROTOINFO)
        .and_then(|info| nested(info, CTA_PROTOINFO_TCP))
        .and_then(|tcp| nested(tcp, CTA_PROTOINFO_TCP_STATE))
        .and_then(|state| state.first());
    if state.is_some_and(|state| ENDED.contains(state)) {
        return None;
    }
    Some(Opened {
        client,
        name,
        member: *member.ip(),
    })
}

/// Whether `opened` leads to a member its name no longer keeps. One that
/// was sent to no member has the name's own address for one.
// [spec:ars:req:network.balanced.lost]
fn lost(names: &BTreeMap<Ipv4Addr, &NameRules>, opened: &Opened) -> bool {
    names
        .get(opened.name.ip())
        .is_some_and(|name| opened.member != name.address && !name.kept.contains(&opened.member))
}

fn find(names: &[NameRules]) -> Result<Vec<Opened>> {
    let names: BTreeMap<_, _> = names.iter().map(|name| (name.address, name)).collect();
    let mut socket = Socket::with_protocol(libc::NETLINK_NETFILTER, NFGENMSG_LEN)
        .context("opening a netfilter netlink socket")?;
    let seq = socket.next_seq();
    let request = Msg::with_header(CT_GET, NLM_F_DUMP, seq, &[libc::AF_INET as u8, 0, 0, 0]);
    let mut found = vec![];
    socket
        .call(request, |entry| {
            found.extend(connection(entry).filter(|opened| lost(&names, opened)));
        })
        .context("listing connections")?;
    Ok(found)
}

fn random() -> Result<[u32; 2]> {
    let mut bytes = [0u8; 8];
    // SAFETY: `bytes` is valid for its length.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    if n != bytes.len() as isize {
        return Err(io::Error::last_os_error()).context("getrandom");
    }
    let [a, b, c, d, e, f, g, h] = bytes;
    Ok([
        u32::from_ne_bytes([a, b, c, d]),
        u32::from_ne_bytes([e, f, g, h]),
    ])
}

/// A socket that sends whole IPv4 packets, from any address.
fn raw_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket(2) with constant arguments.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a descriptor this function just opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn send(socket: &OwnedFd, packet: &[u8], to: Ipv4Addr) -> io::Result<()> {
    // SAFETY: an all-zero sockaddr_in is a valid value of it.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_addr.s_addr = u32::from(to).to_be();
    // SAFETY: `packet` and `addr` are valid for the lengths given.
    let n = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as u32,
        )
    };
    match n {
        0.. => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Sends the unit at the end of each open connection to a member that
/// `names` no longer keep one segment to answer. Returns how many there
/// were.
// [spec:ars:req:network.balanced.lost]
pub fn provoke(names: &[NameRules]) -> Result<usize> {
    let lost = find(names)?;
    if lost.is_empty() {
        return Ok(0);
    }
    let socket = raw_socket().context("opening a raw socket")?;
    let mut failed = None;
    for opened in &lost {
        let [seq, ack] = random()?;
        let packet = stray_ack(opened.name, opened.client, seq, ack);
        if let Err(e) = send(&socket, &packet, *opened.client.ip()) {
            failed.get_or_insert(e);
        }
    }
    match failed {
        Some(e) => Err(e).context("sending to a unit"),
        None => Ok(lost.len()),
    }
}

#[cfg(test)]
mod tests;
