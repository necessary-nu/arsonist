//! WireGuard's generic netlink interface, spoken directly as `wg` speaks
//! it, so that hosts need no wireguard-tools: setting the device's key and
//! port, adding and removing peers, and reading what each peer has
//! received and when it last completed a handshake.
//!
//! Reading the device also returns its private key, so every buffer that
//! held a reply, or a request carrying the key, is wiped before it is
//! reused or freed.
//!
//! The requests and the socket serve other netlink protocols too, whose
//! messages carry another header than generic netlink's: [`super::route`]
//! speaks the kernel's routing netlink with them.

mod ack;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arsonist_base::net::Subnet;

use self::ack::{explanation, refused};

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGPEER_F_UPDATE_ONLY: u32 = 4;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

pub const FAMILY: &str = "wireguard";

/// Overwrites `bytes` with zeros in a way the compiler keeps.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned reference to one byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A netlink request being built: its header, the protocol's own header
/// (generic netlink's, unless made [`Self::with_header`]) and attributes,
/// nested ones measured when they end. Its buffer never grows past what it
/// was made with, so that a key written into it is never left behind in a
/// freed allocation.
pub struct Msg(Vec<u8>);

impl Msg {
    const CAPACITY: usize = 4096;

    pub fn new(ty: u16, flags: u16, seq: u32, cmd: u8, version: u8) -> Self {
        Self::with_header(ty, flags, seq, &[cmd, version, 0, 0])
    }

    /// A request whose netlink header is followed by `header`, the
    /// protocol's own (a routing request's `struct rtmsg`, say).
    pub fn with_header(ty: u16, flags: u16, seq: u32, header: &[u8]) -> Self {
        let mut b = Vec::with_capacity(Self::CAPACITY);
        b.resize(NLMSG_HDRLEN, 0);
        b[4..6].copy_from_slice(&ty.to_ne_bytes());
        b[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        b[8..12].copy_from_slice(&seq.to_ne_bytes());
        b.extend_from_slice(header);
        Self(b)
    }

    fn room(&self, more: usize) -> Result<()> {
        if self.0.len() + more + 3 > Self::CAPACITY {
            bail!("a WireGuard request longer than {} bytes", Self::CAPACITY);
        }
        Ok(())
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> Result<()> {
        self.room(4 + data.len())?;
        let len = u16::try_from(4 + data.len()).context("a netlink attribute too long")?;
        self.0.extend_from_slice(&len.to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
        Ok(())
    }

    /// Opens a nested attribute; [`Self::end`] closes it.
    pub fn begin(&mut self, ty: u16) -> Result<usize> {
        self.room(4)?;
        let at = self.0.len();
        self.0.extend_from_slice(&[0, 0]);
        self.0.extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        Ok(at)
    }

    pub fn end(&mut self, at: usize) {
        let len = (self.0.len() - at) as u16;
        self.0[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[0..4].copy_from_slice(&len.to_ne_bytes());
        std::mem::take(&mut self.0)
    }
}

impl Drop for Msg {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The attributes in `bytes`, by type without the nested and byte-order
/// flags. Stops at the first that runs past the end.
pub fn attrs(bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = 0;
    std::iter::from_fn(move || {
        let head = bytes.get(off..off + 4)?;
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let ty = u16::from_ne_bytes([head[2], head[3]]) & NLA_TYPE_MASK;
        let body = bytes
            .get(off + 4..off.checked_add(len)?)
            .filter(|_| len >= 4)?;
        off += (len + 3) & !3;
        Some((ty, body))
    })
}

fn u16_of(body: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(body.get(..2)?.try_into().ok()?))
}

fn u64_of(body: &[u8]) -> Option<u64> {
    Some(u64::from_ne_bytes(body.get(..8)?.try_into().ok()?))
}

/// A `struct sockaddr_in` or `sockaddr_in6`, as WireGuard takes endpoints.
pub fn sockaddr(addr: SocketAddr) -> Vec<u8> {
    let mut b = vec![];
    match addr {
        SocketAddr::V4(a) => {
            b.extend_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            b.extend_from_slice(&a.port().to_be_bytes());
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(a) => {
            b.extend_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            b.extend_from_slice(&a.port().to_be_bytes());
            b.extend_from_slice(&a.flowinfo().to_be_bytes());
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&a.scope_id().to_ne_bytes());
        }
    }
    b
}

/// What [`sockaddr`] makes, read back.
pub fn parse_sockaddr(b: &[u8]) -> Option<SocketAddr> {
    let family = i32::from(u16_of(b)?);
    let port = u16::from_be_bytes(b.get(2..4)?.try_into().ok()?);
    if family == libc::AF_INET {
        let ip: [u8; 4] = b.get(4..8)?.try_into().ok()?;
        return Some(SocketAddrV4::new(Ipv4Addr::from(ip), port).into());
    }
    if family == libc::AF_INET6 {
        let flow = u32::from_be_bytes(b.get(4..8)?.try_into().ok()?);
        let ip: [u8; 16] = b.get(8..24)?.try_into().ok()?;
        let scope = u32::from_ne_bytes(b.get(24..28)?.try_into().ok()?);
        return Some(SocketAddrV6::new(Ipv6Addr::from(ip), port, flow, scope).into());
    }
    None
}

/// One peer of the device, as it reads back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    /// When the last handshake completed, since the Unix epoch; none yet
    /// for a peer that has never completed one.
    pub last_handshake: Option<Duration>,
    /// Bytes received from it in packets that authenticated, and sent to
    /// it: WireGuard's messages, handshakes and keepalives included.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub keepalive: u16,
    pub allowed: Vec<(IpAddr, u8)>,
}

/// The device as it reads back: never its private key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub public_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub peers: Vec<Peer>,
}

fn allowed_ip(body: &[u8]) -> Option<(IpAddr, u8)> {
    let (mut family, mut ip, mut mask) = (None, None, None);
    for (ty, value) in attrs(body) {
        match ty {
            WGALLOWEDIP_A_FAMILY => family = u16_of(value).map(i32::from),
            WGALLOWEDIP_A_IPADDR => ip = Some(value),
            WGALLOWEDIP_A_CIDR_MASK => mask = value.first().copied(),
            _ => {}
        }
    }
    let ip = match (family?, ip?) {
        (f, b) if f == libc::AF_INET => IpAddr::from(<[u8; 4]>::try_from(b).ok()?),
        (f, b) if f == libc::AF_INET6 => IpAddr::from(<[u8; 16]>::try_from(b).ok()?),
        _ => return None,
    };
    Some((ip, mask?))
}

fn handshake_time(body: &[u8]) -> Option<Duration> {
    let secs = i64::from_ne_bytes(body.get(..8)?.try_into().ok()?);
    let nanos = i64::from_ne_bytes(body.get(8..16)?.try_into().ok()?);
    let at = Duration::new(u64::try_from(secs).ok()?, u32::try_from(nanos).ok()?);
    Some(at).filter(|at| !at.is_zero())
}

/// One peer's attributes, added to `device`: a peer whose allowed
/// addresses did not fit one message comes again with the rest of them.
fn add_peer(device: &mut Device, body: &[u8]) {
    let mut peer = Peer::default();
    let mut keyed = false;
    for (ty, value) in attrs(body) {
        match ty {
            WGPEER_A_PUBLIC_KEY => match value.try_into().ok() {
                Some(key) => (peer.public_key, keyed) = (key, true),
                None => return,
            },
            WGPEER_A_ENDPOINT => peer.endpoint = parse_sockaddr(value),
            WGPEER_A_LAST_HANDSHAKE_TIME => peer.last_handshake = handshake_time(value),
            WGPEER_A_RX_BYTES => peer.rx_bytes = u64_of(value).unwrap_or(0),
            WGPEER_A_TX_BYTES => peer.tx_bytes = u64_of(value).unwrap_or(0),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => peer.keepalive = u16_of(value).unwrap_or(0),
            WGPEER_A_ALLOWEDIPS => {
                peer.allowed = attrs(value).filter_map(|(_, a)| allowed_ip(a)).collect()
            }
            _ => {}
        }
    }
    if !keyed {
        return;
    }
    match device
        .peers
        .iter_mut()
        .find(|p| p.public_key == peer.public_key)
    {
        Some(known) => known.allowed.append(&mut peer.allowed),
        None => device.peers.push(peer),
    }
}

/// Adds what one message of a `WG_CMD_GET_DEVICE` dump says, its
/// generic netlink header already stripped, to `device`.
pub fn add_device_message(device: &mut Device, body: &[u8]) {
    for (ty, value) in attrs(body) {
        match ty {
            WGDEVICE_A_PUBLIC_KEY => device.public_key = value.try_into().ok(),
            WGDEVICE_A_LISTEN_PORT => device.listen_port = u16_of(value).unwrap_or(0),
            WGDEVICE_A_PEERS => attrs(value).for_each(|(_, peer)| add_peer(device, peer)),
            _ => {}
        }
    }
}

fn ifname(m: &mut Msg, name: &str) -> Result<()> {
    let mut z = name.as_bytes().to_vec();
    z.push(0);
    m.attr(WGDEVICE_A_IFNAME, &z)
}

/// Sets `name`'s private key and listen port, and drops every peer.
pub fn set_identity(family: u16, seq: u32, name: &str, key: &[u8; 32], port: u16) -> Result<Msg> {
    let mut m = Msg::new(family, NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    ifname(&mut m, name)?;
    m.attr(WGDEVICE_A_PRIVATE_KEY, key)?;
    m.attr(WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes())?;
    m.attr(WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes())?;
    Ok(m)
}

/// What a peer is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub endpoint: SocketAddr,
    pub keepalive: u16,
    pub allowed: Vec<Subnet>,
}

/// Adds the peer `config` describes to `name`, or replaces its endpoint,
/// keepalive and allowed addresses if it is there.
pub fn set_peer(family: u16, seq: u32, name: &str, config: &PeerConfig) -> Result<Msg> {
    let mut m = Msg::new(family, NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    ifname(&mut m, name)?;
    let peers = m.begin(WGDEVICE_A_PEERS)?;
    let peer = m.begin(0)?;
    m.attr(WGPEER_A_PUBLIC_KEY, &config.public_key)?;
    m.attr(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes())?;
    m.attr(WGPEER_A_ENDPOINT, &sockaddr(config.endpoint))?;
    m.attr(
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
        &config.keepalive.to_ne_bytes(),
    )?;
    let ips = m.begin(WGPEER_A_ALLOWEDIPS)?;
    for subnet in &config.allowed {
        let ip = m.begin(0)?;
        m.attr(WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes())?;
        m.attr(WGALLOWEDIP_A_IPADDR, &subnet.base().octets())?;
        m.attr(WGALLOWEDIP_A_CIDR_MASK, &[subnet.prefix()])?;
        m.end(ip);
    }
    m.end(ips);
    m.end(peer);
    m.end(peers);
    Ok(m)
}

pub fn remove_peer(family: u16, seq: u32, name: &str, public_key: &[u8; 32]) -> Result<Msg> {
    let mut m = Msg::new(family, NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    ifname(&mut m, name)?;
    let peers = m.begin(WGDEVICE_A_PEERS)?;
    let peer = m.begin(0)?;
    m.attr(WGPEER_A_PUBLIC_KEY, public_key)?;
    m.attr(WGPEER_A_FLAGS, &WGPEER_F_REMOVE_ME.to_ne_bytes())?;
    m.end(peer);
    m.end(peers);
    Ok(m)
}

/// Sets the peer's keepalive interval to 0 and then to `keepalive`, in one
/// request: WireGuard sends a keepalive at once when the interval goes
/// from 0 to another value, and only then (`set_peer` in
/// drivers/net/wireguard/netlink.c, Linux 6.12). `WGPEER_F_UPDATE_ONLY`
/// keeps it from adding a peer that was removed.
pub fn rearm(
    family: u16,
    seq: u32,
    name: &str,
    public_key: &[u8; 32],
    keepalive: u16,
) -> Result<Msg> {
    let mut m = Msg::new(family, NLM_F_ACK, seq, WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    ifname(&mut m, name)?;
    let peers = m.begin(WGDEVICE_A_PEERS)?;
    for interval in [0, keepalive] {
        let peer = m.begin(0)?;
        m.attr(WGPEER_A_PUBLIC_KEY, public_key)?;
        m.attr(WGPEER_A_FLAGS, &WGPEER_F_UPDATE_ONLY.to_ne_bytes())?;
        m.attr(
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
            &interval.to_ne_bytes(),
        )?;
        m.end(peer);
    }
    m.end(peers);
    Ok(m)
}

pub fn get_device(family: u16, seq: u32, name: &str) -> Result<Msg> {
    let mut m = Msg::new(family, NLM_F_DUMP, seq, WG_CMD_GET_DEVICE, WG_GENL_VERSION);
    ifname(&mut m, name)?;
    Ok(m)
}

pub fn get_family(seq: u32, name: &str) -> Result<Msg> {
    let mut m = Msg::new(GENL_ID_CTRL, NLM_F_ACK, seq, CTRL_CMD_GETFAMILY, 1);
    let mut z = name.as_bytes().to_vec();
    z.push(0);
    m.attr(CTRL_ATTR_FAMILY_NAME, &z)?;
    Ok(m)
}

/// The family id in a `CTRL_CMD_GETFAMILY` reply's attributes.
pub fn family_id(body: &[u8]) -> Option<u16> {
    attrs(body)
        .find(|(ty, _)| *ty == CTRL_ATTR_FAMILY_ID)
        .and_then(|(_, v)| u16_of(v))
}

/// What one netlink message in a reply is.
#[derive(Debug)]
pub enum Reply<'a> {
    /// A message carrying data: the attributes after the protocol's own
    /// header.
    Data(&'a [u8]),
    /// The end of a request: an acknowledgement or the end of a dump.
    Done,
    /// A request the kernel refused, and what it said of it, if it did.
    Failed(io::Error, Option<String>),
}

/// The messages of one datagram a netlink socket received, with their
/// sequence numbers; each data message's attributes start `header` bytes
/// after its netlink header.
pub fn replies(buf: &[u8], header: usize) -> impl Iterator<Item = (u32, Reply<'_>)> {
    let mut off = 0;
    std::iter::from_fn(move || {
        let head = buf.get(off..off + NLMSG_HDRLEN)?;
        let len = u32::from_ne_bytes(head[0..4].try_into().ok()?) as usize;
        let ty = u16::from_ne_bytes(head[4..6].try_into().ok()?);
        let flags = u16::from_ne_bytes(head[6..8].try_into().ok()?);
        let seq = u32::from_ne_bytes(head[8..12].try_into().ok()?);
        let body = buf
            .get(off + NLMSG_HDRLEN..off.checked_add(len)?)
            .filter(|_| len >= NLMSG_HDRLEN)?;
        off += (len + 3) & !3;
        let code = || {
            body.get(..4)
                .map(|c| i32::from_ne_bytes(c.try_into().unwrap()))
        };
        let failed = |e: i32, said| Reply::Failed(io::Error::from_raw_os_error(-e), said);
        let reply = match ty {
            NLMSG_ERROR | NLMSG_DONE => match code() {
                Some(0) | None => Reply::Done,
                Some(e) if ty == NLMSG_ERROR => failed(e, explanation(body, flags)),
                Some(e) => failed(e, None),
            },
            _ => Reply::Data(body.get(header..).unwrap_or_default()),
        };
        Some((seq, reply))
    })
}

pub struct Socket {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
    /// How long the protocol's own header is, after the netlink header.
    header: usize,
}

impl Socket {
    /// A generic netlink socket.
    pub fn open() -> io::Result<Socket> {
        Self::with_protocol(libc::NETLINK_GENERIC, GENL_HDRLEN)
    }

    /// A socket of the netlink `protocol`, whose messages carry a header
    /// `header` bytes long after the netlink header.
    pub fn with_protocol(protocol: i32, header: usize) -> io::Result<Socket> {
        // SAFETY: socket(2) with constant arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Socket {
            // SAFETY: `fd` is a descriptor this function just opened.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            seq: 0,
            buf: vec![0; 64 << 10],
            header,
        })
    }

    /// Has the kernel say why it refuses a request, where it can
    /// (`NETLINK_EXT_ACK`), as `ip` has it.
    pub fn explain_refusals(&self) -> io::Result<()> {
        let on: libc::c_int = 1;
        // SAFETY: `on` is valid for the length given.
        let set = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_EXT_ACK,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as u32,
            )
        };
        match set {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send(&self, mut msg: Vec<u8>) -> io::Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: `msg` and `addr` are valid for the lengths given.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        let sent = if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        wipe(&mut msg);
        sent
    }

    /// Sends `msg` and hands `each` the data of every reply to it until
    /// the request ends, wiping what was received as it goes.
    pub fn call(&mut self, msg: Msg, mut each: impl FnMut(&[u8])) -> Result<()> {
        let bytes = msg.finish();
        let seq = u32::from_ne_bytes(bytes[8..12].try_into().expect("a netlink header"));
        self.send(bytes)?;
        loop {
            // SAFETY: `buf` is valid for its length.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    0,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            let n = n as usize;
            let mut outcome = None;
            for (got, reply) in replies(&self.buf[..n], self.header) {
                match reply {
                    _ if got != seq => {}
                    Reply::Data(body) => each(body),
                    Reply::Done => outcome = Some(Ok(())),
                    Reply::Failed(e, said) => outcome = Some(Err(refused(e, said))),
                }
            }
            wipe(&mut self.buf[..n]);
            if let Some(outcome) = outcome {
                return outcome;
            }
        }
    }

    /// The id of the generic netlink family `name`. On a host without
    /// it the kernel would try to load its module, so callers check that
    /// the module is there first.
    pub fn family(&mut self, name: &str) -> Result<u16> {
        let seq = self.next_seq();
        let mut id = None;
        self.call(get_family(seq, name)?, |body| id = id.or(family_id(body)))
            .with_context(|| format!("looking up the {name} netlink family"))?;
        id.with_context(|| format!("no id for the {name} netlink family"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(b: &[u8], i: usize) -> u16 {
        u16::from_ne_bytes([b[i], b[i + 1]])
    }

    /// The attributes of a finished request, after its two headers.
    fn body(msg: Msg) -> Vec<u8> {
        msg.finish()[NLMSG_HDRLEN + GENL_HDRLEN..].to_vec()
    }

    fn find(bytes: &[u8], ty: u16) -> &[u8] {
        attrs(bytes)
            .find(|(t, _)| *t == ty)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("attribute {ty}"))
    }

    #[test]
    fn requests_have_netlink_and_genetlink_headers() {
        let mut m = Msg::new(0x1d, NLM_F_ACK, 7, WG_CMD_SET_DEVICE, 1);
        m.attr(WGDEVICE_A_IFNAME, b"wg0\0").unwrap();
        let b = m.finish();
        assert_eq!(b.len(), 16 + 4 + 8);
        assert_eq!(
            u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize,
            b.len()
        );
        assert_eq!(u16_at(&b, 4), 0x1d);
        assert_eq!(u16_at(&b, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32::from_ne_bytes(b[8..12].try_into().unwrap()), 7);
        assert_eq!(&b[16..18], &[WG_CMD_SET_DEVICE, 1]);
        assert_eq!(u16_at(&b, 20), 8);
        assert_eq!(u16_at(&b, 22), WGDEVICE_A_IFNAME);
        assert_eq!(&b[24..28], b"wg0\0");
    }

    #[test]
    fn attributes_are_padded_and_nests_measured() {
        let mut m = Msg::new(0x1d, 0, 1, WG_CMD_SET_DEVICE, 1);
        let peers = m.begin(WGDEVICE_A_PEERS).unwrap();
        let peer = m.begin(0).unwrap();
        m.attr(WGALLOWEDIP_A_CIDR_MASK, &[24]).unwrap();
        m.end(peer);
        m.end(peers);
        let b = m.finish();
        // peers(4) > peer(4) > one-byte attribute (5, padded to 8).
        assert_eq!(b.len(), 20 + 4 + 4 + 8);
        assert_eq!(u16_at(&b, 20), 16);
        assert_eq!(u16_at(&b, 22), WGDEVICE_A_PEERS | NLA_F_NESTED);
        assert_eq!(u16_at(&b, 24), 12);
        assert_eq!(u16_at(&b, 26), NLA_F_NESTED);
        assert_eq!(u16_at(&b, 28), 5);
        assert_eq!(b[32], 24);
        assert_eq!(&b[33..36], &[0, 0, 0]);
    }

    #[test]
    fn requests_never_grow_their_buffer() {
        let mut m = Msg::new(0x1d, 0, 1, WG_CMD_SET_DEVICE, 1);
        let before = m.0.as_ptr();
        while m.attr(WGDEVICE_A_PRIVATE_KEY, &[7; 32]).is_ok() {}
        assert_eq!(m.0.as_ptr(), before, "reallocated");
        assert!(m.0.len() <= Msg::CAPACITY);
        let mut wiped = vec![1u8, 2, 3];
        wipe(&mut wiped);
        assert_eq!(wiped, [0, 0, 0]);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn peers_are_set_with_their_blocks_and_keepalive() {
        let config = PeerConfig {
            public_key: [9; 32],
            endpoint: "192.168.70.2:7844".parse().unwrap(),
            keepalive: 1,
            allowed: vec![
                "10.77.0.16/28".parse().unwrap(),
                "10.79.0.8/29".parse().unwrap(),
            ],
        };
        let b = body(set_peer(0x1d, 3, "arswg0", &config).unwrap());
        assert_eq!(find(&b, WGDEVICE_A_IFNAME), b"arswg0\0");
        assert!(
            attrs(&b).all(|(t, _)| t != WGDEVICE_A_FLAGS),
            "other peers stay"
        );
        let peer = attrs(find(&b, WGDEVICE_A_PEERS)).next().unwrap().1;
        assert_eq!(find(peer, WGPEER_A_PUBLIC_KEY), &[9; 32]);
        assert_eq!(
            find(peer, WGPEER_A_FLAGS),
            WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes()
        );
        assert_eq!(
            parse_sockaddr(find(peer, WGPEER_A_ENDPOINT)),
            Some(config.endpoint)
        );
        assert_eq!(
            find(peer, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL),
            1u16.to_ne_bytes()
        );
        let allowed: Vec<_> = attrs(find(peer, WGPEER_A_ALLOWEDIPS))
            .filter_map(|(_, a)| allowed_ip(a))
            .collect();
        assert_eq!(
            allowed,
            [
                ("10.77.0.16".parse().unwrap(), 28),
                ("10.79.0.8".parse().unwrap(), 29)
            ]
        );

        let b = body(remove_peer(0x1d, 4, "arswg0", &[9; 32]).unwrap());
        let peer = attrs(find(&b, WGDEVICE_A_PEERS)).next().unwrap().1;
        assert_eq!(find(peer, WGPEER_A_FLAGS), WGPEER_F_REMOVE_ME.to_ne_bytes());
        assert!(attrs(peer).all(|(t, _)| t != WGPEER_A_ALLOWEDIPS));

        let b = body(set_identity(0x1d, 5, "arswg0", &[5; 32], 7844).unwrap());
        assert_eq!(find(&b, WGDEVICE_A_PRIVATE_KEY), &[5; 32]);
        assert_eq!(find(&b, WGDEVICE_A_LISTEN_PORT), 7844u16.to_ne_bytes());
        assert_eq!(
            find(&b, WGDEVICE_A_FLAGS),
            WGDEVICE_F_REPLACE_PEERS.to_ne_bytes()
        );
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn rearming_lists_the_peer_at_zero_then_keepalive() {
        let b = body(rearm(0x1d, 6, "arswg0", &[9; 32], 1).unwrap());
        assert_eq!(find(&b, WGDEVICE_A_IFNAME), b"arswg0\0");
        let entries: Vec<_> = attrs(find(&b, WGDEVICE_A_PEERS)).map(|(_, p)| p).collect();
        assert_eq!(entries.len(), 2);
        for (peer, interval) in entries.into_iter().zip([0u16, 1]) {
            assert_eq!(find(peer, WGPEER_A_PUBLIC_KEY), &[9; 32]);
            assert_eq!(
                find(peer, WGPEER_A_FLAGS),
                WGPEER_F_UPDATE_ONLY.to_ne_bytes()
            );
            let keepalive = find(peer, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL);
            assert_eq!(keepalive, interval.to_ne_bytes());
            assert!(attrs(peer).all(|(t, _)| t != WGPEER_A_ENDPOINT && t != WGPEER_A_ALLOWEDIPS));
        }
    }

    #[test]
    fn endpoints_are_socket_addresses_both_ways() {
        for text in ["192.168.70.2:7844", "[fd00::2]:7844"] {
            let addr: SocketAddr = text.parse().unwrap();
            let b = sockaddr(addr);
            assert_eq!(b.len(), if addr.is_ipv4() { 16 } else { 28 });
            assert_eq!(&b[2..4], &7844u16.to_be_bytes());
            assert_eq!(parse_sockaddr(&b), Some(addr));
        }
        assert_eq!(parse_sockaddr(&[0; 16]), None);
        let v6 = sockaddr("[fd00::2]:1".parse().unwrap());
        assert_eq!(parse_sockaddr(&v6[..20]), None);
    }

    /// A peer in a dump: its key, its bytes received if this is its first
    /// part (and twice as many sent), and allowed addresses.
    type DumpedPeer<'a> = (&'a [u8; 32], Option<u64>, &'a [(&'a str, u8)]);

    /// One message of a `WG_CMD_GET_DEVICE` dump, as the kernel sends it.
    fn dump(peers: &[DumpedPeer]) -> Vec<u8> {
        let mut m = Msg::new(0x1d, 0, 1, WG_CMD_GET_DEVICE, 1);
        m.attr(WGDEVICE_A_PRIVATE_KEY, &[0x55; 32]).unwrap();
        m.attr(WGDEVICE_A_PUBLIC_KEY, &[0x66; 32]).unwrap();
        m.attr(WGDEVICE_A_LISTEN_PORT, &7844u16.to_ne_bytes())
            .unwrap();
        let nest = m.begin(WGDEVICE_A_PEERS).unwrap();
        for (key, rx, ips) in peers {
            let peer = m.begin(0).unwrap();
            m.attr(WGPEER_A_PUBLIC_KEY, *key).unwrap();
            if let Some(rx) = rx {
                m.attr(WGPEER_A_RX_BYTES, &rx.to_ne_bytes()).unwrap();
                m.attr(WGPEER_A_TX_BYTES, &(rx * 2).to_ne_bytes()).unwrap();
                // A peer that has received nothing has never completed a
                // handshake either: the kernel reports the time as zero.
                let secs = if *rx > 0 { 1_700_000_000i64 } else { 0 };
                let mut at = secs.to_ne_bytes().to_vec();
                at.extend_from_slice(&(if *rx > 0 { 5i64 } else { 0 }).to_ne_bytes());
                m.attr(WGPEER_A_LAST_HANDSHAKE_TIME, &at).unwrap();
                let endpoint = sockaddr("192.168.70.2:7844".parse().unwrap());
                m.attr(WGPEER_A_ENDPOINT, &endpoint).unwrap();
            }
            let list = m.begin(WGPEER_A_ALLOWEDIPS).unwrap();
            for (ip, mask) in *ips {
                let one = m.begin(0).unwrap();
                let family = (libc::AF_INET as u16).to_ne_bytes();
                m.attr(WGALLOWEDIP_A_FAMILY, &family).unwrap();
                let ip: Ipv4Addr = ip.parse().unwrap();
                m.attr(WGALLOWEDIP_A_IPADDR, &ip.octets()).unwrap();
                m.attr(WGALLOWEDIP_A_CIDR_MASK, &[*mask]).unwrap();
                m.end(one);
            }
            m.end(list);
            m.end(peer);
        }
        m.end(nest);
        m.finish()
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn the_device_reads_back_without_its_private_key() {
        let first = dump(&[
            (&[1; 32], Some(1234), &[("10.77.0.16", 28)]),
            (&[2; 32], Some(0), &[]),
        ]);
        // A peer whose allowed addresses did not all fit comes again, and
        // the next peer starts in the next message.
        let second = dump(&[
            (&[1; 32], None, &[("10.79.0.8", 29)]),
            (&[3; 32], Some(96), &[]),
        ]);
        let mut device = Device::default();
        for msg in [&first, &second] {
            for (seq, reply) in replies(msg, GENL_HDRLEN) {
                assert_eq!(seq, 1);
                let Reply::Data(body) = reply else {
                    panic!("{reply:?}")
                };
                add_device_message(&mut device, body);
            }
        }
        assert_eq!(device.public_key, Some([0x66; 32]));
        assert_eq!(device.listen_port, 7844);
        assert_eq!(device.peers.len(), 3);
        assert_eq!(device.peers[2].rx_bytes, 96);
        let one = &device.peers[0];
        assert_eq!((one.rx_bytes, one.tx_bytes), (1234, 2468));
        assert_eq!(one.last_handshake, Some(Duration::new(1_700_000_000, 5)));
        assert_eq!(one.endpoint, Some("192.168.70.2:7844".parse().unwrap()));
        assert_eq!(
            one.allowed,
            [
                ("10.77.0.16".parse().unwrap(), 28),
                ("10.79.0.8".parse().unwrap(), 29)
            ]
        );
        assert_eq!(device.peers[1].last_handshake, None);
        assert!(
            !format!("{device:?}").contains("85, 85, 85"),
            "the private key"
        );
    }

    #[test]
    fn replies_end_with_an_ack_or_an_error() {
        let mut ack = Msg::new(NLMSG_ERROR, 0, 9, 0, 0).finish();
        ack.truncate(NLMSG_HDRLEN);
        ack.extend_from_slice(&0i32.to_ne_bytes());
        let len = ack.len() as u32;
        ack[0..4].copy_from_slice(&len.to_ne_bytes());
        let mut failed = ack.clone();
        failed[16..20].copy_from_slice(&(-libc::ENODEV).to_ne_bytes());
        let mut done = ack.clone();
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        let mut both = dump(&[]);
        both.extend_from_slice(&done);
        let kinds: Vec<_> = replies(&both, GENL_HDRLEN)
            .map(|(_, r)| format!("{r:?}"))
            .collect();
        assert!(kinds[0].starts_with("Data("), "{kinds:?}");
        assert_eq!(kinds[1], "Done");
        assert!(matches!(
            replies(&ack, GENL_HDRLEN).next(),
            Some((9, Reply::Done))
        ));
        match replies(&failed, GENL_HDRLEN).next() {
            Some((9, Reply::Failed(e, None))) => assert_eq!(e.raw_os_error(), Some(libc::ENODEV)),
            other => panic!("{other:?}"),
        }
        // A message that runs past what arrived ends the reading.
        assert_eq!(replies(&both[..both.len() - 2], GENL_HDRLEN).count(), 1);
        assert_eq!(replies(&[], GENL_HDRLEN).count(), 0);
    }

    #[test]
    fn family_ids_are_found_among_other_attributes() {
        let mut m = Msg::new(GENL_ID_CTRL, 0, 1, 1, 1);
        m.attr(CTRL_ATTR_FAMILY_NAME, b"wireguard\0").unwrap();
        m.attr(CTRL_ATTR_FAMILY_ID, &0x22u16.to_ne_bytes()).unwrap();
        assert_eq!(family_id(&body(m)), Some(0x22));
        assert_eq!(family_id(&[40, 0, 1, 0, 0x22, 0]), None);
        assert_eq!(family_id(&[]), None);
        let b = body(get_family(1, FAMILY).unwrap());
        assert_eq!(find(&b, CTRL_ATTR_FAMILY_NAME), b"wireguard\0");
        let dump = get_device(0x1d, 2, "arswg0").unwrap().finish();
        assert_eq!(u16_at(&dump, 6), NLM_F_REQUEST | NLM_F_DUMP);
    }
}
