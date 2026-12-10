//! Configures a kernel WireGuard interface over generic netlink, the way
//! `wg set` does, so that the baseline needs no wireguard-tools.

use std::{io, net::SocketAddrV4, os::fd::AsRawFd};

use anyhow::{Context, Result, bail};
use curve25519_dalek::montgomery::MontgomeryPoint;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;

/// The private key both ends derive from a one-byte seed (benchmark only).
pub fn private_key(seed: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

struct Msg(Vec<u8>);

impl Msg {
    fn new(ty: u16, cmd: u8, version: u8) -> Self {
        let mut b = vec![0u8; 16];
        b[4..6].copy_from_slice(&ty.to_ne_bytes());
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        b[6..8].copy_from_slice(&flags.to_ne_bytes());
        b[8..12].copy_from_slice(&1u32.to_ne_bytes());
        b.extend_from_slice(&[cmd, version, 0, 0]);
        Self(b)
    }

    fn attr(&mut self, ty: u16, data: &[u8]) {
        let len = 4 + data.len();
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) {
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
    }

    fn begin(&mut self, ty: u16) -> usize {
        let at = self.0.len();
        self.0.extend_from_slice(&[0, 0]);
        self.0.extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        at
    }

    fn end(&mut self, at: usize) {
        let len = (self.0.len() - at) as u16;
        self.0[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[0..4].copy_from_slice(&len.to_ne_bytes());
        self.0
    }
}

struct Sock(std::fs::File);

impl Sock {
    fn open() -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { std::fs::File::from_raw_fd(fd) }))
    }

    /// Sends `msg` and returns the attributes of the first reply that is
    /// not an error, after the ACK says it succeeded.
    fn call(&self, msg: Vec<u8>) -> Result<Vec<u8>> {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        let n = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut reply = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n =
                unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut off = 0;
            let n = n as usize;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                if len < 16 || off + len > n {
                    bail!("short netlink message");
                }
                if ty == libc::NLMSG_ERROR as u16 {
                    let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(-err).into());
                    }
                    return Ok(reply);
                }
                if reply.is_empty() {
                    reply = buf[off + 20..off + len].to_vec();
                }
                off += (len + 3) & !3;
            }
        }
    }
}

fn family_id(sock: &Sock, name: &str) -> Result<u16> {
    let mut m = Msg::new(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1);
    let mut z = name.as_bytes().to_vec();
    z.push(0);
    m.attr(CTRL_ATTR_FAMILY_NAME, &z);
    let attrs = sock
        .call(m.finish())
        .context("resolving the wireguard netlink family")?;
    attr_u16(&attrs, CTRL_ATTR_FAMILY_ID).context("no family id in reply")
}

/// The u16 value of the first attribute of type `ty` in a run of netlink
/// attributes, ignoring the nested and byte-order flag bits of the type.
fn attr_u16(attrs: &[u8], ty: u16) -> Option<u16> {
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = usize::from(u16::from_ne_bytes([attrs[off], attrs[off + 1]]));
        let t = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3fff;
        if len < 4 || off + len > attrs.len() {
            return None;
        }
        if t == ty && len >= 6 {
            return Some(u16::from_ne_bytes([attrs[off + 4], attrs[off + 5]]));
        }
        off += (len + 3) & !3;
    }
    None
}

pub fn setup(
    ifname: &str,
    seed: u8,
    listen_port: u16,
    peer_seed: u8,
    endpoint: SocketAddrV4,
    allowed: (std::net::Ipv4Addr, u8),
) -> Result<()> {
    // Never resolve the family unless the module is there: the lookup alone
    // would make the kernel try to load it.
    if !std::path::Path::new("/sys/module/wireguard").exists() {
        bail!("the wireguard module is not loaded");
    }
    let sock = Sock::open()?;
    let fam = family_id(&sock, "wireguard")?;
    let mut m = Msg::new(fam, WG_CMD_SET_DEVICE, 1);
    let mut name = ifname.as_bytes().to_vec();
    name.push(0);
    m.attr(WGDEVICE_A_IFNAME, &name);
    m.attr(WGDEVICE_A_PRIVATE_KEY, &private_key(seed));
    m.attr(WGDEVICE_A_LISTEN_PORT, &listen_port.to_ne_bytes());
    m.attr(WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes());
    let peers = m.begin(WGDEVICE_A_PEERS);
    let peer = m.begin(0);
    let peer_key = MontgomeryPoint::mul_base_clamped(private_key(peer_seed)).to_bytes();
    m.attr(WGPEER_A_PUBLIC_KEY, &peer_key);
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    sa.sin_port = endpoint.port().to_be();
    sa.sin_addr.s_addr = u32::from_ne_bytes(endpoint.ip().octets());
    let sa_bytes = unsafe {
        std::slice::from_raw_parts(
            (&sa as *const libc::sockaddr_in).cast::<u8>(),
            std::mem::size_of::<libc::sockaddr_in>(),
        )
    };
    m.attr(WGPEER_A_ENDPOINT, sa_bytes);
    let ips = m.begin(WGPEER_A_ALLOWEDIPS);
    let ip = m.begin(0);
    m.attr(WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes());
    m.attr(WGALLOWEDIP_A_IPADDR, &allowed.0.octets());
    m.attr(WGALLOWEDIP_A_CIDR_MASK, &[allowed.1]);
    m.end(ip);
    m.end(ips);
    m.end(peer);
    m.end(peers);
    sock.call(m.finish()).context("WG_CMD_SET_DEVICE")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(b: &[u8], i: usize) -> u16 {
        u16::from_ne_bytes([b[i], b[i + 1]])
    }

    #[test]
    fn keys_are_clamped_x25519() {
        let k = private_key(0xff);
        assert_eq!(k[0] & 7, 0);
        assert_eq!(k[31] & 0x80, 0);
        assert_eq!(k[31] & 0x40, 0x40);
        // RFC 7748 section 6.1: Alice's key pair. The peer's public key is
        // computed this way, so it must match X25519.
        let alice: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let public: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(MontgomeryPoint::mul_base_clamped(alice).to_bytes(), public);
    }

    #[test]
    fn message_has_netlink_and_genetlink_headers() {
        let mut m = Msg::new(0x1d, WG_CMD_SET_DEVICE, 1);
        m.attr(WGDEVICE_A_IFNAME, b"wg0\0");
        let b = m.finish();
        assert_eq!(b.len(), 16 + 4 + 8);
        assert_eq!(
            u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize,
            b.len()
        );
        assert_eq!(u16_at(&b, 4), 0x1d);
        assert_eq!(
            u16_at(&b, 6),
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16
        );
        assert_eq!(&b[16..18], &[WG_CMD_SET_DEVICE, 1]);
        assert_eq!(u16_at(&b, 20), 8);
        assert_eq!(u16_at(&b, 22), WGDEVICE_A_IFNAME);
        assert_eq!(&b[24..28], b"wg0\0");
    }

    #[test]
    fn attributes_are_padded_and_nests_measured() {
        let mut m = Msg::new(0x1d, WG_CMD_SET_DEVICE, 1);
        let peers = m.begin(WGDEVICE_A_PEERS);
        let peer = m.begin(0);
        m.attr(WGALLOWEDIP_A_CIDR_MASK, &[24]);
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
    fn family_id_is_found_among_other_attributes() {
        let mut m = Msg::new(GENL_ID_CTRL, 1, 1);
        m.attr(CTRL_ATTR_FAMILY_NAME, b"wireguard\0");
        m.attr(CTRL_ATTR_FAMILY_ID, &0x22u16.to_ne_bytes());
        let b = m.finish();
        assert_eq!(attr_u16(&b[20..], CTRL_ATTR_FAMILY_ID), Some(0x22));
        assert_eq!(attr_u16(&b[20..], 9), None);
        // A length running past the end is not read.
        assert_eq!(attr_u16(&[40, 0, 1, 0, 0x22, 0], CTRL_ATTR_FAMILY_ID), None);
        assert_eq!(attr_u16(&[], CTRL_ATTR_FAMILY_ID), None);
    }
}
