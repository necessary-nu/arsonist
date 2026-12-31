//! Kernel WireGuard on jumbo-frame direct paths: the mesh's device
//! `arswg0`, the key each run of the mesh makes for it, its peers, and the
//! routes to their blocks through it ([`route`]).
//! [`super::switch`] decides which pairs of hosts it carries.
//!
//! The private key lives only in the kernel: it is made in memory, handed
//! to the device and wiped, and never written anywhere. Only the public
//! half leaves, in the hello on the authenticated iroh connection.

pub mod netlink;
pub mod route;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arsonist_base::cmd::Cmd;

use self::netlink::{PeerConfig, Socket, wipe};
use super::transport;
use super::tun;
pub use crate::mesh::device::WIREGUARD_DEVICE as DEVICE;
use arsonist_base::{info, warn};

/// WireGuard's retransmission time for a handshake that got no answer
/// (drivers/net/wireguard/messages.h).
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long WireGuard waits, after data arrives from a peer it has sent
/// nothing back to, before it answers with a keepalive (its passive
/// keepalive, drivers/net/wireguard/messages.h).
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How old a session gets before its initiator makes a new one, on its
/// next send.
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);

/// What WireGuard adds to a packet inside its UDP payload: the data
/// message's header (16) and the AEAD tag (16). It pads a packet to a
/// multiple of 16 bytes, but never past the MTU of the packet's route.
pub const DATA_OVERHEAD: u32 = 16 + 16;

/// `arswg0`'s MTU on a host whose uplink's MTU is `uplink_mtu` and whose
/// mesh binds `bind`: the largest UDP payload the endpoint takes, less
/// [`DATA_OVERHEAD`]. That is the uplink's MTU less 60 (IPv4, UDP and
/// WireGuard), or less 80 with IPv6 bound, whose header is 20 bytes
/// longer: 8920 on a 9000-byte uplink. Members' routes, at
/// [`crate::mesh::mtu::network_mtu`] (the uplink's MTU less 86), stay
/// under it, so that what they send crosses whole on a path as wide as
/// the uplink.
// [spec:ars:req:network.mtu]
pub fn device_mtu(uplink_mtu: u32, bind: &[SocketAddr]) -> u32 {
    u32::from(transport::max_udp_payload(uplink_mtu, bind)) - DATA_OVERHEAD
}

/// The MTU of the routes to a peer's blocks through `arswg0`, while the
/// path to it carries UDP payloads of up to `payload` bytes: what fits in
/// one such payload, and never more than the device takes. A member's
/// larger packet gets fragmentation-needed from this host, or is
/// fragmented here.
// [spec:ars:req:network.mtu]
pub fn route_mtu(device_mtu: u32, payload: u16) -> u32 {
    device_mtu.min(u32::from(payload).saturating_sub(DATA_OVERHEAD))
}

/// Why this host has no kernel WireGuard, if it has none. Asking the
/// kernel for WireGuard's netlink family or for a device of its kind
/// would load the module, so only a module already loaded (or built in)
/// counts.
// [spec:ars:req:network.wireguard]
pub fn missing() -> Option<String> {
    let module = Path::new("/sys/module/wireguard");
    (!module.exists()).then(|| "the wireguard kernel module is not loaded".to_string())
}

/// What `arsonist setup` says of kernel WireGuard on a host with a mesh.
// [spec:ars:req:network.wireguard]
pub fn report_setup() {
    match missing() {
        None => info!(
            "kernel WireGuard is loaded: the mesh carries pairs of hosts on jumbo-frame direct paths in it"
        ),
        Some(why) => warn!(
            "{why}, so the mesh's iroh carriage carries every pair of hosts, jumbo-frame direct paths \
             included, where kernel WireGuard is faster; `modprobe wireguard` loads it, and a line \
             `wireguard` in /etc/modules-load.d/arsonist.conf keeps it loaded"
        ),
    }
}

/// Removes `arswg0`, if it exists: the device a run of the mesh made,
/// which unlike its TUN device outlives the process if it is killed.
pub fn remove() -> Result<()> {
    if Cmd::new("ip")
        .args(["link", "show", "dev", DEVICE])
        .succeeds()
    {
        Cmd::new("ip").args(["link", "del", "dev", DEVICE]).run()?;
    }
    Ok(())
}

/// A new X25519 private key from the kernel's random numbers, clamped as
/// Curve25519 keys are. It is made on the heap, where nothing copies it.
fn private_key() -> Result<Box<[u8; 32]>> {
    let mut key = Box::new([0u8; 32]);
    let mut filled = 0;
    while filled < key.len() {
        let rest = &mut key[filled..];
        // SAFETY: `rest` is valid for its length.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e).context("getrandom");
            }
            continue;
        }
        filled += n as usize;
    }
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    Ok(key)
}

/// The mesh's WireGuard device, made for this run.
pub struct Device {
    socket: Mutex<Socket>,
    family: u16,
    /// The public half of this run's key, which the kernel derived.
    pub public_key: [u8; 32],
    pub port: u16,
    pub mtu: u32,
}

impl Device {
    /// Makes `arswg0` afresh, in place of any a killed run left, with a
    /// new key, listening on `port` (0: wherever the kernel picks), at
    /// `mtu`, and brings it up. It carries nothing until [`Self::set_peer`].
    // [spec:ars:req:network.wireguard]
    pub fn create(port: u16, mtu: u32) -> Result<Device> {
        if let Some(why) = missing() {
            bail!(why);
        }
        let mut socket = Socket::open().context("opening a generic netlink socket")?;
        let family = socket.family(netlink::FAMILY)?;
        remove()?;
        Cmd::new("ip")
            .args(["link", "add", "dev", DEVICE, "type", "wireguard"])
            .run()?;
        let made = Self::configure(socket, family, port, mtu);
        if made.is_err() {
            let _ = remove();
        }
        made
    }

    fn configure(mut socket: Socket, family: u16, port: u16, mtu: u32) -> Result<Device> {
        let mut key = private_key()?;
        let seq = socket.next_seq();
        let set = netlink::set_identity(family, seq, DEVICE, &key, port);
        wipe(&mut key[..]);
        socket
            .call(set?, |_| {})
            .with_context(|| format!("setting {DEVICE}'s key and port {port}"))?;
        let device = Device {
            socket: Mutex::new(socket),
            family,
            public_key: [0; 32],
            port,
            mtu,
        };
        let read = device.read()?;
        tun::bring_up(DEVICE, mtu)?;
        Ok(Device {
            public_key: read.public_key.context("the device has no public key")?,
            port: read.listen_port,
            ..device
        })
    }

    /// The device and its peers as the kernel has them.
    pub fn read(&self) -> Result<netlink::Device> {
        let mut socket = self.socket.lock().expect("netlink lock");
        let seq = socket.next_seq();
        let mut device = netlink::Device::default();
        socket
            .call(netlink::get_device(self.family, seq, DEVICE)?, |body| {
                netlink::add_device_message(&mut device, body)
            })
            .with_context(|| format!("reading {DEVICE}"))?;
        Ok(device)
    }

    /// Adds a peer, or sets its endpoint, keepalive and allowed addresses
    /// anew.
    // [spec:ars:req:network.wireguard]
    pub fn set_peer(&self, config: &PeerConfig) -> Result<()> {
        let mut socket = self.socket.lock().expect("netlink lock");
        let seq = socket.next_seq();
        socket
            .call(netlink::set_peer(self.family, seq, DEVICE, config)?, |_| {})
            .with_context(|| format!("adding a peer to {DEVICE}"))
    }

    /// Has WireGuard send the peer a keepalive at once, keeping its
    /// keepalive interval at `keepalive` (see [`netlink::rearm`]).
    // [spec:ars:req:network.wireguard]
    pub fn rearm(&self, public_key: &[u8; 32], keepalive: u16) -> Result<()> {
        let mut socket = self.socket.lock().expect("netlink lock");
        let seq = socket.next_seq();
        socket
            .call(
                netlink::rearm(self.family, seq, DEVICE, public_key, keepalive)?,
                |_| {},
            )
            .with_context(|| format!("having {DEVICE} send a peer a keepalive"))
    }

    pub fn remove_peer(&self, public_key: &[u8; 32]) -> Result<()> {
        let mut socket = self.socket.lock().expect("netlink lock");
        let seq = socket.next_seq();
        socket
            .call(
                netlink::remove_peer(self.family, seq, DEVICE, public_key)?,
                |_| {},
            )
            .with_context(|| format!("removing a peer from {DEVICE}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:network.mtu/test]
    #[test]
    fn the_device_takes_what_the_uplink_carries() {
        let v4: SocketAddr = "0.0.0.0:7843".parse().unwrap();
        let v6: SocketAddr = "[::]:7843".parse().unwrap();
        // 60 bytes of IPv4, UDP and WireGuard; 80 with IPv6.
        assert_eq!(device_mtu(9000, &[v4]), 8940);
        assert_eq!(device_mtu(9000, &[v4, v6]), 8920);
        assert_eq!(device_mtu(1500, &[v4, v6]), 1420);
        for uplink in [1500, 9000, 65_536] {
            let members = crate::mesh::mtu::network_mtu(uplink);
            assert!(members < device_mtu(uplink, &[v4, v6]), "{uplink}");
        }
        // A path as wide as the uplink carries the device's whole MTU; a
        // narrower one what fits its UDP payloads.
        let ceiling = transport::udp_ceiling(9000);
        assert_eq!(route_mtu(8920, ceiling), 8920);
        assert_eq!(route_mtu(8940, ceiling), 8920);
        assert_eq!(route_mtu(8920, 4000), 3968);
        assert_eq!(route_mtu(8920, 1473), 1441);
        assert_eq!(route_mtu(8920, 0), 0);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn each_key_is_new_and_clamped() {
        let a = private_key().unwrap();
        let b = private_key().unwrap();
        assert_ne!(a, b);
        for key in [&a, &b] {
            assert_eq!(key[0] & 7, 0);
            assert_eq!(key[31] & 0x80, 0);
            assert_eq!(key[31] & 0x40, 0x40);
        }
    }
}
