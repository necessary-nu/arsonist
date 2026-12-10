//! A member's networks inside its guest: its network address on `eth0` and
//! a route for each network's subnet, set over rtnetlink, since an image
//! need not ship `ip`. The kernel's `ip=` argument has already given
//! `eth0` the unit's own address and brought it up.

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
const HEADER_LEN: usize = 16;
const ALIGN: usize = 4;

/// The smallest MTU an IPv4 link may have.
const MIN_MTU: u32 = 68;
/// The route metric that is its MTU, `RTAX_MTU` in `linux/rtnetlink.h`,
/// which the libc crate does not name.
const RTAX_MTU: u16 = 2;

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
// [spec:ars:req:network.guest]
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
// [spec:ars:req:network.guest]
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

/// The kernel's answer to request `seq` among the messages of `reply`:
/// `None` if `reply` does not hold it.
fn answer(reply: &[u8], seq: u32) -> Option<Result<(), Errno>> {
    let mut rest = reply;
    while rest.len() >= HEADER_LEN {
        let word = |at: usize| u32::from_ne_bytes(rest[at..at + 4].try_into().expect("4 bytes"));
        let len = word(0) as usize;
        if len < HEADER_LEN || len > rest.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([rest[4], rest[5]]);
        if word(8) == seq && i32::from(kind) == libc::NLMSG_ERROR && len >= HEADER_LEN + 4 {
            let code = i32::from_ne_bytes(rest[16..20].try_into().expect("4 bytes"));
            return Some(match code {
                0 => Ok(()),
                code => Err(Errno::from_raw(-code)),
            });
        }
        rest = &rest[align(len).min(rest.len())..];
    }
    None
}

fn request(socket: &OwnedFd, message: &[u8], seq: u32) -> Result<(), Errno> {
    sendto(
        socket.as_raw_fd(),
        message,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut buf = vec![0u8; 8192];
    loop {
        let len = recv(socket.as_raw_fd(), &mut buf, MsgFlags::empty())?;
        if let Some(result) = answer(&buf[..len], seq) {
            return result;
        }
    }
}

/// Refuses what the kernel would refuse less clearly, or not at all.
// [spec:ars:req:network.guest]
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

/// Gives `device` each network's address and the route for its subnet,
/// from that address through the gateway with the network's MTU. The
/// address goes first: the kernel takes a route's source only once it is
/// one of the device's own.
// [spec:ars:req:network.guest]
pub(super) fn join(device: &str, networks: &[NetworkGuest]) -> Result<()> {
    if networks.is_empty() {
        return Ok(());
    }
    for network in networks {
        check(network)?;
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

    // [spec:ars:req:network.guest/test]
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

    // [spec:ars:req:network.guest/test]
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

    // [spec:ars:req:network.guest/test]
    #[test]
    fn answers_are_found_by_sequence_number() {
        let error = |seq: u32, code: i32| {
            let mut bytes = header(2, 0, seq, 36);
            bytes.extend_from_slice(&code.to_ne_bytes());
            bytes.extend_from_slice(&header(24, FLAGS, seq, 16));
            bytes
        };
        let done = header(3, 2, 5, 16);
        let reply = [done.clone(), error(4, 0), error(5, -libc::EEXIST)].concat();
        assert_eq!(answer(&reply, 4), Some(Ok(())));
        assert_eq!(answer(&reply, 5), Some(Err(Errno::EEXIST)));
        assert_eq!(answer(&reply, 6), None);
        assert_eq!(answer(&done, 5), None, "only an error message answers");
        assert_eq!(
            answer(&reply[..20], 4),
            None,
            "a cut message answers nothing"
        );
    }

    // [spec:ars:req:network.guest/test]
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
        let garage = NetworkGuest {
            network: "garage".into(),
            address: Ipv4Addr::new(10, 78, 0, 17),
            subnet: Ipv4Addr::new(10, 78, 0, 0),
            prefix: 16,
            ..fdb()
        };
        join("member0", &[fdb(), garage.clone()]).unwrap();
        join("member0", &[fdb()]).expect("joining again replaces what is there");

        let addresses = ip(&["-4", "-o", "address", "show", "dev", "member0"]);
        for address in ["172.31.0.10/30", "10.77.0.2/32", "10.78.0.17/32"] {
            assert!(
                addresses.contains(&format!("inet {address} ")),
                "{addresses}"
            );
        }
        let routes = ip(&["-4", "route", "show", "dev", "member0"]);
        for route in [
            "10.77.0.0/24 via 172.31.0.9 src 10.77.0.2 mtu 1414",
            "10.78.0.0/16 via 172.31.0.9 src 10.78.0.17 mtu 1414",
        ] {
            assert!(routes.lines().any(|l| l.trim() == route), "{routes}");
        }
        let chosen = ip(&["-4", "route", "get", "10.77.0.33"]);
        assert!(
            chosen.contains("via 172.31.0.9 dev member0 src 10.77.0.2"),
            "{chosen}"
        );
        let e = join("nothing0", &[fdb()]).unwrap_err();
        assert!(format!("{e:#}").starts_with("finding nothing0"), "{e:#}");
    }

    /// The same calls init makes, against a dummy device in an
    /// unprivileged namespace. Where the host lets no user create one, it
    /// says so and checks nothing.
    // [spec:ars:req:network.guest/test]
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
