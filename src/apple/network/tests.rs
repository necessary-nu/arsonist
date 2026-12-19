use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::fd::AsFd,
    time::{Duration, Instant},
};

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, poll};

use super::*;

#[test]
fn route_selection_requires_one_exact_interface() {
    assert_eq!(
        default_interface("route to: default\n  interface: en0\nflags: UP\n").unwrap(),
        "en0"
    );
    for bad in [
        "",
        "interface:\n",
        "interface: en0 en1",
        "interfaces: en0",
        "interface: en0\ninterface: en1",
    ] {
        assert!(default_interface(bad).is_err(), "{bad}");
    }
}

#[test]
fn egress_excludes_host_siblings_and_nonunicast() {
    let subnet = "172.30.0.0/16".parse().unwrap();
    let mut addresses = Addresses::default();
    addresses.host.insert("192.168.10.2".parse().unwrap());
    addresses.host.insert("100.66.1.2".parse().unwrap());
    addresses
        .broadcast
        .insert("192.168.10.255".parse().unwrap());
    addresses
        .uplink_networks
        .push("144.76.103.128/26".parse().unwrap());
    for denied in [
        "0.1.2.3",
        "10.4.5.6",
        "100.64.0.1",
        "100.66.1.2",
        "127.0.0.1",
        "127.2.3.4",
        "144.76.103.129",
        "169.254.1.2",
        "172.16.0.1",
        "172.29.255.255",
        "172.30.0.0",
        "172.30.0.1",
        "172.30.0.2",
        "172.30.2.2",
        "172.30.255.255",
        "172.31.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.10.1",
        "192.168.10.2",
        "192.168.10.255",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.1.2.3",
        "240.1.2.3",
        "255.255.255.255",
    ] {
        assert!(
            !addresses.permits(subnet, denied.parse().unwrap(), false),
            "{denied}"
        );
    }
    for allowed in ["1.1.1.1", "8.8.8.8", "144.76.103.192", "93.184.216.34"] {
        assert!(
            addresses.permits(subnet, allowed.parse().unwrap(), false),
            "{allowed}"
        );
    }
}

#[test]
fn missing_and_loopback_uplinks_fail_closed() {
    for name in ["", "arsonist-no-if", "lo0", "en0\0suffix"] {
        let network = Network {
            uplink: Some(name.into()),
            ..Network::default()
        };
        assert!(Uplink::new(&network).is_err(), "{name}");
    }
}

fn verify_flags(fd: &impl std::os::fd::AsFd) {
    assert!(
        FdFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFD).unwrap())
            .contains(FdFlag::FD_CLOEXEC)
    );
    assert!(
        OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL).unwrap())
            .contains(OFlag::O_NONBLOCK)
    );
}

#[test]
fn bound_tcp_transfers_and_preserves_nonblocking_flags() {
    assert!(!nix::unistd::getuid().is_root());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let std::net::SocketAddr::V4(destination) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let index = if_nametoindex("lo0").unwrap();
    let fd = socket::connect(index, destination, SockType::Stream).unwrap();
    verify_flags(&fd);
    let mut client = TcpStream::from(fd);
    assert_eq!(
        poll(
            &mut [PollFd::new(client.as_fd(), PollFlags::POLLOUT)],
            1000u16
        )
        .unwrap(),
        1
    );
    assert!(client.take_error().unwrap().is_none());
    assert_eq!(client.peer_addr().unwrap(), destination.into());
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut server = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{error}"),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    server.set_nonblocking(false).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client.write_all(b"guest request").unwrap();
    let mut bytes = [0; 13];
    server.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"guest request");
    server.write_all(b"reply").unwrap();
    let mut bytes = [0; 5];
    let mut received = 0;
    while received < bytes.len() {
        match client.read(&mut bytes[received..]) {
            Ok(length) => {
                assert!(length > 0);
                received += length;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{error}"),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(&bytes, b"reply");
}

#[test]
fn bound_udp_accepts_only_the_connected_peer() {
    assert!(!nix::unistd::getuid().is_root());
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let outsider = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let std::net::SocketAddr::V4(destination) = server.local_addr().unwrap() else {
        unreachable!()
    };
    let fd = socket::connect(
        if_nametoindex("lo0").unwrap(),
        destination,
        SockType::Datagram,
    )
    .unwrap();
    verify_flags(&fd);
    let client = UdpSocket::from(fd);
    assert_eq!(client.send(b"request").unwrap(), 7);
    let mut buffer = [0; 64];
    let (length, peer) = server.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"request");
    outsider.send_to(b"unauthorized", peer).unwrap();
    server.send_to(b"reply", peer).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match client.recv(&mut buffer) {
            Ok(length) => {
                assert_eq!(&buffer[..length], b"reply");
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{error}"),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        client.recv(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn invalid_bindings_never_return_an_unbound_socket() {
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    for kind in [SockType::Stream, SockType::Datagram] {
        assert!(socket::connect(0, destination, kind).is_err());
        assert!(socket::connect(u32::MAX, destination, kind).is_err());
    }
    assert!(socket::connect(if_nametoindex("lo0").unwrap(), destination, SockType::Raw).is_err());
}

#[test]
fn resolver_selection_uses_the_egress_policy() {
    let mut uplink = Uplink {
        name: "synthetic".into(),
        index: 1,
        subnet: "172.30.0.0/16".parse().unwrap(),
        current: Addresses::default(),
        allowlist: None,
        allowed_dns: BTreeSet::new(),
        reach: vec![],
    };
    uplink.current.host.insert("192.168.1.2".parse().unwrap());
    uplink
        .current
        .broadcast
        .insert("192.168.1.255".parse().unwrap());
    let candidates: Vec<_> = ["1.1.1.1", "8.8.8.8", "1.1.1.1", "9.9.9.9"]
        .map(|s| s.parse().unwrap())
        .into();
    assert_eq!(
        uplink.select_resolvers(&candidates).unwrap(),
        candidates[..2]
            .iter()
            .copied()
            .chain([candidates[3]])
            .collect::<Vec<_>>()
    );
    for invalid in [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "100.100.100.100",
        "169.254.1.1",
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.255",
        "172.30.0.2",
        "224.0.0.1",
    ] {
        assert!(
            uplink
                .select_resolvers(&[invalid.parse().unwrap()])
                .is_err()
        );
    }
    assert!(uplink.select_resolvers(&[]).is_err());
    let too_many = ["1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8"].map(|s| s.parse().unwrap());
    assert!(uplink.select_resolvers(&too_many).is_err());
}

// [spec:ars:req:sandbox.network/test]
#[test]
fn allowlist_restricts_uplink_egress_and_permits_dns() {
    let mut uplink = Uplink {
        name: "en0".into(),
        index: 1,
        subnet: "172.30.0.0/16".parse().unwrap(),
        current: Addresses::default(),
        allowlist: None,
        allowed_dns: BTreeSet::new(),
        reach: vec![],
    };
    uplink.current.host.insert("192.168.1.2".parse().unwrap());
    uplink.set_allowlist(
        vec![
            "93.184.216.0/24".parse().unwrap(),
            "10.20.0.0/24".parse().unwrap(),
        ],
        &[Ipv4Addr::new(1, 1, 1, 1)],
    );
    assert!(uplink.allows("93.184.216.34:443".parse().unwrap()));
    assert!(uplink.allows("10.20.0.5:443".parse().unwrap()));
    assert!(uplink.allows("1.1.1.1:53".parse().unwrap()));
    assert!(!uplink.allows("1.1.1.1:443".parse().unwrap()));
    assert!(!uplink.allows("8.8.8.8:443".parse().unwrap()));
    assert!(!uplink.allows("192.168.1.2:443".parse().unwrap()));
    assert!(!uplink.allows("172.30.0.2:443".parse().unwrap()));
}

// [spec:ars:req:macos-linux.link.destination-isolation/test]
#[test]
fn apple_egress_matches_linux_destination_isolation() -> Result<(), String> {
    struct Observed {
        egress_denied: Vec<(&'static str, bool)>,
        egress_public_allowed: bool,
        allowlist_private_allowed: bool,
        allowlist_uplink_peer_allowed: bool,
        allowlist_still_denied: Vec<(&'static str, bool)>,
        netmask_cidr: Option<String>,
        bad_netmask_none: bool,
    }
    fn produce() -> Observed {
        let mut uplink = Uplink {
            name: "en0".into(),
            index: 1,
            subnet: "172.30.0.0/16".parse().unwrap(),
            current: Addresses::default(),
            allowlist: None,
            allowed_dns: BTreeSet::new(),
            reach: vec![],
        };
        uplink.current.host.insert("10.20.0.2".parse().unwrap());
        uplink
            .current
            .broadcast
            .insert("10.20.0.255".parse().unwrap());
        uplink
            .current
            .uplink_networks
            .push("144.76.103.128/26".parse().unwrap());

        let egress_cases = [
            "10.20.0.5:443",
            "172.16.1.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "144.76.103.129:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "203.0.113.5:443",
            "224.0.0.1:443",
            "172.30.0.2:443",
        ];
        let egress_denied = egress_cases
            .into_iter()
            .map(|addr| (addr, uplink.allows(addr.parse().unwrap())))
            .collect();
        let egress_public_allowed = uplink.allows("1.1.1.1:443".parse().unwrap());

        uplink.set_allowlist(
            vec![
                "10.20.0.0/24".parse().unwrap(),
                "144.76.103.128/26".parse().unwrap(),
                "127.0.0.0/8".parse().unwrap(),
                "169.254.0.0/16".parse().unwrap(),
                "203.0.113.0/24".parse().unwrap(),
                "224.0.0.0/4".parse().unwrap(),
                "172.30.0.0/16".parse().unwrap(),
            ],
            &[Ipv4Addr::new(1, 1, 1, 1)],
        );
        let allowlist_private_allowed = uplink.allows("10.20.0.5:443".parse().unwrap());
        let allowlist_uplink_peer_allowed = uplink.allows("144.76.103.129:443".parse().unwrap());
        let still_denied_cases = [
            "10.20.0.2:443",
            "10.20.0.255:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "203.0.113.5:443",
            "224.0.0.1:443",
            "172.30.0.2:443",
        ];
        let allowlist_still_denied = still_denied_cases
            .into_iter()
            .map(|addr| (addr, uplink.allows(addr.parse().unwrap())))
            .collect();

        let netmask_cidr = Ipv4Cidr::from_netmask(
            Ipv4Addr::new(144, 76, 103, 150),
            Ipv4Addr::new(255, 255, 255, 192),
        )
        .map(|c| c.to_string());
        let bad_netmask_none =
            Ipv4Cidr::from_netmask(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 255, 0))
                .is_none();

        Observed {
            egress_denied,
            egress_public_allowed,
            allowlist_private_allowed,
            allowlist_uplink_peer_allowed,
            allowlist_still_denied,
            netmask_cidr,
            bad_netmask_none,
        }
    }
    fn check(
        Observed {
            egress_denied,
            egress_public_allowed,
            allowlist_private_allowed,
            allowlist_uplink_peer_allowed,
            allowlist_still_denied,
            netmask_cidr,
            bad_netmask_none,
        }: Observed,
    ) -> Result<(), String> {
        for (addr, allowed) in egress_denied {
            if allowed {
                return Err(format!("egress must deny {addr}"));
            }
        }
        if !egress_public_allowed {
            return Err("egress must allow public unicast".into());
        }
        if !allowlist_private_allowed || !allowlist_uplink_peer_allowed {
            return Err("allowlist must permit explicitly allowed private/uplink peers".into());
        }
        for (addr, allowed) in allowlist_still_denied {
            if allowed {
                return Err(format!("allowlist must still deny {addr}"));
            }
        }
        if netmask_cidr.as_deref() != Some("144.76.103.128/26") || !bad_netmask_none {
            return Err(format!("unexpected netmask parsing: {netmask_cidr:?}"));
        }
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:stack.network.reach/test]
#[test]
fn reach_takes_egress_units_past_the_private_drop() -> Result<(), String> {
    struct Reached {
        named: bool,
        unnamed: bool,
        host_in_reach: bool,
        slot: bool,
        public: bool,
        without_reach: bool,
    }
    fn produce() -> Reached {
        let uplink = |reach: Vec<Ipv4Cidr>| {
            let mut uplink = Uplink {
                name: "en0".into(),
                index: 1,
                subnet: "172.30.0.0/16".parse().unwrap(),
                current: Addresses::default(),
                allowlist: None,
                allowed_dns: BTreeSet::new(),
                reach: vec![],
            };
            uplink.current.host.insert("100.64.0.1".parse().unwrap());
            uplink.set_reach(reach);
            uplink
        };
        let tailnet = uplink(vec![
            "100.88.89.55/32".parse().unwrap(),
            "100.64.0.0/16".parse().unwrap(),
        ]);
        let allows = |uplink: &Uplink, to: &str| uplink.allows(to.parse().unwrap());
        Reached {
            named: allows(&tailnet, "100.88.89.55:8200"),
            unnamed: allows(&tailnet, "100.88.89.56:8200"),
            host_in_reach: allows(&tailnet, "100.64.0.1:8200"),
            slot: allows(&tailnet, "172.30.0.2:22"),
            public: allows(&tailnet, "1.1.1.1:443"),
            without_reach: allows(&uplink(vec![]), "100.88.89.55:8200"),
        }
    }
    fn check(
        Reached {
            named,
            unnamed,
            host_in_reach,
            slot,
            public,
            without_reach,
        }: Reached,
    ) -> Result<(), String> {
        let expected = [
            ("a destination in reach", named, true),
            ("a tailnet address outside reach", unnamed, false),
            ("the host's own address inside reach", host_in_reach, false),
            ("a slot", slot, false),
            ("a public destination", public, true),
            (
                "a reach destination with no reach set",
                without_reach,
                false,
            ),
        ];
        for (what, allowed, wanted) in expected {
            if allowed != wanted {
                return Err(format!("{what}: allowed {allowed}, wanted {wanted}"));
            }
        }
        Ok(())
    }
    check(produce())
}
