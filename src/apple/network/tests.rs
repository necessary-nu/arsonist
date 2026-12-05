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
    for denied in [
        "0.1.2.3",
        "127.0.0.1",
        "127.2.3.4",
        "169.254.1.2",
        "224.0.0.1",
        "239.1.2.3",
        "240.1.2.3",
        "255.255.255.255",
        "172.30.0.0",
        "172.30.0.1",
        "172.30.0.2",
        "172.30.2.2",
        "172.30.255.255",
        "192.168.10.2",
        "192.168.10.255",
        "100.66.1.2",
    ] {
        assert!(
            !addresses.permits(subnet, denied.parse().unwrap()),
            "{denied}"
        );
    }
    for allowed in [
        "1.1.1.1",
        "192.168.10.1",
        "10.4.5.6",
        "172.29.255.255",
        "172.31.0.0",
    ] {
        assert!(
            addresses.permits(subnet, allowed.parse().unwrap()),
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
    };
    uplink.current.host.insert("192.168.1.2".parse().unwrap());
    uplink
        .current
        .broadcast
        .insert("192.168.1.255".parse().unwrap());
    let candidates: Vec<_> = ["1.1.1.1", "192.168.1.1", "1.1.1.1", "9.9.9.9"]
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
        "169.254.1.1",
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
    };
    uplink.current.host.insert("192.168.1.2".parse().unwrap());
    uplink.set_allowlist(
        vec!["203.0.113.0/24".parse().unwrap()],
        &[Ipv4Addr::new(1, 1, 1, 1)],
    );
    assert!(uplink.allows("203.0.113.5:443".parse().unwrap()));
    assert!(uplink.allows("1.1.1.1:53".parse().unwrap()));
    assert!(!uplink.allows("1.1.1.1:443".parse().unwrap()));
    assert!(!uplink.allows("8.8.8.8:443".parse().unwrap()));
    assert!(!uplink.allows("192.168.1.2:443".parse().unwrap()));
    assert!(!uplink.allows("172.30.0.2:443".parse().unwrap()));
}
