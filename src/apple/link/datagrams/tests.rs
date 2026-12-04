use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
};

use super::*;

fn addresses() -> (SlotAddress, EthernetAddress, EthernetAddress) {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let guest = address.guest_mac.parse().unwrap();
    (address, guest, EthernetAddress([6, 1, 172, 30, 0, 1]))
}

fn server() -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
}

fn connected(peer: SocketAddr) -> Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.connect(peer)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn route(port: u16, payload: &[u8]) -> UdpRoute<'_> {
    UdpRoute {
        destination: "203.0.113.1:53".parse().unwrap(),
        source_port: port,
        payload,
    }
}

#[test]
fn connected_flows_preserve_datagrams_and_reject_other_peers() {
    assert!(!nix::unistd::getuid().is_root());
    let server = server();
    let outsider = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut datagrams = Datagrams::default();
    let (address, guest, host) = addresses();
    let mut peers = vec![];
    for (port, payload) in [(40000, b"one".as_slice()), (40001, b"two")] {
        assert!(datagrams.send(route(port, payload), |_| connected(
            server.local_addr().unwrap()
        )));
        let mut buffer = [0; 32];
        let (length, peer) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], payload);
        peers.push(peer);
    }
    assert_ne!(peers[0], peers[1]);
    outsider.send_to(b"unauthorized", peers[0]).unwrap();
    server.send_to(b"reply", peers[0]).unwrap();
    server.send_to(b"", peers[1]).unwrap();
    let mut frames = VecDeque::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while frames.len() < 2 {
        datagrams.poll(&address, guest, host, &mut frames, |_| true);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut replies = BTreeMap::new();
    for frame in frames {
        let ethernet = EthernetFrame::new_checked(frame.as_slice()).unwrap();
        assert_eq!(ethernet.src_addr(), host);
        assert_eq!(ethernet.dst_addr(), guest);
        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(ip.dst_addr(), address.guest_ip);
        assert!(ip.dont_frag() && !ip.more_frags());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
        assert_eq!(udp.src_port(), 53);
        replies.insert(udp.dst_port(), udp.payload().to_vec());
    }
    assert_eq!(replies[&40000], b"reply");
    assert!(replies[&40001].is_empty());
    assert!(datagrams.send(route(40000, b"again"), |_| panic!("flow was not reused")));
    let mut buffer = [0; 32];
    let (length, peer) = server.recv_from(&mut buffer).unwrap();
    assert_eq!(peer, peers[0]);
    assert_eq!(&buffer[..length], b"again");
}

#[test]
fn large_replies_fragment_with_bounded_queueing() {
    let server = server();
    nix::sys::socket::setsockopt(&server, nix::sys::socket::sockopt::SndBuf, &(128 * 1024))
        .unwrap();
    let mut datagrams = Datagrams::default();
    let (address, guest, host) = addresses();
    assert!(datagrams.send(route(40000, b"request"), |_| connected(
        server.local_addr().unwrap()
    )));
    let (_, peer) = server.recv_from(&mut [0; 32]).unwrap();
    let payload: Vec<_> = (0..65507).map(|i| (i % 251) as u8).collect();
    assert_eq!(server.send_to(&payload, peer).unwrap(), payload.len());
    let mut outgoing = VecDeque::from(vec![vec![]; BURST - 1]);
    let deadline = Instant::now() + Duration::from_secs(2);
    while datagrams.pending.is_empty() {
        datagrams.poll(&address, guest, host, &mut outgoing, |_| true);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let count = datagrams.pending.len();
    assert!(count > 0 && count <= 44);
    assert_eq!(outgoing.len(), BURST);
    for _ in 0..3 {
        datagrams.poll(&address, guest, host, &mut outgoing, |_| true);
        assert_eq!(datagrams.pending.len(), count);
        assert_eq!(outgoing.len(), BURST);
    }
    let first = outgoing.pop_back().unwrap();
    outgoing.clear();
    datagrams.poll(&address, guest, host, &mut outgoing, |_| true);
    outgoing.push_front(first);
    assert!(datagrams.pending.is_empty());
    let mut fragments = BTreeMap::new();
    let mut identity = None;
    for frame in outgoing.into_iter().rev() {
        assert!(frame.len() <= MTU);
        let ethernet = EthernetFrame::new_checked(frame.as_slice()).unwrap();
        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert!(ip.verify_checksum());
        assert!(!ip.dont_frag());
        assert_eq!(ip.src_addr(), Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(ip.dst_addr(), address.guest_ip);
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(*identity.get_or_insert(ip.ident()), ip.ident());
        if ip.more_frags() {
            assert_eq!(ip.payload().len() % 8, 0);
        }
        assert_eq!(
            ip.more_frags(),
            usize::from(ip.frag_offset()) + ip.payload().len() < 65515
        );
        assert!(
            fragments
                .insert(ip.frag_offset(), ip.payload().to_vec())
                .is_none()
        );
    }
    let mut reassembled = vec![];
    for (offset, bytes) in fragments {
        assert_eq!(usize::from(offset), reassembled.len());
        reassembled.extend(bytes);
    }
    let udp = UdpPacket::new_checked(reassembled.as_slice()).unwrap();
    assert!(udp.verify_checksum(
        &Ipv4Addr::new(203, 0, 113, 1).into(),
        &address.guest_ip.into()
    ));
    assert_eq!(udp.dst_port(), 40000);
    assert_eq!(udp.payload(), payload);
}

#[test]
fn flow_limits_and_revocation_release_sockets() {
    let server = server();
    let mut datagrams = Datagrams::default();
    let (address, guest, host) = addresses();
    for port in 40000..40000 + MAX_FLOWS as u16 {
        assert!(datagrams.send(route(port, b"request"), |_| connected(
            server.local_addr().unwrap()
        )));
    }
    assert_eq!(datagrams.flows.len(), MAX_FLOWS);
    let (oldest, flow) = datagrams.flows.get_index_mut(1).unwrap();
    let oldest = *oldest;
    let local = flow.socket.local_addr().unwrap();
    flow.last_used -= Duration::from_secs(1);
    datagrams.pending_key = Some(oldest);
    datagrams.pending.push_back(vec![0; 1500]);
    assert!(datagrams.send(route(50000, b"request"), |_| connected(
        server.local_addr().unwrap()
    )));
    assert_eq!(datagrams.flows.len(), MAX_FLOWS);
    assert!(!datagrams.flows.contains_key(&oldest));
    assert!(datagrams.flows.contains_key(&Key {
        port: 40000,
        destination: oldest.destination,
    }));
    assert!(datagrams.pending.is_empty() && datagrams.pending_key.is_none());
    assert_port_free(local);
    for flow in datagrams.flows.values_mut() {
        flow.last_used = Instant::now() - IDLE_TIMEOUT;
    }
    datagrams.poll(&address, guest, host, &mut VecDeque::new(), |_| true);
    assert!(datagrams.flows.is_empty());
    for expire in [true, false] {
        assert!(datagrams.send(route(40000, b"request"), |_| connected(
            server.local_addr().unwrap()
        )));
        let (key, flow) = datagrams.flows.get_index_mut(0).unwrap();
        let local = flow.socket.local_addr().unwrap();
        datagrams.pending_key = Some(*key);
        datagrams.pending.push_back(vec![0; 1500]);
        if expire {
            flow.last_used = Instant::now() - IDLE_TIMEOUT;
        }
        let mut outgoing = VecDeque::new();
        datagrams.poll(&address, guest, host, &mut outgoing, |_| expire);
        assert!(datagrams.flows.is_empty());
        assert!(datagrams.pending.is_empty() && outgoing.is_empty());
        assert_port_free(local);
    }
    assert!(!datagrams.send(route(40000, b"request"), |_| anyhow::bail!("policy denied")));
    assert!(datagrams.flows.is_empty());
}

/// Concurrent tests using `pre_exec` fork briefly before `exec` closes
/// `O_CLOEXEC` sockets, which can delay port release by a few milliseconds.
fn assert_port_free(local: SocketAddr) {
    let deadline = Instant::now() + Duration::from_millis(200);
    loop {
        match UdpSocket::bind(local) {
            Ok(_) => return,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("port {local} still bound: {e}"),
        }
    }
}
