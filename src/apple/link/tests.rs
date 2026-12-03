use super::*;
use std::time::Duration;

#[test]
fn dropping_a_link_closes_its_host_egress_connection() {
    use std::{
        io::Read,
        net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    };
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (mut link, _worker) = Link::new(address.clone()).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    host.set_nonblocking(true).unwrap();
    let (mut remote, _) = listener.accept().unwrap();
    remote
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    assert!(link.egress.admit(
        policy::TcpRoute {
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 443),
            source_port: 40000,
            syn: true,
        },
        address.guest_ip,
        &mut link.sockets,
        |_| Ok(host)
    ));
    drop(link);
    assert_eq!(remote.read(&mut [0]).unwrap(), 0);
}

struct Client {
    endpoint: UnixDatagram,
    device: device::Packets,
    interface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    clock: Instant,
}

impl Client {
    fn new(endpoint: UnixDatagram, address: &SlotAddress) -> Self {
        endpoint.set_nonblocking(true).unwrap();
        let mut device = device::Packets::default();
        let mut interface = Interface::new(
            Config::new(address.guest_mac.parse::<EthernetAddress>().unwrap().into()),
            &mut device,
            StackInstant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(address.guest_ip.into(), 30))
                .unwrap();
        });
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        socket.listen((address.guest_ip, CONTROL_PORT)).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Self {
            endpoint,
            device,
            interface,
            sockets,
            handle,
            clock: Instant::now(),
        }
    }

    fn poll(&mut self) {
        let mut bytes = [0; 65536];
        for _ in 0..device::BURST {
            match self.endpoint.recv(&mut bytes) {
                Ok(length) => self.device.incoming.push_back(bytes[..length].to_vec()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
        self.interface.poll(
            StackInstant::from_millis(self.clock.elapsed().as_millis() as i64),
            &mut self.device,
            &mut self.sockets,
        );
        while let Some(packet) = self.device.outgoing.pop_front() {
            self.endpoint.send(&packet).unwrap();
        }
    }
}

#[test]
fn private_endpoint_carries_one_tcp_connection() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (mut link, endpoint) = Link::new(address.clone()).unwrap();
    let mut client = Client::new(endpoint, &address);
    client.sockets.get_mut::<tcp::Socket>(client.handle).abort();
    let listen_at = Instant::now() + Duration::from_millis(200);
    let mut listening = false;
    let mut sent = false;
    let mut received = vec![];
    let deadline = Instant::now() + Duration::from_secs(3);
    while received.len() < 12 {
        assert!(Instant::now() < deadline);
        if !listening && Instant::now() >= listen_at {
            client
                .sockets
                .get_mut::<tcp::Socket>(client.handle)
                .listen((address.guest_ip, CONTROL_PORT))
                .unwrap();
            listening = true;
        }
        client.poll();
        link.poll().unwrap();
        let socket = client.sockets.get_mut::<tcp::Socket>(client.handle);
        if socket.can_send() && !sent {
            assert_eq!(socket.send_slice(b"guest hello\n").unwrap(), 12);
            sent = true;
        }
        let mut bytes = [0; 32];
        if let Some(length) = link.receive(&mut bytes).unwrap() {
            received.extend_from_slice(&bytes[..length]);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, b"guest hello\n");
    assert_eq!(link.send(b"host reply\n").unwrap(), 11);
    let mut received = vec![];
    while received.len() < 11 {
        assert!(Instant::now() < deadline);
        client.poll();
        link.poll().unwrap();
        let socket = client.sockets.get_mut::<tcp::Socket>(client.handle);
        let mut bytes = [0; 32];
        if socket.can_recv() {
            let length = socket.recv_slice(&mut bytes).unwrap();
            received.extend_from_slice(&bytes[..length]);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, b"host reply\n");
    client.sockets.get_mut::<tcp::Socket>(client.handle).abort();
    while link.receive(&mut [0; 32]).is_ok() {
        assert!(Instant::now() < deadline);
        client.poll();
        link.poll().unwrap();
    }
    client
        .sockets
        .get_mut::<tcp::Socket>(client.handle)
        .listen((address.guest_ip, CONTROL_PORT))
        .unwrap();
    link.next_connect = Instant::now();
    for _ in 0..10 {
        link.poll().unwrap();
        client.poll();
        assert!(link.receive(&mut [0; 32]).is_err());
        assert_eq!(
            client.sockets.get::<tcp::Socket>(client.handle).state(),
            tcp::State::Listen
        );
    }
}

#[test]
fn full_buffers_preserve_frames_until_the_peer_reads() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (mut link, endpoint) = Link::new(address).unwrap();
    endpoint.set_nonblocking(true).unwrap();
    nix::sys::socket::setsockopt(&endpoint, nix::sys::socket::sockopt::RcvBuf, &4096).unwrap();
    link.next_connect = Instant::now() + Duration::from_secs(60);
    for index in 0..device::BURST {
        link.device
            .outgoing
            .push_back(vec![index as u8; device::MTU]);
    }
    link.poll().unwrap();
    let queued = link.device.outgoing.len();
    assert!(queued > 0 && queued < device::BURST);
    for _ in 0..3 {
        link.poll().unwrap();
        assert_eq!(link.device.outgoing.len(), queued);
    }
    let mut received = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while received < device::BURST {
        assert!(Instant::now() < deadline);
        let mut frame = [0; device::MTU];
        loop {
            match endpoint.recv(&mut frame) {
                Ok(length) => {
                    assert_eq!(length, device::MTU);
                    assert_eq!(frame, [received as u8; device::MTU]);
                    received += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
        link.poll().unwrap();
    }
    assert!(link.device.outgoing.is_empty());
    drop(endpoint);
    link.device.outgoing.push_back(vec![0; device::MTU]);
    assert!(
        link.poll().is_err(),
        "closed peer was treated as congestion"
    );
}

#[test]
fn anyip_never_claims_the_guest_address() {
    use smoltcp::wire::{ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol};
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (mut link, endpoint) = Link::new(address.clone()).unwrap();
    link.interface.set_any_ip(true);
    link.next_connect = Instant::now() + Duration::from_secs(60);
    endpoint.set_nonblocking(true).unwrap();
    for destination in [
        address.guest_ip,
        "203.0.113.1".parse().unwrap(),
        address.host_ip,
    ] {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: link.guest_mac,
            source_protocol_addr: address.guest_ip,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: destination,
        };
        let mut bytes = vec![0; 14 + arp.buffer_len()];
        let mut frame = EthernetFrame::new_unchecked(&mut bytes);
        frame.set_src_addr(link.guest_mac);
        frame.set_dst_addr(EthernetAddress::BROADCAST);
        frame.set_ethertype(EthernetProtocol::Arp);
        arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
        endpoint.send(&bytes).unwrap();
        link.poll().unwrap();
        let mut received = [0; 1514];
        if destination == address.host_ip {
            let length = endpoint.recv(&mut received).unwrap();
            let frame = EthernetFrame::new_checked(&received[..length]).unwrap();
            let packet = ArpPacket::new_checked(frame.payload()).unwrap();
            assert!(
                matches!(ArpRepr::parse(&packet).unwrap(), ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply, source_protocol_addr, ..
            } if source_protocol_addr == address.host_ip)
            );
        } else {
            assert_eq!(
                endpoint.recv(&mut received).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}
