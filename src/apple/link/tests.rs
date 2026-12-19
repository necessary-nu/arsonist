use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::net::UnixListener,
    time::Duration,
};

use smoltcp::socket::tcp;

use super::*;

fn address() -> SlotAddress {
    "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap()
}

#[test]
fn dropping_a_link_closes_its_host_egress_connection() {
    let address = address();
    let (mut link, _worker) = Link::new(address.clone(), None, vec![], None).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    host.set_nonblocking(true).unwrap();
    let (mut remote, _) = listener.accept().unwrap();
    remote
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    assert!(link.flows.admit(
        policy::TcpRoute {
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 443),
            source_port: 40000,
            syn: true,
        },
        address.guest_ip,
        &mut link.sockets,
        |_| Ok(flows::Upstream::Tcp(host))
    ));
    drop(link);
    assert_eq!(remote.read(&mut [0]).unwrap(), 0);
}

struct Client {
    endpoint: UnixDatagram,
    device: device::Packets,
    interface: Interface,
    sockets: SocketSet<'static>,
    clock: Instant,
    port: u16,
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
        Self {
            endpoint,
            device,
            interface,
            sockets: SocketSet::new(vec![]),
            clock: Instant::now(),
            port: 49152,
        }
    }

    fn listen(&mut self, address: &SlotAddress, port: u16) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        socket.listen((address.guest_ip, port)).unwrap();
        self.sockets.add(socket)
    }

    /// Start a TCP connection to the gateway's `port`.
    fn dial(&mut self, address: &SlotAddress, port: u16) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 65536]),
        );
        self.port += 1;
        socket
            .connect(
                self.interface.context(),
                (address.host_ip, port),
                (address.guest_ip, self.port),
            )
            .unwrap();
        self.sockets.add(socket)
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

/// Run both stacks until `done` says so.
fn drive(
    link: &mut Link,
    client: &mut Client,
    mut done: impl FnMut(&mut Link, &mut Client) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(link, client) {
        assert!(Instant::now() < deadline, "timed out");
        client.poll();
        link.poll().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn send(client: &mut Client, handle: SocketHandle, bytes: &[u8]) -> bool {
    let socket = client.sockets.get_mut::<tcp::Socket>(handle);
    socket.can_send() && socket.send_slice(bytes).unwrap() == bytes.len()
}

fn received(client: &mut Client, handle: SocketHandle, into: &mut Vec<u8>) {
    let socket = client.sockets.get_mut::<tcp::Socket>(handle);
    if socket.can_recv() {
        let mut bytes = [0; 64];
        let n = socket.recv_slice(&mut bytes).unwrap();
        into.extend_from_slice(&bytes[..n]);
    }
}

// [spec:ars:req:crabapple.guest.protocol/test]
// [spec:ars:req:crabapple.isolation.network/test]
// [spec:ars:req:crabapple.isolation.signing/test]
#[test]
fn the_host_dials_guest_control_and_agent() {
    let address = address();
    let dir = nix::unistd::mkdtemp("/tmp/arsonist-link-XXXXXX").unwrap();
    let agent = UnixListener::bind(dir.join("agent.sock")).unwrap();
    let (mut link, endpoint) =
        Link::new(address.clone(), None, vec![], Some(dir.join("agent.sock"))).unwrap();
    let mut client = Client::new(endpoint, &address);

    // The guest is not listening yet; the host keeps trying until it is.
    let until = Instant::now() + Duration::from_millis(300);
    drive(&mut link, &mut client, |_, _| Instant::now() >= until);
    assert!(link.take_control().is_none());
    let control = client.listen(&address, CONTROL_PORT);
    let mut stream = None;
    drive(&mut link, &mut client, |link, _| {
        stream = stream.take().or_else(|| link.take_control());
        stream.is_some()
    });
    let mut stream = stream.unwrap();
    stream.write_all(b"host hello\n").unwrap();
    let mut heard = vec![];
    drive(&mut link, &mut client, |_, client| {
        received(client, control, &mut heard);
        heard == b"host hello\n"
    });
    drive(&mut link, &mut client, |_, client| {
        send(client, control, b"guest reply\n")
    });
    let mut reply = vec![];
    drive(&mut link, &mut client, |_, _| {
        let mut bytes = [0; 64];
        if let Ok(n) = stream.read(&mut bytes) {
            reply.extend_from_slice(&bytes[..n]);
        }
        reply == b"guest reply\n"
    });

    // The guest connecting to the gateway gets no answer.
    let refused = client.dial(&address, CONTROL_PORT);
    let until = Instant::now() + Duration::from_millis(300);
    drive(&mut link, &mut client, |_, _| Instant::now() >= until);
    assert_eq!(
        client.sockets.get::<tcp::Socket>(refused).state(),
        tcp::State::SynSent
    );
    assert!(link.take_control().is_none());

    let ssh = client.listen(&address, SSH_AGENT_PORT);
    link.dial_ssh_agent().unwrap();
    let (mut served, _) = agent.accept().unwrap();
    served.set_nonblocking(true).unwrap();
    drive(&mut link, &mut client, |_, client| {
        send(client, ssh, b"agent request")
    });
    let mut request = vec![];
    drive(&mut link, &mut client, |_, _| {
        let mut bytes = [0; 64];
        if let Ok(n) = served.read(&mut bytes) {
            request.extend_from_slice(&bytes[..n]);
        }
        request == b"agent request"
    });
    served.write_all(b"agent reply").unwrap();
    let mut reply = vec![];
    drive(&mut link, &mut client, |_, client| {
        received(client, ssh, &mut reply);
        reply == b"agent reply"
    });
    fs_cleanup(&dir);
}

// [spec:ars:req:sandbox.stdio+1/test]
// [spec:ars:req:sandbox.bridges+1/test]
#[test]
fn the_host_dials_guest_stdio_and_bridge() {
    let address = address();
    let host_svc = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host_port = host_svc.local_addr().unwrap().port();
    let (mut link, endpoint) = Link::new(address.clone(), None, vec![], None).unwrap();
    let mut client = Client::new(endpoint, &address);

    let guest_stdio = client.listen(&address, STDIO_PORT);
    let mut host_stdio = link.dial_stdio().unwrap();
    host_stdio.set_nonblocking(true).unwrap();
    host_stdio.write_all(b"stdin-bytes").unwrap();
    let mut heard = vec![];
    drive(&mut link, &mut client, |_, client| {
        received(client, guest_stdio, &mut heard);
        heard == b"stdin-bytes"
    });
    drive(&mut link, &mut client, |_, client| {
        send(client, guest_stdio, b"stdout-bytes")
    });
    let mut reply = vec![];
    drive(&mut link, &mut client, |_, _| {
        let mut buf = [0u8; 32];
        if let Ok(n) = host_stdio.read(&mut buf) {
            reply.extend_from_slice(&buf[..n]);
        }
        reply == b"stdout-bytes"
    });

    let guest_bridge = client.listen(&address, BRIDGE_PORT);
    link.dial_bridge(&HostEndpoint::Tcp { port: host_port })
        .unwrap();
    let (mut served, _) = host_svc.accept().unwrap();
    served.set_nonblocking(true).unwrap();
    drive(&mut link, &mut client, |_, client| {
        send(client, guest_bridge, b"mcp-req")
    });
    let mut req = vec![];
    drive(&mut link, &mut client, |_, _| {
        let mut buf = [0u8; 32];
        if let Ok(n) = served.read(&mut buf) {
            req.extend_from_slice(&buf[..n]);
        }
        req == b"mcp-req"
    });
    served.write_all(b"mcp-res").unwrap();
    let mut res = vec![];
    drive(&mut link, &mut client, |_, client| {
        received(client, guest_bridge, &mut res);
        res == b"mcp-res"
    });
}

fn fs_cleanup(dir: &std::path::Path) {
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn full_buffers_preserve_frames_until_the_peer_reads() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (mut link, endpoint) = Link::new(address, None, vec![], None).unwrap();
    link.control = Control::Taken;
    endpoint.set_nonblocking(true).unwrap();
    nix::sys::socket::setsockopt(&endpoint, nix::sys::socket::sockopt::RcvBuf, &4096).unwrap();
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
    let (mut link, endpoint) = Link::new(address.clone(), None, vec![], None).unwrap();
    link.control = Control::Taken;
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
