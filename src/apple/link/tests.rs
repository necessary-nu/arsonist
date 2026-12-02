use super::*;
use std::time::Duration;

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
        socket
            .connect(interface.context(), (address.host_ip, CONTROL_PORT), 49152)
            .unwrap();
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
    let mut sent = false;
    let mut received = vec![];
    let deadline = Instant::now() + Duration::from_secs(3);
    while received.len() < 12 {
        assert!(Instant::now() < deadline);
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
}
