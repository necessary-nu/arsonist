use std::net::TcpListener;

use smoltcp::{
    iface::{Config, Interface},
    time::Instant as StackInstant,
    wire::{EthernetAddress, IpCidr},
};

use super::*;
use crate::{
    apple::link::{device::Packets, policy},
    net::SlotAddress,
};

struct Fixture {
    flows: Flows,
    address: SlotAddress,
    host_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    host: Interface,
    guest: Interface,
    host_packets: Packets,
    guest_packets: Packets,
    host_sockets: SocketSet<'static>,
    guest_sockets: SocketSet<'static>,
    client: SocketHandle,
    clock: Instant,
}

impl Fixture {
    fn new() -> Self {
        let address = "172.30.0.0/16"
            .parse::<crate::net::Subnet>()
            .unwrap()
            .slot(0)
            .unwrap();
        let host_mac = EthernetAddress([6, 1, 172, 30, 0, 1]);
        let guest_mac = address.guest_mac.parse::<EthernetAddress>().unwrap();
        let mut host_packets = Packets::default();
        let mut guest_packets = Packets::default();
        let mut host = Interface::new(
            Config::new(host_mac.into()),
            &mut host_packets,
            StackInstant::ZERO,
        );
        host.update_ip_addrs(|ips| ips.push(IpCidr::new(address.host_ip.into(), 30)).unwrap());
        host.set_any_ip(true);
        let mut guest = Interface::new(
            Config::new(guest_mac.into()),
            &mut guest_packets,
            StackInstant::ZERO,
        );
        guest.update_ip_addrs(|ips| ips.push(IpCidr::new(address.guest_ip.into(), 30)).unwrap());
        guest
            .routes_mut()
            .add_default_ipv4_route(address.host_ip)
            .unwrap();
        let mut client = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 4096]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        );
        client
            .connect(
                guest.context(),
                (Ipv4Addr::new(203, 0, 113, 1), 443),
                (address.guest_ip, 40000),
            )
            .unwrap();
        let mut guest_sockets = SocketSet::new(vec![]);
        let client = guest_sockets.add(client);
        Self {
            flows: Flows::default(),
            address,
            host_mac,
            guest_mac,
            host,
            guest,
            host_packets,
            guest_packets,
            host_sockets: SocketSet::new(vec![]),
            guest_sockets,
            client,
            clock: Instant::now(),
        }
    }

    fn poll(&mut self, connect: &mut impl FnMut(SocketAddrV4) -> Result<TcpStream>) {
        let mut connect = |destination| connect(destination).map(Upstream::Tcp);
        let now = StackInstant::from_millis(self.clock.elapsed().as_millis() as i64);
        self.guest
            .poll(now, &mut self.guest_packets, &mut self.guest_sockets);
        while let Some(frame) = self.guest_packets.outgoing.pop_front() {
            let allowed = policy::allowed(&frame, &self.address, self.guest_mac, self.host_mac)
                || policy::tcp_route(&frame, &self.address, self.guest_mac, self.host_mac)
                    .is_some_and(|route| {
                        self.flows.admit(
                            route,
                            self.address.guest_ip,
                            &mut self.host_sockets,
                            &mut connect,
                        )
                    });
            if allowed {
                self.host_packets.incoming.push_back(frame);
                self.host
                    .poll(now, &mut self.host_packets, &mut self.host_sockets);
            }
        }
        self.flows.poll(&mut self.host_sockets);
        self.host
            .poll(now, &mut self.host_packets, &mut self.host_sockets);
        while let Some(frame) = self.host_packets.outgoing.pop_front() {
            self.guest_packets.incoming.push_back(frame);
        }
    }
}

#[test]
fn tcp_forwarding_preserves_backpressure_and_half_closes() {
    for host_first in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut connections = 0;
        let mut connect = |destination: SocketAddrV4| {
            assert_eq!(
                destination,
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 443)
            );
            connections += 1;
            let host = TcpStream::connect(listener.local_addr().unwrap())?;
            host.set_nonblocking(true)?;
            Ok(host)
        };
        let mut fixture = Fixture::new();
        let request: Vec<_> = (0..250_000).map(|i| (i % 251) as u8).collect();
        let response: Vec<_> = (0..200_000).map(|i| (i % 239) as u8).collect();
        let mut server: Option<TcpStream> = None;
        let mut request_sent = 0;
        let mut response_sent = 0;
        let mut request_received = vec![];
        let mut response_received = vec![];
        let mut client_closed = false;
        let mut server_closed = false;
        let mut server_eof = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            fixture.poll(&mut connect);
            if server.is_none() {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(true).unwrap();
                        server = Some(socket);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
                }
            }
            let client = fixture.guest_sockets.get_mut::<tcp::Socket>(fixture.client);
            if client.can_send() && request_sent < request.len() {
                request_sent += client.send_slice(&request[request_sent..]).unwrap();
            }
            if request_sent == request.len()
                && !client_closed
                && (!host_first || !client.may_recv())
            {
                client.close();
                client_closed = true;
            }
            if client.can_recv() {
                client
                    .recv(|bytes| {
                        response_received.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
            if let Some(server) = &mut server {
                let mut buffer = [0; 8192];
                match server.read(&mut buffer) {
                    Ok(0) => {
                        server_eof = true;
                        assert_eq!(request_received, request);
                    }
                    Ok(count) => request_received.extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
                }
                if (server_eof || (host_first && request_received.len() == request.len()))
                    && response_sent < response.len()
                {
                    match server.write(&response[response_sent..]) {
                        Ok(count) => response_sent += count,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("{error}"),
                    }
                }
                if response_sent == response.len() && !server_closed {
                    server.shutdown(Shutdown::Write).unwrap();
                    server_closed = true;
                }
            }
            if server_closed
                && client_closed
                && !client.may_recv()
                && fixture
                    .flows
                    .flows
                    .iter()
                    .all(|flow| flow.upstream.is_none())
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "forwarding stalled: request {request_sent}/{}, response {}/{}",
                request_received.len(),
                response_received.len(),
                response_sent
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(response_received, response);
        assert_eq!(request_received, request);
        assert_eq!(connections, 1);
        if !host_first {
            assert_eq!(fixture.host_sockets.iter().count(), 0);
        }
    }
}

#[test]
fn denied_and_unsolicited_flows_do_not_allocate_sockets() {
    let mut fixture = Fixture::new();
    let route = |syn| TcpRoute {
        destination: "203.0.113.1:443".parse().unwrap(),
        source_port: 40000,
        syn,
    };
    assert!(!fixture.flows.admit(
        route(false),
        fixture.address.guest_ip,
        &mut fixture.host_sockets,
        |_| panic!("unsolicited connection")
    ));
    assert!(!fixture.flows.admit(
        route(true),
        fixture.address.guest_ip,
        &mut fixture.host_sockets,
        |_| anyhow::bail!("policy denied")
    ));
    assert!(fixture.flows.flows.is_empty());
    assert_eq!(fixture.host_sockets.iter().count(), 0);
}

#[test]
fn concurrent_peers_keep_streams_separate() {
    let mut fixture = Fixture::new();
    let mut second = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4096]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    );
    second
        .connect(
            fixture.guest.context(),
            (Ipv4Addr::new(203, 0, 113, 1), 443),
            (fixture.address.guest_ip, 40001),
        )
        .unwrap();
    let second = fixture.guest_sockets.add(second);
    let clients = [fixture.client, second];
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut connect = |_| {
        let stream = TcpStream::connect(listener.local_addr().unwrap())?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    };
    let mut peers: Vec<(TcpStream, Vec<u8>)> = vec![];
    let markers = [b"first", b"other"];
    let mut sent = [false; 2];
    let mut received = [vec![], vec![]];
    let deadline = Instant::now() + Duration::from_secs(5);
    while received.iter().any(|bytes| bytes.len() < 5) {
        fixture.poll(&mut connect);
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(true).unwrap();
                peers.push((socket, vec![]));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{error}"),
        }
        for (index, handle) in clients.iter().enumerate() {
            let client = fixture.guest_sockets.get_mut::<tcp::Socket>(*handle);
            if client.can_send() && !sent[index] {
                assert_eq!(client.send_slice(markers[index]).unwrap(), 5);
                sent[index] = true;
            }
            if client.can_recv() {
                client
                    .recv(|bytes| {
                        received[index].extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
        }
        for (peer, bytes) in &mut peers {
            if bytes.len() == 5 {
                continue;
            }
            let mut buffer = [0; 5];
            match peer.read(&mut buffer[..5 - bytes.len()]) {
                Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("{error}"),
            }
            if bytes.len() == 5 {
                peer.write_all(bytes).unwrap();
            }
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(peers.len(), 2);
    assert_eq!(fixture.flows.flows.len(), 2);
    assert_eq!(received[0], b"first");
    assert_eq!(received[1], b"other");
}

#[test]
fn flow_limit_and_handshake_timeout_release_resources() {
    let mut fixture = Fixture::new();
    // Stay below macOS's default 256-fd soft limit when opening both ends of each flow.
    let limit = 16;
    fixture.flows.limit = Some(limit);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut peers = vec![];
    for index in 0..limit {
        let route = TcpRoute {
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 40000 + index as u16),
            source_port: 40000,
            syn: true,
        };
        assert!(fixture.flows.admit(
            route,
            fixture.address.guest_ip,
            &mut fixture.host_sockets,
            |_| {
                let stream = TcpStream::connect(listener.local_addr().unwrap())?;
                stream.set_nonblocking(true)?;
                peers.push(listener.accept()?.0);
                Ok(Upstream::Tcp(stream))
            }
        ));
    }
    assert_eq!(fixture.flows.flows.len(), limit);
    let route = TcpRoute {
        destination: "203.0.113.1:443".parse().unwrap(),
        source_port: 40000,
        syn: true,
    };
    assert!(!fixture.flows.admit(
        route,
        fixture.address.guest_ip,
        &mut fixture.host_sockets,
        |_| panic!("flow limit exceeded")
    ));
    for flow in &mut fixture.flows.flows {
        flow.started = Instant::now() - CONNECT_TIMEOUT;
    }
    fixture.flows.poll(&mut fixture.host_sockets);
    assert!(fixture.flows.flows.is_empty());
    assert_eq!(fixture.host_sockets.iter().count(), 0);
    for mut peer in peers {
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    }
}
