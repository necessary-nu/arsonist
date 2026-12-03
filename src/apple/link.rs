use std::{
    io,
    os::unix::net::UnixDatagram,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{tcp, udp},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{EthernetAddress, IpCidr, Ipv4Address},
};

use crate::{apple::network::Uplink, net::SlotAddress};

mod datagrams;
mod device;
mod dhcp;
mod egress;
mod policy;

pub const CONTROL_PORT: u16 = 27222;

#[derive(Default)]
pub struct Statistics {
    pub dhcp_acks: usize,
    pub accepted_frames: usize,
    pub denied_frames: usize,
}

pub struct Link {
    endpoint: UnixDatagram,
    address: SlotAddress,
    guest_mac: EthernetAddress,
    host_mac: EthernetAddress,
    device: device::Packets,
    interface: Interface,
    sockets: SocketSet<'static>,
    control: SocketHandle,
    dhcp: SocketHandle,
    clock: Instant,
    connected: bool,
    next_connect: Instant,
    uplink: Option<Uplink>,
    egress: egress::Egress,
    datagrams: datagrams::Datagrams,
    dns: Vec<Ipv4Address>,
    pub statistics: Statistics,
}

impl Link {
    // [spec:ars:req:crabapple.guest.protocol]
    pub fn new(address: SlotAddress) -> Result<(Self, UnixDatagram)> {
        let (endpoint, worker) = UnixDatagram::pair()?;
        endpoint.set_nonblocking(true)?;
        let guest_mac = address
            .guest_mac
            .parse::<EthernetAddress>()
            .map_err(|()| anyhow::anyhow!("invalid assigned MAC"))?;
        let [a, b, c, d] = address.host_ip.octets();
        let host_mac = EthernetAddress([6, 1, a, b, c, d]);
        let mut config = Config::new(host_mac.into());
        let mut seed = [0; 8];
        // SAFETY: getentropy writes exactly the live eight-byte buffer.
        ensure!(
            unsafe { libc::getentropy(seed.as_mut_ptr().cast(), seed.len()) } == 0,
            "seeding the guest TCP connection: {}",
            io::Error::last_os_error()
        );
        config.random_seed = u64::from_ne_bytes(seed);
        let mut device = device::Packets::default();
        let mut interface = Interface::new(config, &mut device, StackInstant::ZERO);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(address.host_ip.into(), 30))
                .expect("one address fits");
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut control = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0; 64 * 1024]),
        );
        control.set_timeout(Some(StackDuration::from_secs(30)));
        control.set_keep_alive(Some(StackDuration::from_secs(5)));
        let control = sockets.add(control);
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 8192]);
        let mut dhcp = udp::Socket::new(buffer(), buffer());
        dhcp.bind(67)?;
        let dhcp = sockets.add(dhcp);
        Ok((
            Self {
                endpoint,
                address,
                guest_mac,
                host_mac,
                device,
                interface,
                sockets,
                control,
                dhcp,
                clock: Instant::now(),
                connected: false,
                next_connect: Instant::now(),
                uplink: None,
                egress: egress::Egress::default(),
                datagrams: datagrams::Datagrams::default(),
                dns: vec![],
                statistics: Statistics::default(),
            },
            worker,
        ))
    }

    pub fn with_network(
        address: SlotAddress,
        network: &crate::config::Network,
    ) -> Result<(Self, UnixDatagram)> {
        let uplink = Uplink::new(network)?;
        let dns = uplink.resolvers(&network.dns)?;
        let (mut link, worker) = Self::new(address)?;
        link.interface.set_any_ip(true);
        link.uplink = Some(uplink);
        link.dns = dns;
        Ok((link, worker))
    }

    pub fn poll(&mut self) -> Result<()> {
        if let Some(uplink) = &mut self.uplink {
            uplink.refresh()?;
        }
        let control = self.sockets.get_mut::<tcp::Socket>(self.control);
        if !self.connected
            && control.state() == tcp::State::Closed
            && Instant::now() >= self.next_connect
        {
            control.connect(
                self.interface.context(),
                (self.address.guest_ip, CONTROL_PORT),
                (self.address.host_ip, CONTROL_PORT),
            )?;
            self.next_connect = Instant::now() + Duration::from_secs(1);
        }
        let now = StackInstant::from_millis(
            self.clock.elapsed().as_millis().min(i64::MAX as u128) as i64
        );
        self.egress.poll(&mut self.sockets);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        let mut buffer = [0; 65536];
        for _ in 0..device::BURST {
            if self.device.outgoing.len() >= device::BURST {
                break;
            }
            let length = match self.endpoint.recv(&mut buffer) {
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error).context("receiving guest Ethernet"),
            };
            let mut allowed = policy::allowed(
                &buffer[..length],
                &self.address,
                self.guest_mac,
                self.host_mac,
            );
            if !allowed
                && let Some(uplink) = &self.uplink
                && let Some(route) = policy::tcp_route(
                    &buffer[..length],
                    &self.address,
                    self.guest_mac,
                    self.host_mac,
                )
            {
                allowed = self.egress.admit(
                    route,
                    self.address.guest_ip,
                    &mut self.sockets,
                    |destination| {
                        Ok(uplink
                            .connect(destination, nix::sys::socket::SockType::Stream)?
                            .into())
                    },
                );
            }
            let forwarded = !allowed
                && self.uplink.as_ref().is_some_and(|uplink| {
                    policy::udp_route(
                        &buffer[..length],
                        &self.address,
                        self.guest_mac,
                        self.host_mac,
                    )
                    .is_some_and(|route| {
                        uplink.allows(route.destination)
                            && self.datagrams.send(route, |destination| {
                                Ok(uplink
                                    .connect(destination, nix::sys::socket::SockType::Datagram)?
                                    .into())
                            })
                    })
                });
            if forwarded {
                self.statistics.accepted_frames += 1;
            } else if allowed && self.device.incoming.len() < device::BURST {
                self.device.incoming.push_back(buffer[..length].to_vec());
                self.statistics.accepted_frames += 1;
            } else {
                self.statistics.denied_frames += 1;
            }
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
        }
        self.egress.poll(&mut self.sockets);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        let socket = self.sockets.get_mut::<udp::Socket>(self.dhcp);
        for _ in 0..8 {
            if !socket.can_recv() || !socket.can_send() {
                break;
            }
            let (length, remote) = socket.recv_slice(&mut buffer)?;
            if remote.endpoint.port != 68 {
                continue;
            }
            if let Some((reply, ack)) =
                dhcp::reply(&buffer[..length], &self.address, self.guest_mac, &self.dns)
            {
                socket.send_slice(&reply, (Ipv4Address::BROADCAST, 68))?;
                self.statistics.dhcp_acks += usize::from(ack);
            }
        }
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        if let Some(uplink) = &self.uplink {
            self.datagrams.poll(
                &self.address,
                self.guest_mac,
                self.host_mac,
                &mut self.device.outgoing,
                |destination| uplink.allows(destination),
            );
        }
        while let Some(frame) = self.device.outgoing.front() {
            match self.endpoint.send(frame) {
                Ok(written) => ensure!(written == frame.len(), "partial guest Ethernet datagram"),
                // Darwin reports ENOBUFS when a Unix datagram peer's receive queue is full.
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    break;
                }
                Err(error) => return Err(error).context("sending guest Ethernet"),
            }
            self.device.outgoing.pop_front();
        }
        let control = self.sockets.get::<tcp::Socket>(self.control);
        if control.may_send() || control.can_recv() {
            self.connected = true;
        }
        Ok(())
    }

    pub fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<usize>> {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.control);
        if socket.can_recv() {
            return Ok(Some(socket.recv_slice(buffer)?));
        }
        ensure!(
            !self.connected || socket.may_recv(),
            "guest control connection closed"
        );
        Ok(None)
    }

    pub fn send(&mut self, bytes: &[u8]) -> Result<usize> {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.control);
        ensure!(
            !self.connected || socket.may_send(),
            "guest control connection closed"
        );
        if socket.can_send() {
            Ok(socket.send_slice(bytes)?)
        } else {
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests;
