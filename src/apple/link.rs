//! The guest's network card, in userspace: Crabapple hands its Ethernet
//! frames to Arsonist over a datagram socket, and this answers them. It is
//! the guest's DHCP server and gateway, carries its TCP and UDP out through
//! the uplink as the host's own sockets, and dials the guest's control and
//! ssh agent ports from the gateway. Anything else is dropped.
//!
//! The host dials, not the guest, because macOS's local network privacy
//! stops a launch agent connecting to its own network, the gateway's, but
//! lets it listen.

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::unix::net::{UnixDatagram, UnixStream},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::sys::socket::SockType;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{tcp, udp},
    time::Instant as StackInstant,
    wire::{EthernetAddress, IpCidr, Ipv4Address},
};

use super::{
    network::Uplink,
    protocol::{BRIDGE_PORT, CONTROL_PORT, SSH_AGENT_PORT, STDIO_PORT},
};
use crate::{net::SlotAddress, sandbox::io::HostEndpoint};

mod datagrams;
mod device;
mod dhcp;
mod flows;
mod policy;

const REFRESH: Duration = Duration::from_secs(1);
/// How often to try the guest's control port until it listens.
const REDIAL: Duration = Duration::from_millis(50);
/// Abort an unanswered control SYN quickly; smoltcp's TCP backoff otherwise stalls boot by seconds.
const CONTROL_SYN_RETRY: Duration = Duration::from_millis(250);

pub struct Link {
    endpoint: UnixDatagram,
    address: SlotAddress,
    guest_mac: EthernetAddress,
    host_mac: EthernetAddress,
    device: device::Packets,
    interface: Interface,
    sockets: SocketSet<'static>,
    dhcp: SocketHandle,
    clock: Instant,
    uplink: Option<Uplink>,
    refreshed: Instant,
    flows: flows::Flows,
    datagrams: datagrams::Datagrams,
    dns: Vec<Ipv4Address>,
    pub(super) ssh_agent: Option<PathBuf>,
    control: Control,
    next_port: u16,
}

/// One control connection per boot.
enum Control {
    Dialing {
        at: Instant,
    },
    Connecting {
        ours: UnixStream,
        handle: SocketHandle,
        at: Instant,
    },
    Connected(UnixStream),
    Taken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeStatus {
    Pending,
    Connected,
    Failed,
}

impl Link {
    /// The link, and the socket to give Crabapple for the guest's NIC.
    pub fn new(
        address: SlotAddress,
        uplink: Option<Uplink>,
        dns: Vec<Ipv4Address>,
        ssh_agent: Option<PathBuf>,
    ) -> Result<(Self, UnixDatagram)> {
        ensure!(dns.len() <= 3, "DHCP offers at most three DNS servers");
        let (endpoint, worker) = UnixDatagram::pair()?;
        endpoint.set_nonblocking(true)?;
        let guest_mac = address
            .guest_mac
            .parse::<EthernetAddress>()
            .map_err(|()| anyhow::anyhow!("invalid guest MAC"))?;
        let [a, b, c, d] = address.host_ip.octets();
        let host_mac = EthernetAddress([6, 1, a, b, c, d]);
        let mut config = Config::new(host_mac.into());
        config.random_seed = rand_seed()?;
        let mut device = device::Packets::default();
        let mut interface = Interface::new(config, &mut device, StackInstant::ZERO);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(address.host_ip.into(), 30))
                .expect("one address fits");
        });
        // Answer for whatever the guest connects to, as its gateway does.
        interface.set_any_ip(true);
        let mut sockets = SocketSet::new(vec![]);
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
                dhcp,
                clock: Instant::now(),
                uplink,
                refreshed: Instant::now(),
                flows: flows::Flows::default(),
                datagrams: datagrams::Datagrams::default(),
                dns,
                ssh_agent,
                control: Control::Dialing { at: Instant::now() },
                next_port: 49152,
            },
            worker,
        ))
    }

    /// Reconfigure this link for a Linux stack unit: disable macOS guest
    /// control-port redialing and raise the concurrent TCP flow limit.
    // [spec:ars:req:macos-linux.stack-router.policy]
    pub(crate) fn configure_stack(&mut self, max_flows: usize) {
        self.control = Control::Taken;
        self.flows.set_limit(max_flows);
    }

    pub(crate) fn address(&self) -> &SlotAddress {
        &self.address
    }

    pub(crate) fn guest_mac(&self) -> EthernetAddress {
        self.guest_mac
    }

    pub(crate) fn host_mac(&self) -> EthernetAddress {
        self.host_mac
    }

    pub(crate) fn recv_raw(&mut self, buffer: &mut [u8]) -> Result<Option<usize>> {
        if self.device.outgoing.len() >= device::BURST {
            return Ok(None);
        }
        match self.endpoint.recv(buffer) {
            Ok(length) => Ok(Some(length)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error).context("receiving guest Ethernet"),
        }
    }

    pub(crate) fn enqueue_outgoing(&mut self, frame: Vec<u8>) {
        if self.device.outgoing.len() < device::BURST * 4 {
            self.device.outgoing.push_back(frame);
        }
    }

    pub(crate) fn accept_local(&mut self, frame: &[u8]) {
        self.accept(frame);
        let now = StackInstant::from_millis(self.clock.elapsed().as_millis() as i64);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
    }

    pub(crate) fn dial_tcp_stream(
        &mut self,
        guest_port: u16,
        stream: TcpStream,
    ) -> Result<SocketHandle> {
        stream.set_nonblocking(true)?;
        self.dial(guest_port, flows::Upstream::Tcp(stream))
    }

    pub(crate) fn dial_unix_stream(
        &mut self,
        guest_port: u16,
        stream: UnixStream,
    ) -> Result<SocketHandle> {
        stream.set_nonblocking(true)?;
        self.dial(guest_port, flows::Upstream::Unix(stream))
    }

    pub(crate) fn dial_probe(&mut self, guest_port: u16) -> Result<SocketHandle> {
        self.dial(guest_port, flows::Upstream::Probe)
    }

    pub(crate) fn probe_status(&self, handle: SocketHandle) -> ProbeStatus {
        if !self.flows.contains(handle) {
            return ProbeStatus::Failed;
        }
        match self.sockets.get::<tcp::Socket>(handle).state() {
            tcp::State::Established => ProbeStatus::Connected,
            tcp::State::SynSent | tcp::State::SynReceived => ProbeStatus::Pending,
            _ => ProbeStatus::Failed,
        }
    }

    pub(crate) fn abort_flow(&mut self, handle: SocketHandle) {
        self.flows.abort(handle, &mut self.sockets);
    }

    pub(crate) fn poll_without_recv(&mut self) -> Result<bool> {
        if let Some(uplink) = &mut self.uplink
            && self.refreshed.elapsed() >= REFRESH
        {
            uplink.refresh()?;
            self.refreshed = Instant::now();
        }
        let now = StackInstant::from_millis(self.clock.elapsed().as_millis() as i64);
        let mut moved = false;
        self.flows.poll(&mut self.sockets);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        let mut buffer = [0; 4096];
        self.answer_dhcp(&mut buffer)?;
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
                // Darwin says ENOBUFS when the peer's receive queue is full.
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    break;
                }
                Err(error) => return Err(error).context("sending guest Ethernet"),
            }
            self.device.outgoing.pop_front();
            moved = true;
        }
        Ok(moved)
    }

    /// The guest's control connection, once it has answered.
    pub fn take_control(&mut self) -> Option<UnixStream> {
        match std::mem::replace(&mut self.control, Control::Taken) {
            Control::Connected(stream) => Some(stream),
            other => {
                self.control = other;
                None
            }
        }
    }

    // [spec:ars:req:crabapple.isolation.signing]
    /// Dial the guest's ssh agent port for a connection to the host's.
    pub fn dial_ssh_agent(&mut self) -> Result<()> {
        let socket = self
            .ssh_agent
            .as_ref()
            .context("this boot has no ssh agent")?;
        let stream = UnixStream::connect(socket)
            .with_context(|| format!("connecting to {}", socket.display()))?;
        stream.set_nonblocking(true)?;
        self.dial(SSH_AGENT_PORT, flows::Upstream::Unix(stream))?;
        Ok(())
    }

    /// Dial the guest's framed stdio port and return the host's stream end.
    // [spec:ars:req:sandbox.stdio+1]
    pub fn dial_stdio(&mut self) -> Result<UnixStream> {
        let (ours, theirs) = UnixStream::pair()?;
        theirs.set_nonblocking(true)?;
        self.dial(STDIO_PORT, flows::Upstream::Unix(theirs))?;
        Ok(ours)
    }

    /// Dial the guest's bridge port to carry one client to a host endpoint.
    // [spec:ars:req:sandbox.bridges+1]
    pub fn dial_bridge(&mut self, target: &HostEndpoint) -> Result<()> {
        let upstream = match target {
            HostEndpoint::Unix { path } => {
                let stream = UnixStream::connect(path)
                    .with_context(|| format!("connecting to {}", path.display()))?;
                stream.set_nonblocking(true)?;
                flows::Upstream::Unix(stream)
            }
            HostEndpoint::Tcp { port } => {
                let stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port))
                    .with_context(|| format!("connecting to 127.0.0.1:{port}"))?;
                stream.set_nonblocking(true)?;
                flows::Upstream::Tcp(stream)
            }
        };
        self.dial(BRIDGE_PORT, upstream)?;
        Ok(())
    }

    fn dial(&mut self, port: u16, upstream: flows::Upstream) -> Result<SocketHandle> {
        let local = SocketAddrV4::new(self.address.host_ip, self.next_port);
        self.next_port = self.next_port.checked_add(1).unwrap_or(49152);
        self.flows.dial(
            &mut self.interface,
            &mut self.sockets,
            local,
            SocketAddrV4::new(self.address.guest_ip, port),
            upstream,
        )
    }

    fn redial_control(&mut self) -> Result<()> {
        self.control = match std::mem::replace(&mut self.control, Control::Taken) {
            Control::Dialing { at } if Instant::now() >= at => {
                let (ours, theirs) = UnixStream::pair()?;
                ours.set_nonblocking(true)?;
                theirs.set_nonblocking(true)?;
                let handle = self.dial(CONTROL_PORT, flows::Upstream::Unix(theirs))?;
                Control::Connecting {
                    ours,
                    handle,
                    at: Instant::now(),
                }
            }
            Control::Connecting { handle, at, .. }
                if !self.flows.contains(handle)
                    || (self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::SynSent
                        && at.elapsed() >= CONTROL_SYN_RETRY) =>
            {
                self.flows.abort(handle, &mut self.sockets);
                Control::Dialing {
                    at: Instant::now() + REDIAL,
                }
            }
            Control::Connecting { ours, handle, .. }
                if self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Established =>
            {
                Control::Connected(ours)
            }
            other => other,
        };
        Ok(())
    }

    /// Move whatever is waiting, in both directions. Returns whether any
    /// frame moved, so the caller can come straight back while it is busy.
    pub fn poll(&mut self) -> Result<bool> {
        self.redial_control()?;
        if let Some(uplink) = &mut self.uplink
            && self.refreshed.elapsed() >= REFRESH
        {
            uplink.refresh()?;
            self.refreshed = Instant::now();
        }
        let now = StackInstant::from_millis(self.clock.elapsed().as_millis() as i64);
        let mut moved = false;
        self.flows.poll(&mut self.sockets);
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
            moved = true;
            self.accept(&buffer[..length]);
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
        }
        self.flows.poll(&mut self.sockets);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        self.answer_dhcp(&mut buffer)?;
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
                // Darwin says ENOBUFS when the peer's receive queue is full.
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    break;
                }
                Err(error) => return Err(error).context("sending guest Ethernet"),
            }
            self.device.outgoing.pop_front();
            moved = true;
        }
        Ok(moved)
    }

    // [spec:ars:req:crabapple.isolation.network]
    /// Queue one frame from the guest for the stack, forward it, or drop it.
    fn accept(&mut self, frame: &[u8]) {
        let (address, guest, host) = (&self.address, self.guest_mac, self.host_mac);
        let mut allowed = policy::allowed(frame, address, guest, host);
        if !allowed && let Some(route) = policy::tcp_route(frame, address, guest, host) {
            let uplink = &self.uplink;
            allowed = self
                .flows
                .admit(route, address.guest_ip, &mut self.sockets, |destination| {
                    ensure!(
                        *destination.ip() != address.host_ip,
                        "the guest may not connect to the gateway"
                    );
                    let uplink = uplink.as_ref().context("this link has no uplink")?;
                    Ok(flows::Upstream::Tcp(
                        uplink.connect(destination, SockType::Stream)?.into(),
                    ))
                });
        }
        if !allowed
            && let Some(uplink) = &self.uplink
            && let Some(route) = policy::udp_route(frame, address, guest, host)
            && uplink.allows(route.destination)
            && self.datagrams.send(route, |destination| {
                Ok(uplink.connect(destination, SockType::Datagram)?.into())
            })
        {
            return;
        }
        if allowed && self.device.incoming.len() < device::BURST {
            self.device.incoming.push_back(frame.to_vec());
        }
    }

    fn answer_dhcp(&mut self, buffer: &mut [u8]) -> Result<()> {
        let socket = self.sockets.get_mut::<udp::Socket>(self.dhcp);
        for _ in 0..8 {
            if !socket.can_recv() || !socket.can_send() {
                break;
            }
            let (length, remote) = socket.recv_slice(buffer)?;
            if remote.endpoint.port != 68 {
                continue;
            }
            if let Some(reply) =
                dhcp::reply(&buffer[..length], &self.address, self.guest_mac, &self.dns)
            {
                socket.send_slice(&reply, (Ipv4Address::BROADCAST, 68))?;
            }
        }
        Ok(())
    }
}

fn rand_seed() -> Result<u64> {
    let mut seed = [0; 8];
    // SAFETY: getentropy fills exactly the buffer it is given.
    ensure!(
        unsafe { libc::getentropy(seed.as_mut_ptr().cast(), seed.len()) } == 0,
        "getentropy: {}",
        io::Error::last_os_error()
    );
    Ok(u64::from_ne_bytes(seed))
}

#[cfg(test)]
mod tests;
