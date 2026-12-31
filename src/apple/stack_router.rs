//! Shared userspace L3/L4 router for macOS Linux stacks. Holds every running
//! stack unit's `UnixDatagram` NIC endpoint in one event loop, enforcing
//! `stack::network::unit_rules` (source anti-spoofing, stateful inter-unit
//! `links`, host TCP readiness probing, hardened `egress`, and default drop)
//! plus host `tcp`, `udp`, and SNI-routed passthrough `tls` `publish`
//! listeners.

use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    os::unix::net::{UnixDatagram, UnixStream},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use smoltcp::{
    iface::SocketHandle,
    phy::ChecksumCapabilities,
    wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, IpProtocol, Ipv4Packet,
        Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
    },
};

use super::{
    link::{Link, ProbeStatus},
    network::Uplink,
};
use crate::{
    net::SlotAddress,
    stack::{
        client_hello::{self, Hello, MAX_HELLO},
        file::NetworkMode,
        network::UnitRules,
        port::{PortProto, Protocol, PublishProto},
        tls_routes::Routes,
    },
    warn,
};

/// Raised per-unit TCP flow cap so multi-service stacks do not saturate the
/// single-job slot limit.
pub const STACK_UNIT_MAX_FLOWS: usize = 1024;
const MAX_CONNTRACK: usize = 8192;
const CONNTRACK_IDLE: Duration = Duration::from_secs(300);
const UDP_PUBLISH_IDLE: Duration = Duration::from_secs(120);
const TLS_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const BURST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: Protocol,
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

struct FlowEntry {
    last_seen: Instant,
}

struct AttachedUnit {
    link: Link,
    rules: UnitRules,
}

struct TcpPublishListener {
    listener: TcpListener,
    target: SocketAddrV4,
}

struct UdpPublishListener {
    socket: UdpSocket,
    target: SocketAddrV4,
    next_port: u16,
    peer_to_port: HashMap<SocketAddrV4, (u16, Instant)>,
    port_to_peer: HashMap<u16, (SocketAddrV4, Instant)>,
}

struct TlsPublishListener {
    listener: TcpListener,
    host_port: u16,
}

struct ActiveProbe {
    guest_ip: Ipv4Addr,
    handle: SocketHandle,
    deadline: Instant,
    reply: mpsc::Sender<bool>,
}

struct AttachRequest {
    rules: UnitRules,
    address: SlotAddress,
    uplink: Option<Uplink>,
    dns: Vec<Ipv4Addr>,
    reply: mpsc::Sender<Result<UnixDatagram>>,
}

enum RouterCmd {
    Attach(Box<AttachRequest>),
    Detach {
        guest_ip: Ipv4Addr,
        reply: mpsc::Sender<()>,
    },
    UpdatePolicy {
        units: Vec<UnitRules>,
        tls_routes: Routes,
        reply: mpsc::Sender<Result<()>>,
    },
    ProbeTcp {
        guest_ip: Ipv4Addr,
        port: u16,
        timeout: Duration,
        reply: mpsc::Sender<bool>,
    },
    DialUnix {
        target: SocketAddrV4,
        stream: UnixStream,
    },
    QueryPorts {
        reply: mpsc::Sender<PublishedAddresses>,
    },
    Stop,
}

#[derive(Debug, Default, Clone)]
pub struct PublishedAddresses {
    pub tcp: BTreeMap<u16, SocketAddrV4>,
    pub udp: BTreeMap<u16, SocketAddrV4>,
    pub tls: BTreeMap<u16, SocketAddrV4>,
}

/// Handle to the running userspace stack router thread.
// [spec:ars:req:macos-linux.stack-router.policy]
// [spec:ars:req:macos-linux.stack-router.publish]
pub struct StackRouter {
    cmd_tx: mpsc::Sender<RouterCmd>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl StackRouter {
    /// Start the shared userspace stack router, binding published host
    /// listeners on `bind_ip` (typically `Ipv4Addr::UNSPECIFIED` in production
    /// or `Ipv4Addr::LOCALHOST` in isolated tests).
    pub fn start(bind_ip: Ipv4Addr) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_bg = stopped.clone();
        let cmd_tx_bg = cmd_tx.clone();
        let thread = thread::spawn(move || {
            let mut state = RouterState::new(bind_ip, cmd_tx_bg, stopped_bg);
            state.run(cmd_rx);
        });
        Self {
            cmd_tx,
            stopped,
            thread: Some(thread),
        }
    }

    pub fn attach_unit(
        &self,
        rules: UnitRules,
        address: SlotAddress,
        uplink: Option<Uplink>,
        dns: Vec<Ipv4Addr>,
    ) -> Result<UnixDatagram> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(RouterCmd::Attach(Box::new(AttachRequest {
                rules,
                address,
                uplink,
                dns,
                reply: tx,
            })))
            .map_err(|_| anyhow::anyhow!("stack router stopped"))?;
        rx.recv().context("stack router did not answer attach")?
    }

    pub fn detach_unit(&self, guest_ip: Ipv4Addr) {
        let (tx, rx) = mpsc::channel();
        if self
            .cmd_tx
            .send(RouterCmd::Detach {
                guest_ip,
                reply: tx,
            })
            .is_ok()
        {
            let _ = rx.recv();
        }
    }

    pub fn update_policy(&self, units: Vec<UnitRules>, tls_routes: Routes) -> Result<()> {
        let (tx, rx) = mpsc::channel();
        self.cmd_tx
            .send(RouterCmd::UpdatePolicy {
                units,
                tls_routes,
                reply: tx,
            })
            .map_err(|_| anyhow::anyhow!("stack router stopped"))?;
        rx.recv()
            .context("stack router did not answer policy update")?
    }

    // [spec:ars:req:macos-linux.stack-router.policy]
    pub fn probe_tcp(&self, guest_ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
        let (tx, rx) = mpsc::channel();
        if self
            .cmd_tx
            .send(RouterCmd::ProbeTcp {
                guest_ip,
                port,
                timeout,
                reply: tx,
            })
            .is_err()
        {
            return false;
        }
        rx.recv_timeout(timeout + Duration::from_secs(1))
            .unwrap_or(false)
    }

    pub fn published_addresses(&self) -> PublishedAddresses {
        let (tx, rx) = mpsc::channel();
        if self
            .cmd_tx
            .send(RouterCmd::QueryPorts { reply: tx })
            .is_err()
        {
            return PublishedAddresses::default();
        }
        rx.recv().unwrap_or_default()
    }

    pub fn shutdown(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(RouterCmd::Stop);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StackRouter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct RouterState {
    bind_ip: Ipv4Addr,
    cmd_tx: mpsc::Sender<RouterCmd>,
    stopped: Arc<AtomicBool>,
    units: HashMap<Ipv4Addr, AttachedUnit>,
    conntrack: HashMap<FlowKey, FlowEntry>,
    tcp_publishes: BTreeMap<u16, TcpPublishListener>,
    udp_publishes: BTreeMap<u16, UdpPublishListener>,
    tls_publishes: BTreeMap<u16, TlsPublishListener>,
    tls_routes: Arc<RwLock<Routes>>,
    probes: Vec<ActiveProbe>,
    last_gc: Instant,
}

impl RouterState {
    fn new(bind_ip: Ipv4Addr, cmd_tx: mpsc::Sender<RouterCmd>, stopped: Arc<AtomicBool>) -> Self {
        Self {
            bind_ip,
            cmd_tx,
            stopped,
            units: HashMap::new(),
            conntrack: HashMap::new(),
            tcp_publishes: BTreeMap::new(),
            udp_publishes: BTreeMap::new(),
            tls_publishes: BTreeMap::new(),
            tls_routes: Arc::new(RwLock::new(Routes::default())),
            probes: Vec::new(),
            last_gc: Instant::now(),
        }
    }

    fn run(&mut self, cmd_rx: mpsc::Receiver<RouterCmd>) {
        let mut frame_buf = [0u8; 65536];
        while !self.stopped.load(Ordering::Acquire) {
            let mut stop = false;
            while let Ok(cmd) = cmd_rx.try_recv() {
                if self.handle_cmd(cmd) {
                    stop = true;
                    break;
                }
            }
            if stop {
                break;
            }
            let moved = self.poll_once(&mut frame_buf);
            if !moved {
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    /// Returns `true` if the router should exit.
    fn handle_cmd(&mut self, cmd: RouterCmd) -> bool {
        match cmd {
            RouterCmd::Attach(req) => {
                let AttachRequest {
                    rules,
                    address,
                    uplink,
                    dns,
                    reply,
                } = *req;
                let outcome = (|| {
                    let guest_ip = address.guest_ip;
                    let uplink = match rules.network {
                        NetworkMode::Egress => uplink.map(|mut uplink| {
                            uplink.set_reach(rules.reach.clone());
                            uplink
                        }),
                        NetworkMode::None => None,
                    };
                    let (mut link, worker) = Link::new(address, uplink, dns, None)?;
                    link.configure_stack(STACK_UNIT_MAX_FLOWS);
                    self.units.insert(guest_ip, AttachedUnit { link, rules });
                    Ok(worker)
                })();
                let _ = reply.send(outcome);
            }
            RouterCmd::Detach { guest_ip, reply } => {
                self.units.remove(&guest_ip);
                self.conntrack
                    .retain(|k, _| k.client_ip != guest_ip && k.server_ip != guest_ip);
                self.probes.retain(|p| p.guest_ip != guest_ip);
                let _ = reply.send(());
            }
            RouterCmd::UpdatePolicy {
                units,
                tls_routes,
                reply,
            } => {
                let outcome = self.apply_policy(units, tls_routes);
                let _ = reply.send(outcome);
            }
            RouterCmd::ProbeTcp {
                guest_ip,
                port,
                timeout,
                reply,
            } => {
                if let Some(unit) = self.units.get_mut(&guest_ip)
                    && let Ok(handle) = unit.link.dial_probe(port)
                {
                    self.probes.push(ActiveProbe {
                        guest_ip,
                        handle,
                        deadline: Instant::now() + timeout,
                        reply,
                    });
                } else {
                    let _ = reply.send(false);
                }
            }
            RouterCmd::DialUnix { target, stream } => {
                if let Some(unit) = self.units.get_mut(target.ip())
                    && let Err(err) = unit.link.dial_unix_stream(target.port(), stream)
                {
                    warn!("stack router TLS dial to {target} failed: {err:#}");
                }
            }
            RouterCmd::QueryPorts { reply } => {
                let mut addrs = PublishedAddresses::default();
                for (&port, p) in &self.tcp_publishes {
                    if let Ok(SocketAddr::V4(a)) = p.listener.local_addr() {
                        addrs.tcp.insert(port, a);
                    }
                }
                for (&port, p) in &self.udp_publishes {
                    if let Ok(SocketAddr::V4(a)) = p.socket.local_addr() {
                        addrs.udp.insert(port, a);
                    }
                }
                for (&port, p) in &self.tls_publishes {
                    if let Ok(SocketAddr::V4(a)) = p.listener.local_addr() {
                        addrs.tls.insert(port, a);
                    }
                }
                let _ = reply.send(addrs);
            }
            RouterCmd::Stop => return true,
        }
        false
    }

    // [spec:ars:req:macos-linux.stack-router.policy]
    // [spec:ars:req:macos-linux.stack-router.publish]
    fn apply_policy(&mut self, units: Vec<UnitRules>, tls_routes: Routes) -> Result<()> {
        let mut wanted_tcp: BTreeMap<u16, SocketAddrV4> = BTreeMap::new();
        let mut wanted_udp: BTreeMap<u16, SocketAddrV4> = BTreeMap::new();
        let mut wanted_tls: BTreeMap<u16, ()> = BTreeMap::new();

        for rules in &units {
            if let Some(attached) = self.units.get_mut(&rules.guest) {
                attached.rules = rules.clone();
            }
            for pub_entry in &rules.publish {
                let target = SocketAddrV4::new(rules.guest, pub_entry.port);
                match pub_entry.proto {
                    PublishProto::Tcp => {
                        wanted_tcp.insert(pub_entry.host_port, target);
                    }
                    PublishProto::Udp => {
                        wanted_udp.insert(pub_entry.host_port, target);
                    }
                    PublishProto::Tls => {
                        wanted_tls.insert(pub_entry.host_port, ());
                    }
                }
            }
            for pub_entry in &rules.tls {
                wanted_tls.insert(pub_entry.host_port, ());
            }
        }
        for &port in tls_routes.ports.keys() {
            wanted_tls.insert(port, ());
        }

        // Update shared TLS routes atomically before binding new TLS ports.
        *self.tls_routes.write().unwrap_or_else(|e| e.into_inner()) = tls_routes;

        // Reconcile TCP publish listeners.
        self.tcp_publishes.retain(|p, _| wanted_tcp.contains_key(p));
        for (host_port, target) in wanted_tcp {
            if let Some(existing) = self.tcp_publishes.get_mut(&host_port) {
                existing.target = target;
            } else {
                let listener = TcpListener::bind((self.bind_ip, host_port))
                    .with_context(|| format!("binding tcp publish port {host_port}"))?;
                listener.set_nonblocking(true)?;
                self.tcp_publishes
                    .insert(host_port, TcpPublishListener { listener, target });
            }
        }

        // Reconcile UDP publish sockets.
        self.udp_publishes.retain(|p, _| wanted_udp.contains_key(p));
        for (host_port, target) in wanted_udp {
            if let Some(existing) = self.udp_publishes.get_mut(&host_port) {
                existing.target = target;
            } else {
                let socket = UdpSocket::bind((self.bind_ip, host_port))
                    .with_context(|| format!("binding udp publish port {host_port}"))?;
                socket.set_nonblocking(true)?;
                self.udp_publishes.insert(
                    host_port,
                    UdpPublishListener {
                        socket,
                        target,
                        next_port: 40_000,
                        peer_to_port: HashMap::new(),
                        port_to_peer: HashMap::new(),
                    },
                );
            }
        }

        // Reconcile TLS publish listeners.
        self.tls_publishes.retain(|p, _| wanted_tls.contains_key(p));
        for host_port in wanted_tls.into_keys() {
            if !self.tls_publishes.contains_key(&host_port) {
                let listener = TcpListener::bind((self.bind_ip, host_port))
                    .with_context(|| format!("binding tls publish port {host_port}"))?;
                listener.set_nonblocking(true)?;
                self.tls_publishes.insert(
                    host_port,
                    TlsPublishListener {
                        listener,
                        host_port,
                    },
                );
            }
        }
        Ok(())
    }

    fn poll_once(&mut self, buf: &mut [u8]) -> bool {
        let mut moved = false;

        // 1. Drain incoming Ethernet frames from each unit NIC.
        let unit_ips: Vec<Ipv4Addr> = self.units.keys().copied().collect();
        for src_ip in &unit_ips {
            for _ in 0..BURST {
                let Some(unit) = self.units.get_mut(src_ip) else {
                    break;
                };
                let len = match unit.link.recv_raw(buf) {
                    Ok(Some(len)) => len,
                    Ok(None) => break,
                    Err(err) => {
                        warn!("stack router recv from {src_ip} failed: {err:#}");
                        break;
                    }
                };
                moved = true;
                self.route_unit_frame(*src_ip, &buf[..len]);
            }
        }

        // 2. Accept host publish connections and datagrams.
        moved |= self.poll_tcp_publishes();
        moved |= self.poll_udp_publishes(buf);
        moved |= self.poll_tls_publishes();

        // 3. Pump each unit's smoltcp link and flush outgoing frames.
        for src_ip in &unit_ips {
            if let Some(unit) = self.units.get_mut(src_ip) {
                match unit.link.poll_without_recv() {
                    Ok(m) => moved |= m,
                    Err(err) => warn!("stack router link poll for {src_ip} failed: {err:#}"),
                }
            }
        }

        // 4. Advance active TCP readiness probes.
        self.poll_probes();

        // 5. Periodic conntrack and UDP publish expiry.
        if self.last_gc.elapsed() >= Duration::from_secs(10) {
            let now = Instant::now();
            self.conntrack
                .retain(|_, entry| now.duration_since(entry.last_seen) < CONNTRACK_IDLE);
            for udp in self.udp_publishes.values_mut() {
                udp.peer_to_port
                    .retain(|_, (_, seen)| now.duration_since(*seen) < UDP_PUBLISH_IDLE);
                udp.port_to_peer
                    .retain(|_, (_, seen)| now.duration_since(*seen) < UDP_PUBLISH_IDLE);
            }
            self.last_gc = now;
        }

        moved
    }

    // [spec:ars:req:macos-linux.stack-router.policy]
    fn route_unit_frame(&mut self, src_ip: Ipv4Addr, frame: &[u8]) {
        let Some(src_unit) = self.units.get(&src_ip) else {
            return;
        };
        let guest_mac = src_unit.link.guest_mac();
        let host_mac = src_unit.link.host_mac();
        let host_ip = src_unit.link.address().host_ip;
        let network_mode = src_unit.rules.network;

        let Ok(eth) = EthernetFrame::new_checked(frame) else {
            return;
        };
        if eth.src_addr() != guest_mac {
            return;
        }
        match eth.ethertype() {
            EthernetProtocol::Arp => {
                if let Some(unit) = self.units.get_mut(&src_ip) {
                    unit.link.accept_local(frame);
                }
                return;
            }
            EthernetProtocol::Ipv4 => {}
            // Drop IPv6 and all other ethertypes unconditionally.
            _ => return,
        }
        if eth.dst_addr() != host_mac && !eth.dst_addr().is_broadcast() {
            return;
        }
        let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
            return;
        };
        if ip.version() != 4
            || ip.header_len() != 20
            || !ip.verify_checksum()
            || ip.more_frags()
            || ip.frag_offset() != 0
            || ip.hop_limit() == 0
        {
            return;
        }
        // DHCP from 0.0.0.0 goes to the local Link only.
        if ip.src_addr().is_unspecified() {
            if let Some(unit) = self.units.get_mut(&src_ip) {
                unit.link.accept_local(frame);
            }
            return;
        }
        if ip.src_addr() != src_ip {
            return;
        }

        let dst_ip = ip.dst_addr();

        // Check UDP publish reply to host gateway first.
        if dst_ip == host_ip && ip.next_header() == IpProtocol::Udp {
            if let Some((sport, dport, payload)) = parse_udp(&ip)
                && self.deliver_udp_publish_reply(src_ip, sport, dport, payload)
            {
                return;
            }
            // Also pass DHCP to local link; all other guest UDP to host_ip is dropped inside accept_local.
            if let Some(unit) = self.units.get_mut(&src_ip) {
                unit.link.accept_local(frame);
            }
            return;
        }

        // Host gateway TCP (replies to host readiness probes and tcp/tls publishes).
        if dst_ip == host_ip {
            if let Some(unit) = self.units.get_mut(&src_ip) {
                unit.link.accept_local(frame);
            }
            return;
        }

        // Inter-unit L3/L4 forwarding when destination is another attached unit.
        if dst_ip != src_ip && self.units.contains_key(&dst_ip) {
            self.forward_inter_unit(src_ip, dst_ip, frame, &ip);
            return;
        }

        // Drop self-targeted or non-egress external traffic.
        if dst_ip == src_ip || network_mode == NetworkMode::None {
            return;
        }

        // Egress unit: hand off to its hardened Link/Uplink.
        if let Some(unit) = self.units.get_mut(&src_ip) {
            unit.link.accept_local(frame);
        }
    }

    // [spec:ars:req:macos-linux.stack-router.policy]
    fn forward_inter_unit(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        frame: &[u8],
        ip: &Ipv4Packet<&[u8]>,
    ) {
        if ip.hop_limit() <= 1 {
            return;
        }
        let (proto, sport, dport, is_syn_only) = match ip.next_header() {
            IpProtocol::Tcp => {
                let Ok(pkt) = TcpPacket::new_checked(ip.payload()) else {
                    return;
                };
                let Ok(tcp) = TcpRepr::parse(
                    &pkt,
                    &src_ip.into(),
                    &dst_ip.into(),
                    &ChecksumCapabilities::default(),
                ) else {
                    return;
                };
                if tcp.src_port == 0 || tcp.dst_port == 0 {
                    return;
                }
                (
                    Protocol::Tcp,
                    tcp.src_port,
                    tcp.dst_port,
                    tcp.control == TcpControl::Syn && tcp.ack_number.is_none(),
                )
            }
            IpProtocol::Udp => {
                let Some((sport, dport, _)) = parse_udp(ip) else {
                    return;
                };
                if sport == 0 || dport == 0 {
                    return;
                }
                (Protocol::Udp, sport, dport, false)
            }
            _ => return,
        };

        let now = Instant::now();
        let reverse_key = FlowKey {
            proto,
            client_ip: dst_ip,
            client_port: dport,
            server_ip: src_ip,
            server_port: sport,
        };
        let forward_key = FlowKey {
            proto,
            client_ip: src_ip,
            client_port: sport,
            server_ip: dst_ip,
            server_port: dport,
        };

        let permitted = if let Some(entry) = self.conntrack.get_mut(&reverse_key) {
            entry.last_seen = now;
            true
        } else if let Some(entry) = self.conntrack.get_mut(&forward_key) {
            entry.last_seen = now;
            true
        } else {
            let link_allows = self.units.get(&src_ip).is_some_and(|u| {
                u.rules.links.iter().any(|link| {
                    link.guest == dst_ip && link.ports.contains(&PortProto { port: dport, proto })
                })
            });
            let can_open = match proto {
                Protocol::Tcp => is_syn_only,
                Protocol::Udp => true,
            };
            if link_allows && can_open && self.conntrack.len() < MAX_CONNTRACK {
                self.conntrack
                    .insert(forward_key, FlowEntry { last_seen: now });
                true
            } else {
                false
            }
        };

        if !permitted {
            return;
        }

        let Some(dst_unit) = self.units.get_mut(&dst_ip) else {
            return;
        };
        let Some(rewritten) =
            rewrite_forwarded_frame(frame, dst_unit.link.host_mac(), dst_unit.link.guest_mac())
        else {
            return;
        };
        dst_unit.link.enqueue_outgoing(rewritten);
    }

    // [spec:ars:req:macos-linux.stack-router.publish]
    fn poll_tcp_publishes(&mut self) -> bool {
        let mut moved = false;
        let mut accepted = Vec::new();
        for pub_entry in self.tcp_publishes.values() {
            for _ in 0..16 {
                match pub_entry.listener.accept() {
                    Ok((stream, _)) => {
                        accepted.push((pub_entry.target, stream));
                        moved = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        for (target, stream) in accepted {
            if let Some(unit) = self.units.get_mut(target.ip())
                && let Err(err) = unit.link.dial_tcp_stream(target.port(), stream)
            {
                warn!("tcp publish dial to {target} failed: {err:#}");
            }
        }
        moved
    }

    // [spec:ars:req:macos-linux.stack-router.publish]
    fn poll_udp_publishes(&mut self, buf: &mut [u8]) -> bool {
        let mut moved = false;
        let mut pending: Vec<(Ipv4Addr, Vec<u8>)> = Vec::new();
        for pub_entry in self.udp_publishes.values_mut() {
            let Some(unit) = self.units.get(pub_entry.target.ip()) else {
                continue;
            };
            let host_ip = unit.link.address().host_ip;
            let host_mac = unit.link.host_mac();
            let guest_mac = unit.link.guest_mac();
            let target = pub_entry.target;

            for _ in 0..16 {
                let (len, peer) = match pub_entry.socket.recv_from(buf) {
                    Ok((len, SocketAddr::V4(peer))) => (len, peer),
                    Ok((_, SocketAddr::V6(_))) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                };
                moved = true;
                let now = Instant::now();
                let mapped_port = if let Some((port, seen)) = pub_entry.peer_to_port.get_mut(&peer)
                {
                    *seen = now;
                    if let Some((_, pseen)) = pub_entry.port_to_peer.get_mut(port) {
                        *pseen = now;
                    }
                    *port
                } else {
                    let port =
                        allocate_ephemeral_port(&mut pub_entry.next_port, &pub_entry.port_to_peer);
                    pub_entry.peer_to_port.insert(peer, (port, now));
                    pub_entry.port_to_peer.insert(port, (peer, now));
                    port
                };
                if let Some(frame) = build_udp_frame(
                    host_mac,
                    guest_mac,
                    SocketAddrV4::new(host_ip, mapped_port),
                    target,
                    &buf[..len],
                ) {
                    pending.push((*target.ip(), frame));
                }
            }
        }
        for (guest_ip, frame) in pending {
            if let Some(unit) = self.units.get_mut(&guest_ip) {
                unit.link.enqueue_outgoing(frame);
            }
        }
        moved
    }

    fn deliver_udp_publish_reply(
        &mut self,
        guest_ip: Ipv4Addr,
        guest_port: u16,
        mapped_port: u16,
        payload: &[u8],
    ) -> bool {
        let target = SocketAddrV4::new(guest_ip, guest_port);
        for pub_entry in self.udp_publishes.values_mut() {
            if pub_entry.target == target
                && let Some(&(peer, _)) = pub_entry.port_to_peer.get(&mapped_port)
            {
                let _ = pub_entry.socket.send_to(payload, peer);
                return true;
            }
        }
        false
    }

    // [spec:ars:req:macos-linux.stack-router.publish]
    fn poll_tls_publishes(&mut self) -> bool {
        let mut moved = false;
        for tls in self.tls_publishes.values() {
            for _ in 0..16 {
                match tls.listener.accept() {
                    Ok((stream, _)) => {
                        moved = true;
                        let routes = self.tls_routes.clone();
                        let cmd_tx = self.cmd_tx.clone();
                        let host_port = tls.host_port;
                        thread::spawn(move || {
                            handle_tls_passthrough(stream, host_port, &routes, &cmd_tx);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        moved
    }

    fn poll_probes(&mut self) {
        let now = Instant::now();
        let mut i = 0;
        while i < self.probes.len() {
            let probe = &self.probes[i];
            let outcome = match self.units.get(&probe.guest_ip) {
                Some(unit) => match unit.link.probe_status(probe.handle) {
                    ProbeStatus::Connected => Some(true),
                    ProbeStatus::Failed => Some(false),
                    ProbeStatus::Pending if now >= probe.deadline => Some(false),
                    ProbeStatus::Pending => None,
                },
                None => Some(false),
            };
            if let Some(ok) = outcome {
                let finished = self.probes.swap_remove(i);
                if let Some(unit) = self.units.get_mut(&finished.guest_ip) {
                    unit.link.abort_flow(finished.handle);
                }
                let _ = finished.reply.send(ok);
            } else {
                i += 1;
            }
        }
    }
}

/// Sniff the TLS ClientHello SNI without terminating TLS, look up the target
/// unit in `routes`, and splice the exact ClientHello + remaining stream into
/// the target unit's link.
// [spec:ars:req:macos-linux.stack-router.publish]
fn handle_tls_passthrough(
    mut client: TcpStream,
    host_port: u16,
    routes: &RwLock<Routes>,
    cmd_tx: &mpsc::Sender<RouterCmd>,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(TLS_HELLO_TIMEOUT));
    let mut hello_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 2048];
    let server_name = loop {
        match client.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                hello_buf.extend_from_slice(&chunk[..n]);
                match client_hello::parse(&hello_buf) {
                    Ok(Hello::Partial) => {
                        if hello_buf.len() >= MAX_HELLO {
                            return;
                        }
                    }
                    Ok(Hello::Complete { server_name }) => break server_name,
                    Err(_) => return,
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    };
    let target = {
        let guard = routes.read().unwrap_or_else(|e| e.into_inner());
        guard
            .route(host_port, server_name.as_deref())
            .map(|t| t.address)
    };
    let Some(target) = target else {
        return;
    };

    let Ok((router_end, mut bridge_end)) = UnixStream::pair() else {
        return;
    };
    if cmd_tx
        .send(RouterCmd::DialUnix {
            target,
            stream: router_end,
        })
        .is_err()
    {
        return;
    }

    let _ = client.set_read_timeout(None);
    if bridge_end.write_all(&hello_buf).is_err() {
        return;
    }
    let (Ok(mut client_tx), Ok(mut bridge_rx)) = (client.try_clone(), bridge_end.try_clone())
    else {
        return;
    };
    let guest_to_client = thread::spawn(move || {
        let _ = io::copy(&mut bridge_rx, &mut client_tx);
        let _ = client_tx.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut client, &mut bridge_end);
    let _ = bridge_end.shutdown(Shutdown::Write);
    let _ = guest_to_client.join();
}

fn parse_udp<'a>(ip: &Ipv4Packet<&'a [u8]>) -> Option<(u16, u16, &'a [u8])> {
    let packet = UdpPacket::new_checked(ip.payload()).ok()?;
    let udp = UdpRepr::parse(
        &packet,
        &ip.src_addr().into(),
        &ip.dst_addr().into(),
        &ChecksumCapabilities::default(),
    )
    .ok()?;
    if usize::from(packet.len()) != ip.payload().len() {
        return None;
    }
    Some((udp.src_port, udp.dst_port, packet.payload()))
}

fn rewrite_forwarded_frame(
    frame: &[u8],
    new_src_mac: EthernetAddress,
    new_dst_mac: EthernetAddress,
) -> Option<Vec<u8>> {
    let mut out = frame.to_vec();
    let mut eth = EthernetFrame::new_checked(&mut out).ok()?;
    eth.set_src_addr(new_src_mac);
    eth.set_dst_addr(new_dst_mac);
    let mut ip = Ipv4Packet::new_checked(eth.payload_mut()).ok()?;
    let ttl = ip.hop_limit();
    if ttl <= 1 {
        return None;
    }
    ip.set_hop_limit(ttl - 1);
    ip.fill_checksum();
    Some(out)
}

fn build_udp_frame(
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let total = 14 + ip_len;
    if total > 1514 {
        return None;
    }
    let mut buf = vec![0u8; total];
    let eth_repr = EthernetRepr {
        src_addr: src_mac,
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut eth = EthernetFrame::new_unchecked(&mut buf);
    eth_repr.emit(&mut eth);

    let ip_repr = Ipv4Repr {
        src_addr: *src.ip(),
        dst_addr: *dst.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
    ip_repr.emit(&mut ip, &ChecksumCapabilities::default());

    let udp_repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp_repr.emit(
        &mut udp,
        &(*src.ip()).into(),
        &(*dst.ip()).into(),
        payload.len(),
        |dest| dest.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    Some(buf)
}

fn allocate_ephemeral_port(next: &mut u16, used: &HashMap<u16, (SocketAddrV4, Instant)>) -> u16 {
    for _ in 0..20_000 {
        let port = *next;
        *next = if port >= 59_999 { 40_000 } else { port + 1 };
        if !used.contains_key(&port) {
            return port;
        }
    }
    40_000
}

#[cfg(test)]
mod tests {
    use smoltcp::wire::TcpRepr;

    use super::*;
    use crate::stack::{
        port::Publish,
        tls_routes::{PortRoutes, Target},
    };

    fn make_tcp_frame(
        src_mac: EthernetAddress,
        dst_mac: EthernetAddress,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        control: TcpControl,
        ack: Option<smoltcp::wire::TcpSeqNumber>,
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(100),
            ack_number: ack,
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let tcp_len = tcp_repr.buffer_len();
        let mut buf = vec![0u8; 14 + 20 + tcp_len];
        let mut eth = EthernetFrame::new_unchecked(&mut buf);
        EthernetRepr {
            src_addr: src_mac,
            dst_addr: dst_mac,
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        Ipv4Repr {
            src_addr: *src.ip(),
            dst_addr: *dst.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_len,
            hop_limit: 64,
        }
        .emit(&mut ip, &ChecksumCapabilities::default());
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &(*src.ip()).into(),
            &(*dst.ip()).into(),
            &ChecksumCapabilities::default(),
        );
        buf
    }

    fn unit_addr(index: u32) -> SlotAddress {
        "172.31.0.0/16"
            .parse::<crate::net::Subnet>()
            .unwrap()
            .link(index, "arsvc")
            .unwrap()
    }

    fn host_mac(addr: &SlotAddress) -> EthernetAddress {
        let [a, b, c, d] = addr.host_ip.octets();
        EthernetAddress([6, 1, a, b, c, d])
    }

    fn guest_mac(addr: &SlotAddress) -> EthernetAddress {
        addr.guest_mac.parse().unwrap()
    }

    fn recv_within(sock: &UnixDatagram, timeout: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            match sock.recv(&mut buf) {
                Ok(n) => return Some(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let name = sni.as_bytes();
        let list_len = (1 + 2 + name.len()) as u16;
        ext.extend_from_slice(&0u16.to_be_bytes()); // server_name extension type
        ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0); // host_name
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::new();
        hs.push(1); // ClientHello
        let hs_len = body.len() as u32;
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(22); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    // [spec:ars:req:macos-linux.stack-router.policy/test]
    #[test]
    fn stack_router_enforces_links_spoofing_and_probes() -> Result<(), String> {
        use crate::stack::network::LinkRules;

        struct Observed {
            linked_syn_delivered_ttl: Option<u8>,
            linked_reply_delivered: bool,
            unsolicited_reverse_dropped: bool,
            wrong_port_dropped: bool,
            unlinked_unit_dropped: bool,
            spoofed_ip_dropped: bool,
            ipv6_dropped: bool,
            guest_to_host_dropped: bool,
            isolated_external_dropped: bool,
            probe_succeeded: bool,
            probe_refused_failed: bool,
        }
        fn produce() -> Observed {
            let mut router = StackRouter::start(Ipv4Addr::LOCALHOST);
            let addr_a = unit_addr(0);
            let addr_b = unit_addr(1);
            let addr_c = unit_addr(2);

            let rules_a = UnitRules {
                name: "s:a".into(),
                tap: addr_a.tap.clone(),
                guest: addr_a.guest_ip,
                network: NetworkMode::None,
                publish: vec![],
                tls: vec![],
                links: vec![LinkRules {
                    tap: addr_b.tap.clone(),
                    primary_guest: addr_b.guest_ip,
                    guest: addr_b.guest_ip,
                    ports: vec![PortProto {
                        port: 8080,
                        proto: Protocol::Tcp,
                    }],
                }],
                members: vec![],
                reach: vec![],
            };
            let rules_b = UnitRules {
                name: "s:b".into(),
                tap: addr_b.tap.clone(),
                guest: addr_b.guest_ip,
                network: NetworkMode::None,
                publish: vec![],
                tls: vec![],
                links: vec![],
                members: vec![],
                reach: vec![],
            };
            let rules_c = UnitRules {
                name: "s:c".into(),
                tap: addr_c.tap.clone(),
                guest: addr_c.guest_ip,
                network: NetworkMode::None,
                publish: vec![],
                tls: vec![],
                links: vec![],
                members: vec![],
                reach: vec![],
            };

            let nic_a = router
                .attach_unit(rules_a, addr_a.clone(), None, vec![])
                .unwrap();
            let nic_b = router
                .attach_unit(rules_b, addr_b.clone(), None, vec![])
                .unwrap();
            let nic_c = router
                .attach_unit(rules_c, addr_c.clone(), None, vec![])
                .unwrap();
            nic_a.set_nonblocking(true).unwrap();
            nic_b.set_nonblocking(true).unwrap();
            nic_c.set_nonblocking(true).unwrap();

            // 1. Declared link A -> B:8080 succeeds with rewritten L2 & TTL 63.
            let syn_ab = make_tcp_frame(
                guest_mac(&addr_a),
                host_mac(&addr_a),
                SocketAddrV4::new(addr_a.guest_ip, 50000),
                SocketAddrV4::new(addr_b.guest_ip, 8080),
                TcpControl::Syn,
                None,
            );
            nic_a.send(&syn_ab).unwrap();
            let linked_syn_delivered_ttl =
                recv_within(&nic_b, Duration::from_millis(300)).map(|raw| {
                    let eth = EthernetFrame::new_checked(&raw).unwrap();
                    assert_eq!(eth.src_addr(), host_mac(&addr_b));
                    assert_eq!(eth.dst_addr(), guest_mac(&addr_b));
                    Ipv4Packet::new_checked(eth.payload()).unwrap().hop_limit()
                });

            // 2. Stateful reply B:8080 -> A:50000 succeeds.
            let synack_ba = make_tcp_frame(
                guest_mac(&addr_b),
                host_mac(&addr_b),
                SocketAddrV4::new(addr_b.guest_ip, 8080),
                SocketAddrV4::new(addr_a.guest_ip, 50000),
                TcpControl::Syn,
                Some(smoltcp::wire::TcpSeqNumber(101)),
            );
            nic_b.send(&synack_ba).unwrap();
            let linked_reply_delivered = recv_within(&nic_a, Duration::from_millis(300)).is_some();

            // 3. Unsolicited B -> A SYN is dropped.
            let unsol_ba = make_tcp_frame(
                guest_mac(&addr_b),
                host_mac(&addr_b),
                SocketAddrV4::new(addr_b.guest_ip, 44444),
                SocketAddrV4::new(addr_a.guest_ip, 8080),
                TcpControl::Syn,
                None,
            );
            nic_b.send(&unsol_ba).unwrap();
            let unsolicited_reverse_dropped =
                recv_within(&nic_a, Duration::from_millis(60)).is_none();

            // 4. Undeclared port A -> B:9999 is dropped.
            let wrong_port = make_tcp_frame(
                guest_mac(&addr_a),
                host_mac(&addr_a),
                SocketAddrV4::new(addr_a.guest_ip, 50001),
                SocketAddrV4::new(addr_b.guest_ip, 9999),
                TcpControl::Syn,
                None,
            );
            nic_a.send(&wrong_port).unwrap();
            let wrong_port_dropped = recv_within(&nic_b, Duration::from_millis(60)).is_none();

            // 5. Unlinked unit A -> C is dropped.
            let to_c = make_tcp_frame(
                guest_mac(&addr_a),
                host_mac(&addr_a),
                SocketAddrV4::new(addr_a.guest_ip, 50002),
                SocketAddrV4::new(addr_c.guest_ip, 8080),
                TcpControl::Syn,
                None,
            );
            nic_a.send(&to_c).unwrap();
            let unlinked_unit_dropped = recv_within(&nic_c, Duration::from_millis(60)).is_none();

            // 6. Spoofed IPv4 source is dropped.
            let spoofed = make_tcp_frame(
                guest_mac(&addr_c),
                host_mac(&addr_c),
                SocketAddrV4::new(addr_a.guest_ip, 50003),
                SocketAddrV4::new(addr_b.guest_ip, 8080),
                TcpControl::Syn,
                None,
            );
            nic_c.send(&spoofed).unwrap();
            let spoofed_ip_dropped = recv_within(&nic_b, Duration::from_millis(60)).is_none();

            // 7. IPv6 frame is dropped.
            let mut ipv6 = vec![0u8; 60];
            {
                let mut eth = EthernetFrame::new_unchecked(&mut ipv6);
                EthernetRepr {
                    src_addr: guest_mac(&addr_a),
                    dst_addr: host_mac(&addr_a),
                    ethertype: EthernetProtocol::Ipv6,
                }
                .emit(&mut eth);
            }
            nic_a.send(&ipv6).unwrap();
            let ipv6_dropped = recv_within(&nic_b, Duration::from_millis(40)).is_none();

            // 8. Guest SYN to host_ip is dropped.
            let to_host = make_tcp_frame(
                guest_mac(&addr_a),
                host_mac(&addr_a),
                SocketAddrV4::new(addr_a.guest_ip, 50004),
                SocketAddrV4::new(addr_a.host_ip, 22),
                TcpControl::Syn,
                None,
            );
            nic_a.send(&to_host).unwrap();
            let guest_to_host_dropped = recv_within(&nic_a, Duration::from_millis(60)).is_none();

            // 9. Isolated unit external SYN is dropped.
            let to_ext = make_tcp_frame(
                guest_mac(&addr_c),
                host_mac(&addr_c),
                SocketAddrV4::new(addr_c.guest_ip, 50005),
                SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
                TcpControl::Syn,
                None,
            );
            nic_c.send(&to_ext).unwrap();
            let isolated_external_dropped =
                recv_within(&nic_c, Duration::from_millis(60)).is_none();

            // 10. Host TCP readiness probe against mock guest answering SYN with SYN-ACK.
            let nic_b_responder = nic_b.try_clone().unwrap();
            let addr_b_clone = addr_b.clone();
            let responder = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    let Some(raw) = recv_within(&nic_b_responder, Duration::from_millis(50)) else {
                        continue;
                    };
                    let Ok(eth) = EthernetFrame::new_checked(&raw) else {
                        continue;
                    };
                    if eth.ethertype() == EthernetProtocol::Arp {
                        let Ok(arp) = smoltcp::wire::ArpPacket::new_checked(eth.payload()) else {
                            continue;
                        };
                        if let Ok(smoltcp::wire::ArpRepr::EthernetIpv4 {
                            operation: smoltcp::wire::ArpOperation::Request,
                            source_hardware_addr,
                            source_protocol_addr,
                            target_protocol_addr,
                            ..
                        }) = smoltcp::wire::ArpRepr::parse(&arp)
                            && target_protocol_addr == addr_b_clone.guest_ip
                        {
                            let mut rep = vec![0u8; 42];
                            let mut reth = EthernetFrame::new_unchecked(&mut rep);
                            EthernetRepr {
                                src_addr: guest_mac(&addr_b_clone),
                                dst_addr: source_hardware_addr,
                                ethertype: EthernetProtocol::Arp,
                            }
                            .emit(&mut reth);
                            let mut rarp =
                                smoltcp::wire::ArpPacket::new_unchecked(reth.payload_mut());
                            smoltcp::wire::ArpRepr::EthernetIpv4 {
                                operation: smoltcp::wire::ArpOperation::Reply,
                                source_hardware_addr: guest_mac(&addr_b_clone),
                                source_protocol_addr: addr_b_clone.guest_ip,
                                target_hardware_addr: source_hardware_addr,
                                target_protocol_addr: source_protocol_addr,
                            }
                            .emit(&mut rarp);
                            let _ = nic_b_responder.send(&rep);
                        }
                        continue;
                    }
                    if eth.ethertype() != EthernetProtocol::Ipv4 {
                        continue;
                    }
                    let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                        continue;
                    };
                    if ip.next_header() != IpProtocol::Tcp {
                        continue;
                    }
                    let Ok(pkt) = TcpPacket::new_checked(ip.payload()) else {
                        continue;
                    };
                    let Ok(tcp) = TcpRepr::parse(
                        &pkt,
                        &ip.src_addr().into(),
                        &ip.dst_addr().into(),
                        &ChecksumCapabilities::default(),
                    ) else {
                        continue;
                    };
                    if tcp.control == TcpControl::Syn && tcp.ack_number.is_none() {
                        let reply = if tcp.dst_port == 8080 {
                            make_tcp_frame(
                                guest_mac(&addr_b_clone),
                                host_mac(&addr_b_clone),
                                SocketAddrV4::new(addr_b_clone.guest_ip, 8080),
                                SocketAddrV4::new(ip.src_addr(), tcp.src_port),
                                TcpControl::Syn,
                                Some(tcp.seq_number + 1),
                            )
                        } else {
                            make_tcp_frame(
                                guest_mac(&addr_b_clone),
                                host_mac(&addr_b_clone),
                                SocketAddrV4::new(addr_b_clone.guest_ip, tcp.dst_port),
                                SocketAddrV4::new(ip.src_addr(), tcp.src_port),
                                TcpControl::Rst,
                                Some(tcp.seq_number + 1),
                            )
                        };
                        let _ = nic_b_responder.send(&reply);
                    }
                }
            });

            let probe_succeeded = router.probe_tcp(addr_b.guest_ip, 8080, Duration::from_secs(1));
            let probe_refused_failed =
                !router.probe_tcp(addr_b.guest_ip, 9090, Duration::from_millis(300));
            router.shutdown();
            let _ = responder.join();

            Observed {
                linked_syn_delivered_ttl,
                linked_reply_delivered,
                unsolicited_reverse_dropped,
                wrong_port_dropped,
                unlinked_unit_dropped,
                spoofed_ip_dropped,
                ipv6_dropped,
                guest_to_host_dropped,
                isolated_external_dropped,
                probe_succeeded,
                probe_refused_failed,
            }
        }
        fn check(
            Observed {
                linked_syn_delivered_ttl,
                linked_reply_delivered,
                unsolicited_reverse_dropped,
                wrong_port_dropped,
                unlinked_unit_dropped,
                spoofed_ip_dropped,
                ipv6_dropped,
                guest_to_host_dropped,
                isolated_external_dropped,
                probe_succeeded,
                probe_refused_failed,
            }: Observed,
        ) -> Result<(), String> {
            if linked_syn_delivered_ttl != Some(63) || !linked_reply_delivered {
                return Err(format!(
                    "declared link failed: ttl={linked_syn_delivered_ttl:?} reply={linked_reply_delivered}"
                ));
            }
            if !unsolicited_reverse_dropped
                || !wrong_port_dropped
                || !unlinked_unit_dropped
                || !spoofed_ip_dropped
                || !ipv6_dropped
                || !guest_to_host_dropped
                || !isolated_external_dropped
            {
                return Err("disallowed traffic was not dropped".into());
            }
            if !probe_succeeded || !probe_refused_failed {
                return Err(format!(
                    "tcp probe mismatch: ok={probe_succeeded} refused={probe_refused_failed}"
                ));
            }
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:macos-linux.stack-router.publish/test]
    #[test]
    fn stack_router_serves_published_ports() -> Result<(), String> {
        use smoltcp::{
            iface::{Config as IfaceConfig, Interface, SocketSet},
            phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
            socket::tcp,
            time::Instant as SmolInstant,
            wire::IpCidr,
        };

        struct DgramDev(UnixDatagram);
        struct Rx(Vec<u8>);
        struct Tx<'a>(&'a UnixDatagram);
        impl RxToken for Rx {
            fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
                f(&self.0)
            }
        }
        impl TxToken for Tx<'_> {
            fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                let mut buf = vec![0u8; len];
                let r = f(&mut buf);
                let _ = self.0.send(&buf);
                r
            }
        }
        impl Device for DgramDev {
            type RxToken<'a> = Rx;
            type TxToken<'a> = Tx<'a>;
            fn receive(
                &mut self,
                _: SmolInstant,
            ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                let mut buf = [0u8; 2048];
                let n = self.0.recv(&mut buf).ok()?;
                Some((Rx(buf[..n].to_vec()), Tx(&self.0)))
            }
            fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
                Some(Tx(&self.0))
            }
            fn capabilities(&self) -> DeviceCapabilities {
                let mut caps = DeviceCapabilities::default();
                caps.medium = Medium::Ethernet;
                caps.max_transmission_unit = 1514;
                caps
            }
        }

        /// Spawn a mock guest running smoltcp TCP echo on `tcp_ports` and UDP echo on `udp_port`.
        fn spawn_mock_guest(
            nic: UnixDatagram,
            addr: SlotAddress,
            tag: &'static [u8],
            tcp_ports: Vec<u16>,
            udp_port: Option<u16>,
            stop: Arc<AtomicBool>,
        ) -> JoinHandle<()> {
            thread::spawn(move || {
                nic.set_nonblocking(true).unwrap();
                let mut dev = DgramDev(nic);
                let mac = guest_mac(&addr);
                let mut iface =
                    Interface::new(IfaceConfig::new(mac.into()), &mut dev, SmolInstant::ZERO);
                iface.update_ip_addrs(|a| {
                    a.push(IpCidr::new(addr.guest_ip.into(), 30)).unwrap();
                });
                iface
                    .routes_mut()
                    .add_default_ipv4_route(addr.host_ip)
                    .unwrap();
                let mut sockets = SocketSet::new(vec![]);
                let handles: Vec<(u16, SocketHandle)> = tcp_ports
                    .into_iter()
                    .map(|p| {
                        let mut s = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0; 4096]),
                            tcp::SocketBuffer::new(vec![0; 4096]),
                        );
                        s.listen(p).unwrap();
                        (p, sockets.add(s))
                    })
                    .collect();
                let udp_handle = udp_port.map(|p| {
                    let mut s = smoltcp::socket::udp::Socket::new(
                        smoltcp::socket::udp::PacketBuffer::new(
                            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
                            vec![0; 2048],
                        ),
                        smoltcp::socket::udp::PacketBuffer::new(
                            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
                            vec![0; 2048],
                        ),
                    );
                    s.bind(p).unwrap();
                    sockets.add(s)
                });
                let start = Instant::now();
                while !stop.load(Ordering::Acquire) {
                    let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
                    iface.poll(now, &mut dev, &mut sockets);
                    for &(port, h) in &handles {
                        let s = sockets.get_mut::<tcp::Socket>(h);
                        if s.can_recv() && s.can_send() {
                            let mut data = Vec::new();
                            let _ = s.recv(|b| {
                                data.extend_from_slice(b);
                                (b.len(), ())
                            });
                            if !data.is_empty() {
                                let mut resp = tag.to_vec();
                                resp.extend_from_slice(&data);
                                let _ = s.send_slice(&resp);
                            }
                        } else if s.state() == tcp::State::Closed {
                            let _ = s.listen(port);
                        }
                    }
                    if let Some(h) = udp_handle {
                        let s = sockets.get_mut::<smoltcp::socket::udp::Socket>(h);
                        if let Ok((data, meta)) = s.recv() {
                            let mut resp = tag.to_vec();
                            resp.extend_from_slice(data);
                            let _ = s.send_slice(&resp, meta);
                        }
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            })
        }

        fn free_tcp_port() -> u16 {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }
        fn free_udp_port() -> u16 {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }

        struct Observed {
            tcp_reply: Vec<u8>,
            udp_reply: Vec<u8>,
            tls_api_reply: Vec<u8>,
            tls_web_reply: Vec<u8>,
            tls_unknown_closed: bool,
            hello_api_len: usize,
            hello_web_len: usize,
        }
        fn produce() -> Observed {
            let mut router = StackRouter::start(Ipv4Addr::LOCALHOST);
            let addr_api = unit_addr(0);
            let addr_web = unit_addr(1);

            let tcp_pub = free_tcp_port();
            let udp_pub = free_udp_port();
            let tls_pub = free_tcp_port();

            let rules_api = UnitRules {
                name: "s:api".into(),
                tap: addr_api.tap.clone(),
                guest: addr_api.guest_ip,
                network: NetworkMode::None,
                publish: vec![
                    Publish {
                        host_port: tcp_pub,
                        port: 8080,
                        proto: PublishProto::Tcp,
                    },
                    Publish {
                        host_port: udp_pub,
                        port: 5353,
                        proto: PublishProto::Udp,
                    },
                ],
                tls: vec![Publish {
                    host_port: tls_pub,
                    port: 8443,
                    proto: PublishProto::Tls,
                }],
                links: vec![],
                members: vec![],
                reach: vec![],
            };
            let rules_web = UnitRules {
                name: "s:web".into(),
                tap: addr_web.tap.clone(),
                guest: addr_web.guest_ip,
                network: NetworkMode::None,
                publish: vec![],
                tls: vec![Publish {
                    host_port: tls_pub,
                    port: 8443,
                    proto: PublishProto::Tls,
                }],
                links: vec![],
                members: vec![],
                reach: vec![],
            };

            let nic_api = router
                .attach_unit(rules_api.clone(), addr_api.clone(), None, vec![])
                .unwrap();
            let nic_web = router
                .attach_unit(rules_web.clone(), addr_web.clone(), None, vec![])
                .unwrap();

            let mut routes = Routes::default();
            let mut port_routes = PortRoutes::default();
            port_routes.names.insert(
                "api.example.test".into(),
                Target {
                    unit: "s:api".into(),
                    address: SocketAddrV4::new(addr_api.guest_ip, 8443),
                },
            );
            port_routes.names.insert(
                "web.example.test".into(),
                Target {
                    unit: "s:web".into(),
                    address: SocketAddrV4::new(addr_web.guest_ip, 8443),
                },
            );
            routes.ports.insert(tls_pub, port_routes);
            router
                .update_policy(vec![rules_api, rules_web], routes)
                .unwrap();
            let published = router.published_addresses();

            let stop = Arc::new(AtomicBool::new(false));
            let g_api = spawn_mock_guest(
                nic_api,
                addr_api,
                b"API:",
                vec![8080, 8443],
                Some(5353),
                stop.clone(),
            );
            let g_web =
                spawn_mock_guest(nic_web, addr_web, b"WEB:", vec![8443], None, stop.clone());

            // 1. Plain TCP publish.
            let mut tcp_client = TcpStream::connect(published.tcp[&tcp_pub]).unwrap();
            tcp_client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            tcp_client.write_all(b"hello-tcp").unwrap();
            let mut tcp_reply = [0u8; 13];
            tcp_client.read_exact(&mut tcp_reply).unwrap();
            drop(tcp_client);

            // 2. Plain UDP publish.
            let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            udp_client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            udp_client
                .send_to(b"hello-udp", published.udp[&udp_pub])
                .unwrap();
            let mut udp_buf = [0u8; 64];
            let n = udp_client.recv(&mut udp_buf).unwrap();
            let udp_reply = udp_buf[..n].to_vec();

            // 3. TLS SNI passthrough -> api.example.test (no TLS termination).
            let hello_api = build_client_hello("api.example.test");
            let mut tls_api = TcpStream::connect(published.tls[&tls_pub]).unwrap();
            tls_api
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            tls_api.write_all(&hello_api).unwrap();
            let mut tls_api_reply = vec![0u8; 4 + hello_api.len()];
            tls_api.read_exact(&mut tls_api_reply).unwrap();
            drop(tls_api);

            // 4. TLS SNI passthrough -> web.example.test.
            let hello_web = build_client_hello("web.example.test");
            let mut tls_web = TcpStream::connect(published.tls[&tls_pub]).unwrap();
            tls_web
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            tls_web.write_all(&hello_web).unwrap();
            let mut tls_web_reply = vec![0u8; 4 + hello_web.len()];
            tls_web.read_exact(&mut tls_web_reply).unwrap();
            drop(tls_web);

            // 5. Unknown SNI closed without forwarding.
            let hello_unknown = build_client_hello("unknown.example.test");
            let mut tls_unk = TcpStream::connect(published.tls[&tls_pub]).unwrap();
            tls_unk
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            tls_unk.write_all(&hello_unknown).unwrap();
            let mut b = [0u8; 1];
            let tls_unknown_closed = tls_unk.read(&mut b).unwrap_or(0) == 0;

            stop.store(true, Ordering::Release);
            router.shutdown();
            let _ = g_api.join();
            let _ = g_web.join();

            Observed {
                tcp_reply: tcp_reply.to_vec(),
                udp_reply,
                tls_api_reply,
                tls_web_reply,
                tls_unknown_closed,
                hello_api_len: hello_api.len(),
                hello_web_len: hello_web.len(),
            }
        }
        fn check(
            Observed {
                tcp_reply,
                udp_reply,
                tls_api_reply,
                tls_web_reply,
                tls_unknown_closed,
                hello_api_len,
                hello_web_len,
            }: Observed,
        ) -> Result<(), String> {
            if tcp_reply != b"API:hello-tcp" {
                return Err(format!("tcp publish mismatch: {tcp_reply:?}"));
            }
            if udp_reply != b"API:hello-udp" {
                return Err(format!("udp publish mismatch: {udp_reply:?}"));
            }
            if !tls_api_reply.starts_with(b"API:") || tls_api_reply.len() != 4 + hello_api_len {
                return Err("tls api passthrough mismatch".into());
            }
            if !tls_web_reply.starts_with(b"WEB:") || tls_web_reply.len() != 4 + hello_web_len {
                return Err("tls web passthrough mismatch".into());
            }
            if !tls_unknown_closed {
                return Err("unknown SNI must be closed".into());
            }
            Ok(())
        }
        check(produce())
    }
}
