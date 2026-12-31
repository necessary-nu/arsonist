//! Connections to the other hosts: one iroh connection to each host that
//! shares a network with this one, which either side may open and both
//! keep to one, carrying the networks the two agree on.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arsonist_base::{info, warn};
use iroh::endpoint::{Connection, SendStream, VarInt};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl};
use n0_future::StreamExt;
use tokio::runtime::Handle;
use tokio::sync::Notify;

use super::carriage::Carriage;
use super::endpoint::{ALPN, CHECK_ALPN, CLOSE_BAD_HELLO, CLOSE_DUPLICATE, CLOSE_REPLACED};
use super::exchange::Exchange;
use super::hello::{Agreement, Hello, MAX_HELLO, WireGuard, agree};
use super::link::{IrohLink, PathKind, PeerLink, WireGuardLink};
use super::liveness;
use super::offload::Coalescer;
use super::status::{Status, describe};
use super::table::Table;
use super::tun::Tun;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// The connection a peer is reached on.
struct Current {
    link: Arc<IrohLink>,
    /// The peer's boot, from its hello.
    boot: u64,
    /// The peer's kernel WireGuard, from its hello.
    wireguard: Option<WireGuard>,
    we_dialed: bool,
}

/// Whether a new connection to a peer replaces the one it has: always
/// when the peer restarted (a new boot), or when the side that opened the
/// old one opened another, having given the old one up. Otherwise both
/// sides opened one at once, and both keep the one the host with the
/// lower EndpointId opened, so that they agree without talking.
// [spec:ars:req:mesh.membership]
pub fn replaces(old: (u64, bool), new: (u64, bool), ours_win: bool) -> bool {
    let ((old_boot, old_ours), (new_boot, new_ours)) = (old, new);
    new_boot != old_boot || new_ours == old_ours || new_ours == ours_win
}

pub struct Peers {
    pub table: Arc<Table>,
    pub endpoint: Endpoint,
    /// This run's boot, sent in every hello.
    pub boot: u64,
    /// This run's kernel WireGuard, sent in every hello.
    pub wireguard: Option<WireGuard>,
    /// The EndpointIds of the table's peers, in its order.
    pub ids: Vec<EndpointId>,
    pub relays: Vec<RelayUrl>,
    pub carriage: Arc<Carriage>,
    pub tun: Tun,
    pub status: Arc<Status>,
    pub exchange: Exchange,
    pub runtime: Handle,
    current: Vec<Mutex<Option<Current>>>,
    changed: Vec<Notify>,
}

impl Peers {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        table: Arc<Table>,
        endpoint: Endpoint,
        boot: u64,
        wireguard: Option<WireGuard>,
        ids: Vec<EndpointId>,
        relays: Vec<RelayUrl>,
        carriage: Arc<Carriage>,
        tun: Tun,
        status: Arc<Status>,
        exchange: Exchange,
    ) -> Arc<Self> {
        let n = ids.len();
        Arc::new(Self {
            table,
            endpoint,
            boot,
            wireguard,
            ids,
            relays,
            carriage,
            tun,
            status,
            exchange,
            runtime: Handle::current(),
            current: (0..n).map(|_| Mutex::new(None)).collect(),
            changed: (0..n).map(|_| Notify::new()).collect(),
        })
    }

    /// Accepts connections, and dials every peer this host shares a
    /// network with, in the background.
    pub fn start(self: &Arc<Self>) {
        tokio::spawn(self.clone().accept_loop());
        for peer in 0..self.ids.len() {
            let state = if self.table.connects_to(peer) {
                tokio::spawn(self.clone().dial_loop(peer));
                "disconnected"
            } else {
                "unused"
            };
            self.connection(peer).state = state;
        }
    }

    fn connection(&self, peer: usize) -> std::sync::MutexGuard<'_, super::status::Connection> {
        self.status.peers[peer]
            .connection
            .lock()
            .expect("status lock")
    }

    fn name(&self, peer: usize) -> &str {
        &self.table.peers[peer].name
    }

    /// Where to dial `peer`: its listed addresses and every listed relay.
    /// `None` when there are neither, and only the peer can open the
    /// connection.
    pub(super) fn dial_addr(&self, peer: usize) -> Option<EndpointAddr> {
        let listed = &self.table.peers[peer].addresses;
        if listed.is_empty() && self.relays.is_empty() {
            return None;
        }
        let mut addr = EndpointAddr::new(self.ids[peer]);
        for a in listed {
            addr = addr.with_ip_addr(*a);
        }
        for relay in &self.relays {
            addr = addr.with_relay_url(relay.clone());
        }
        Some(addr)
    }

    /// `peer`'s connection while it is open, and its kernel WireGuard.
    pub fn current(&self, peer: usize) -> Option<(Arc<IrohLink>, Option<WireGuard>)> {
        let current = self.current[peer].lock().expect("peer lock");
        let c = current
            .as_ref()
            .filter(|c| c.link.conn.close_reason().is_none())?;
        Some((c.link.clone(), c.wireguard))
    }

    /// Has the carriage treat `peer`'s connection as one kernel WireGuard
    /// carries, or as a plain iroh connection again. Only the current
    /// connection's link is ever replaced, under the lock that guards
    /// which connection that is.
    // [spec:ars:req:network.wireguard]
    pub fn carry(&self, peer: usize, wireguard: bool) {
        let current = self.current[peer].lock().expect("peer lock");
        let Some(c) = current.as_ref() else {
            return;
        };
        let carried = self.carriage.links.get(peer);
        if carried.is_some_and(|l| (l.name() == "wireguard") == wireguard) {
            return;
        }
        let link: Arc<dyn PeerLink> = if wireguard {
            Arc::new(WireGuardLink(c.link.clone()))
        } else {
            c.link.clone()
        };
        self.carriage.links.set(peer, Some(link));
    }

    fn live(&self, peer: usize) -> bool {
        self.current[peer]
            .lock()
            .expect("peer lock")
            .as_ref()
            .is_some_and(|c| c.link.conn.close_reason().is_none())
    }

    async fn wait_disconnected(&self, peer: usize) {
        loop {
            let notified = self.changed[peer].notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.live(peer) {
                return;
            }
            notified.await;
        }
    }

    // [spec:ars:req:mesh.membership]
    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let this = self.clone();
            tokio::spawn(async move {
                // The membership hook has refused, and logged, any host
                // [mesh.hosts] does not list.
                let Ok(conn) = incoming.await else { return };
                if conn.alpn() == CHECK_ALPN {
                    return super::check::answer_peer(&this, conn).await;
                }
                if let Err(e) = this.establish(conn, false).await {
                    warn!("mesh: {e:#}");
                }
            });
        }
    }

    /// Keeps a connection to `peer` open, redialing with backoff.
    // [spec:ars:req:mesh.membership]
    async fn dial_loop(self: Arc<Self>, peer: usize) {
        let Some(addr) = self.dial_addr(peer) else {
            info!(
                "mesh: no address or relay for {}; waiting for it to connect",
                self.name(peer)
            );
            return;
        };
        let mut backoff = MIN_BACKOFF;
        let mut last_error = String::new();
        loop {
            self.wait_disconnected(peer).await;
            let error = match tokio::time::timeout(
                CONNECT_TIMEOUT,
                self.endpoint.connect(addr.clone(), ALPN),
            )
            .await
            {
                Ok(Ok(conn)) => match self.establish(conn, true).await {
                    Ok(()) => {
                        backoff = MIN_BACKOFF;
                        last_error.clear();
                        continue;
                    }
                    Err(e) => format!("{e:#}"),
                },
                Ok(Err(e)) => format!("{e:#}"),
                Err(_) => "timed out".to_string(),
            };
            if error != last_error {
                warn!("mesh: connecting to {}: {error}", self.name(peer));
                last_error = error;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Exchanges hellos on a new connection and installs it.
    // [spec:ars:req:network.agreement+1]
    async fn establish(self: &Arc<Self>, conn: Connection, we_dialed: bool) -> Result<()> {
        let id = conn.remote_id();
        let Some(peer) = self.ids.iter().position(|i| *i == id) else {
            conn.close(VarInt::from_u32(super::endpoint::CLOSE_NOT_A_MEMBER), b"");
            bail!("{id} is not in [mesh.hosts]");
        };
        let ours = Hello {
            boot: self.boot,
            wireguard: self.wireguard,
            networks: self.table.offer(peer),
        };
        let theirs = match tokio::time::timeout(HELLO_TIMEOUT, exchange(&conn, &ours)).await {
            Ok(Ok((theirs, _))) => theirs,
            outcome => {
                conn.close(VarInt::from_u32(CLOSE_BAD_HELLO), b"no hello");
                let why = match outcome {
                    Ok(Err(e)) => format!("{e:#}"),
                    _ => "none within 10 s".to_string(),
                };
                bail!("{}'s hello: {why}", self.name(peer));
            }
        };
        let agreement = agree(&ours.networks, &theirs.networks);
        let new = (theirs.boot, we_dialed);
        self.install(peer, conn, new, theirs.wireguard, agreement);
        Ok(())
    }

    /// Whether a connection this host opened wins over one `peer` opened
    /// at the same time.
    fn ours_win(&self, peer: usize) -> bool {
        self.endpoint.id().as_bytes() < self.ids[peer].as_bytes()
    }

    fn install(
        self: &Arc<Self>,
        peer: usize,
        conn: Connection,
        new: (u64, bool),
        wireguard: Option<WireGuard>,
        agreement: Agreement,
    ) {
        let mut current = self.current[peer].lock().expect("peer lock");
        if let Some(old) = current
            .as_ref()
            .filter(|c| c.link.conn.close_reason().is_none())
        {
            if !replaces((old.boot, old.we_dialed), new, self.ours_win(peer)) {
                conn.close(VarInt::from_u32(CLOSE_DUPLICATE), b"duplicate");
                return;
            }
            old.link
                .conn
                .close(VarInt::from_u32(CLOSE_REPLACED), b"replaced");
        }
        let carried = self.table.carried(&agreement.carried);
        let tally = self.status.peers[peer].tally.clone();
        let link = Arc::new(IrohLink::new(conn, carried, tally));
        link.set_path(selected(&link.conn).0);
        *current = Some(Current {
            link: link.clone(),
            boot: new.0,
            wireguard,
            we_dialed: new.1,
        });
        drop(current);
        self.carriage.links.set(peer, Some(link.clone()));
        self.exchange.attach(peer, &link.conn, link.carried());
        self.report(peer, &link, &agreement, new.1);
        tokio::spawn(self.clone().watch(peer, link.clone()));
        self.receive(peer, link);
        self.changed[peer].notify_waiters();
    }

    // [spec:ars:req:network.agreement+1]
    fn report(&self, peer: usize, link: &IrohLink, agreement: &Agreement, we_dialed: bool) {
        let name = self.name(peer);
        let (path, remote, _) = selected(&link.conn);
        info!(
            "mesh: {} {name} over {} {}; carrying {}",
            if we_dialed {
                "connected to"
            } else {
                "accepted"
            },
            path.map_or("no path", PathKind::name),
            remote.unwrap_or_default(),
            if agreement.carried.is_empty() {
                "no network".to_string()
            } else {
                agreement.carried.join(", ")
            }
        );
        for (network, why) in &agreement.refused {
            warn!("mesh: network {network} is not carried between this host and {name}: {why}");
        }
        let mut c = self.connection(peer);
        c.state = "connected";
        c.agreed(agreement);
    }

    /// Hands what `peer` sends on `link` to the carriage, and its signals
    /// to the link's inbox, on a thread of its own, until the connection
    /// closes.
    // [spec:ars:req:network.carriage+1]
    fn receive(&self, peer: usize, link: Arc<IrohLink>) {
        let (carriage, runtime) = (self.carriage.clone(), self.runtime.clone());
        let Ok(tun) = self.tun.try_clone() else {
            return warn!("mesh: cloning the device for {}", self.name(peer));
        };
        let spawned = std::thread::Builder::new()
            .name(format!("mesh-rx-{peer}"))
            .spawn(move || {
                let mut bufs = vec![bytes::Bytes::new(); 256];
                let mut coalescer = Coalescer::new(tun.uso);
                let carried = link.carried().to_vec();
                while let Ok(n) = runtime.block_on(link.conn.read_many_datagrams(&mut bufs)) {
                    let n = liveness::sort_out(&mut bufs[..n], &link.signals, Instant::now());
                    carriage.deliver(&tun, peer, &carried, &mut bufs[..n], &mut coalescer);
                }
            });
        if let Err(e) = spawned {
            warn!("mesh: starting the receiver for {}: {e}", self.name(peer));
        }
    }

    /// Follows `link`'s path and MTU until it closes, then takes it out of
    /// use.
    // [spec:ars:req:network.transport]
    // [spec:ars:req:network.mtu]
    async fn watch(self: Arc<Self>, peer: usize, link: Arc<IrohLink>) {
        let conn = link.conn.clone();
        let mut events = conn.path_events();
        let mut events_open = true;
        let mut tick = tokio::time::interval(WATCH_INTERVAL);
        let mut last = (None, conn.max_datagram_size());
        loop {
            tokio::select! {
                _ = conn.closed() => break,
                event = events.next(), if events_open => events_open = event.is_some(),
                _ = tick.tick() => {}
            }
            last = self.observe(peer, &link, last);
        }
        let why = conn
            .close_reason()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let mut current = self.current[peer].lock().expect("peer lock");
        if current
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(&c.link, &link))
        {
            *current = None;
            // Under the lock, so that a connection installed next has not
            // said anything yet.
            self.exchange.directory.lost(peer);
            drop(current);
            self.carriage.links.set(peer, None);
            let mut c = self.connection(peer);
            *c = super::status::Connection {
                state: "disconnected",
                mtu_drops: c.mtu_drops,
                mtu_low: c.mtu_low,
                ..Default::default()
            };
            drop(c);
            warn!("mesh: lost {}: {why}", self.name(peer));
        }
        self.changed[peer].notify_waiters();
    }

    /// Records `link`'s path and MTU, given what they were (`last`).
    fn observe(
        &self,
        peer: usize,
        link: &IrohLink,
        last: (Option<PathKind>, Option<usize>),
    ) -> (Option<PathKind>, Option<usize>) {
        let (path, remote, rtt) = selected(&link.conn);
        link.set_path(path);
        link.count_dropped();
        let mtu = link.conn.max_datagram_size();
        let name = self.name(peer);
        if path != last.0 {
            info!(
                "mesh: the path to {name} is {} {}",
                path.map_or("gone", PathKind::name),
                remote.clone().unwrap_or_default()
            );
        }
        let mut c = self.connection(peer);
        if let (Some(now), Some(was)) = (mtu, last.1)
            && now != was
        {
            info!("mesh: the path to {name} carries packets of up to {now} bytes (was {was})");
            if now < was {
                c.mtu_drops += 1;
                c.mtu_low = Some(c.mtu_low.map_or(now, |low| low.min(now)));
            }
        }
        c.path = path.map(PathKind::name);
        c.link = self.carriage.links.get(peer).map(|l| l.name());
        c.remote = remote;
        c.rtt_ms = rtt.map(|r| r.as_secs_f64() * 1000.0);
        c.max_packet = mtu;
        drop(c);
        (path, mtu)
    }
}

/// The selected path's kind, where it leads and its round-trip time.
pub(super) fn selected(conn: &Connection) -> (Option<PathKind>, Option<String>, Option<Duration>) {
    let paths = conn.paths();
    let Some(p) = paths.iter().find(|p| p.is_selected()) else {
        return (None, None, None);
    };
    let kind = if p.is_ip() {
        Some(PathKind::Direct)
    } else if p.is_relay() {
        Some(PathKind::Relay)
    } else {
        None
    };
    (kind, Some(describe(p.remote_addr())), Some(p.rtt()))
}

/// Sends `ours` and reads the peer's hello, each on a stream of its own.
/// Returns theirs, and the stream ours went on, whose `stopped` completes
/// once the peer has acknowledged all of it.
// [spec:ars:req:network.agreement+1]
pub(super) async fn exchange(conn: &Connection, ours: &Hello) -> Result<(Hello, SendStream)> {
    let send = async {
        let mut stream = conn.open_uni().await?;
        stream.write_all(&ours.encode()).await?;
        stream.finish()?;
        anyhow::Ok(stream)
    };
    let receive = async {
        let mut stream = conn.accept_uni().await?;
        let bytes = stream.read_to_end(MAX_HELLO).await?;
        Hello::decode(&bytes)
    };
    let (sent, theirs) = tokio::join!(send, receive);
    let sent = sent.context("sending the hello")?;
    Ok((theirs?, sent))
}

#[cfg(test)]
mod tests;
