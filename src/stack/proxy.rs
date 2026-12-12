//! `arsonist stack publish run`, which arsonist-publish.service runs: the
//! publish proxy. It listens on every host port the routes file names,
//! reads each connection's ClientHello without terminating TLS, and
//! passes the whole stream, ClientHello included, to the unit the server
//! name picks, from the client's own address. It follows the routes file
//! as stack commands rewrite it, opening and closing listeners to match,
//! and never touches a connection it has already passed on.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinHandle;

use super::client_hello::{self, Hello, MAX_HELLO, Refusal};
use super::splice::{can_be_transparent, connect_as, relay};
use super::tls_routes::{ROUTES_FILE, Routes};
use crate::{info, warn};

/// How long a client has to send its whole ClientHello.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the unit has to accept the connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections whose ClientHello or connection to the unit is still to
/// come, on all ports together and from any one client address.
pub const MAX_PENDING: usize = 1024;
pub const MAX_PENDING_PER_SOURCE: usize = 64;
const FOLLOW_INTERVAL: Duration = Duration::from_secs(1);
const REREAD_INTERVAL: Duration = Duration::from_secs(30);
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// What became of connections since the last report.
#[derive(Default)]
struct Tally {
    routed: AtomicU64,
    over_limit: AtomicU64,
    timed_out: AtomicU64,
    closed: AtomicU64,
    not_tls: AtomicU64,
    malformed: AtomicU64,
    too_large: AtomicU64,
    no_route: AtomicU64,
    unreachable: AtomicU64,
}

impl Tally {
    fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// A line for the journal, when anything was refused.
    fn report(&self) -> Option<String> {
        let take = |c: &AtomicU64| c.swap(0, Ordering::Relaxed);
        let routed = take(&self.routed);
        let refused = [
            ("over the pending limit", take(&self.over_limit)),
            ("with no ClientHello in time", take(&self.timed_out)),
            ("closed before their ClientHello", take(&self.closed)),
            ("not TLS", take(&self.not_tls)),
            ("with a malformed ClientHello", take(&self.malformed)),
            ("with too large a ClientHello", take(&self.too_large)),
            (
                "matching no unit, on a port with no default",
                take(&self.no_route),
            ),
            ("whose unit did not accept them", take(&self.unreachable)),
        ];
        let parts: Vec<String> = refused
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(why, n)| format!("{n} {why}"))
            .collect();
        (!parts.is_empty()).then(|| {
            format!(
                "publish: passed on {routed} connection(s) and closed {} in the last minute",
                parts.join(", ")
            )
        })
    }
}

/// A connection counted against the pending limits until dropped.
struct Pending {
    shared: Arc<Shared>,
    source: Ipv4Addr,
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut pending = self.shared.pending.lock().expect("pending lock");
        pending.0 -= 1;
        if let Some(n) = pending.1.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                pending.1.remove(&self.source);
            }
        }
    }
}

struct Shared {
    routes: RwLock<Arc<Routes>>,
    /// All pending connections, and those of each client address.
    pending: Mutex<(usize, HashMap<Ipv4Addr, usize>)>,
    tally: Tally,
}

impl Shared {
    /// Counts a new connection from `source` as pending, unless that
    /// would pass either limit.
    // [spec:ars:req:stack.network.tls]
    fn admit(self: &Arc<Self>, source: Ipv4Addr) -> Option<Pending> {
        let mut pending = self.pending.lock().expect("pending lock");
        let mine = pending.1.get(&source).copied().unwrap_or(0);
        if pending.0 >= MAX_PENDING || mine >= MAX_PENDING_PER_SOURCE {
            return None;
        }
        pending.0 += 1;
        pending.1.insert(source, mine + 1);
        Some(Pending {
            shared: self.clone(),
            source,
        })
    }
}

/// Reads until the bytes hold a whole ClientHello, or show they cannot;
/// a refusal of none is a client that closed or reset first.
async fn read_hello(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, Option<Refusal>> {
    loop {
        let mut chunk = [0u8; 4096];
        let room = (MAX_HELLO - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..room]).await {
            Ok(0) | Err(_) => return Err(None),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if let Hello::Complete { server_name } = client_hello::parse(buf)? {
            return Ok(server_name);
        }
    }
}

/// One connection to host port `port`: its ClientHello within
/// [`HELLO_TIMEOUT`], the unit its server name picks, a connection to
/// that unit from the client's address, then everything both ways.
// [spec:ars:req:stack.network.tls]
async fn handle(
    mut stream: TcpStream,
    client: SocketAddrV4,
    port: u16,
    shared: Arc<Shared>,
    pending: Pending,
) {
    let tally = &shared.tally;
    let mut buf = Vec::with_capacity(2048);
    let name = match tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut stream, &mut buf)).await {
        Err(_) => return Tally::add(&tally.timed_out),
        Ok(Err(None)) => return Tally::add(&tally.closed),
        Ok(Err(Some(Refusal::NotTls))) => return Tally::add(&tally.not_tls),
        Ok(Err(Some(Refusal::TooLarge))) => return Tally::add(&tally.too_large),
        Ok(Err(Some(Refusal::Malformed(_)))) => return Tally::add(&tally.malformed),
        Ok(Ok(name)) => name,
    };
    let routes = shared.routes.read().expect("routes lock").clone();
    let Some(target) = routes.route(port, name.as_deref()) else {
        return Tally::add(&tally.no_route);
    };
    let Ok(unit) = connect_as(client, target.address, CONNECT_TIMEOUT).await else {
        return Tally::add(&tally.unreachable);
    };
    drop(pending);
    Tally::add(&tally.routed);
    if let Ok(client) = stream.into_std() {
        let _ = relay(client, unit, &buf).await;
    }
}

// [spec:ars:req:stack.network.tls]
async fn accept(listener: TcpListener, port: u16, shared: Arc<Shared>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!("publish: accepting on port {port}: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let SocketAddr::V4(client) = peer else {
            continue;
        };
        let Some(pending) = shared.admit(*client.ip()) else {
            Tally::add(&shared.tally.over_limit);
            continue;
        };
        tokio::spawn(handle(stream, client, port, shared.clone(), pending));
    }
}

/// What the routes file was written as: its inode, modification time and
/// size. A write replaces the file, so a change shows in one of them.
fn fingerprint(path: &Path) -> Option<(u64, i64, i64, u64)> {
    let m = fs::metadata(path).ok()?;
    Some((m.ino(), m.mtime(), m.mtime_nsec(), m.size()))
}

fn describe(routes: &Routes) -> String {
    if routes.ports.is_empty() {
        return "no ports".into();
    }
    let ports: Vec<String> = routes
        .ports
        .iter()
        .map(|(port, r)| {
            let default = r.default.as_ref().map_or("none".into(), |t| t.unit.clone());
            format!("{port} ({} name(s), default {default})", r.names.len())
        })
        .collect();
    format!("port(s) {}", ports.join(", "))
}

/// The listeners for `routes`' ports: those it does not name stop
/// accepting, and those it adds start. A port that cannot be bound is
/// tried again at the next look, and reported when its error changes.
// [spec:ars:req:stack.network.tls]
async fn listen(
    routes: &Routes,
    listeners: &mut BTreeMap<u16, JoinHandle<()>>,
    failed: &mut BTreeMap<u16, String>,
    shared: &Arc<Shared>,
) {
    listeners.retain(|port, task| {
        let keep = routes.ports.contains_key(port);
        if !keep {
            task.abort();
            info!("publish: stopped listening on port {port}");
        }
        keep
    });
    failed.retain(|port, _| routes.ports.contains_key(port));
    let new: Vec<u16> = routes
        .ports
        .keys()
        .filter(|p| !listeners.contains_key(p))
        .copied()
        .collect();
    for port in new {
        match TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await {
            Ok(listener) => {
                failed.remove(&port);
                info!("publish: listening on port {port}");
                listeners.insert(port, tokio::spawn(accept(listener, port, shared.clone())));
            }
            Err(e) => {
                let why = e.to_string();
                if failed.get(&port) != Some(&why) {
                    warn!("publish: cannot listen on port {port}: {why}; trying again");
                    failed.insert(port, why);
                }
            }
        }
    }
}

/// Raises the open file limit to its hard limit: each connection holds two
/// sockets and two pipes.
fn raise_file_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for both calls to fill and read.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// Follows the routes file in `dir` until SIGTERM or SIGINT.
// [spec:ars:req:stack.network.tls]
async fn serve(dir: PathBuf) -> Result<()> {
    can_be_transparent().context(
        "the publish proxy cannot open connections from its clients' addresses (IP_TRANSPARENT needs CAP_NET_ADMIN or CAP_NET_RAW)",
    )?;
    let path = dir.join(ROUTES_FILE);
    let shared = Arc::new(Shared {
        routes: RwLock::default(),
        pending: Mutex::default(),
        tally: Tally::default(),
    });
    let (mut listeners, mut failed) = (BTreeMap::new(), BTreeMap::new());
    let (mut term, mut int) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    );
    let mut tick = tokio::time::interval(FOLLOW_INTERVAL);
    let (mut seen, mut read_at, mut reported_at) = (None, Instant::now(), Instant::now());
    let mut read_failed = String::new();
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = tick.tick() => {}
        }
        let now = fingerprint(&path);
        if now != seen || read_at.elapsed() >= REREAD_INTERVAL {
            read_at = Instant::now();
            match Routes::load(&dir) {
                Ok(routes) => {
                    seen = now;
                    read_failed.clear();
                    if **shared.routes.read().expect("routes lock") != routes {
                        info!("publish: routing {}", describe(&routes));
                        *shared.routes.write().expect("routes lock") = Arc::new(routes);
                    }
                }
                Err(e) if format!("{e:#}") != read_failed => {
                    read_failed = format!("{e:#}");
                    warn!("publish: {read_failed}; keeping the routes it had");
                }
                Err(_) => {}
            }
        }
        let routes = shared.routes.read().expect("routes lock").clone();
        listen(&routes, &mut listeners, &mut failed, &shared).await;
        if reported_at.elapsed() >= REPORT_INTERVAL {
            reported_at = Instant::now();
            if let Some(line) = shared.tally.report() {
                info!("{line}");
            }
        }
    }
    info!("publish: stopping");
    Ok(())
}

/// Runs the proxy for the routes file in `dir`.
pub fn run(dir: &Path) -> Result<()> {
    raise_file_limit();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("publish")
        .enable_all()
        .build()?;
    runtime.block_on(serve(dir.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> Arc<Shared> {
        Arc::new(Shared {
            routes: RwLock::default(),
            pending: Mutex::default(),
            tally: Tally::default(),
        })
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn pending_connections_are_bounded_per_source() {
        let shared = shared();
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let mut held: Vec<Pending> = (0..MAX_PENDING_PER_SOURCE)
            .map(|_| shared.admit(a).unwrap())
            .collect();
        assert!(shared.admit(a).is_none(), "one source's limit");
        held.pop();
        held.push(shared.admit(a).expect("a slot freed"));
        let mut others = vec![];
        for i in 0..MAX_PENDING - MAX_PENDING_PER_SOURCE {
            let source = Ipv4Addr::from(0x0a00_0000 + (i / 8) as u32);
            others.push(shared.admit(source).unwrap());
        }
        assert!(
            shared.admit(Ipv4Addr::new(203, 0, 113, 9)).is_none(),
            "the limit on all"
        );
        drop(held);
        assert_eq!(shared.pending.lock().unwrap().1.get(&a), None);
        assert!(shared.admit(a).is_some());
        drop(others);
        assert_eq!(shared.pending.lock().unwrap().0, 0);
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn the_tally_reports_only_refusals() {
        let tally = Tally::default();
        Tally::add(&tally.routed);
        assert_eq!(tally.report(), None);
        Tally::add(&tally.routed);
        Tally::add(&tally.not_tls);
        Tally::add(&tally.no_route);
        Tally::add(&tally.no_route);
        let line = tally.report().unwrap();
        assert!(line.contains("passed on 1 connection(s)"), "{line}");
        assert!(
            line.contains("closed 1 not TLS, 2 matching no unit"),
            "{line}"
        );
        assert_eq!(tally.report(), None, "counted afresh");
    }
}
