//! `arsonist stack publish run`, which arsonist-publish.service runs: the
//! publish proxy. It listens on every host port the routes file names,
//! reads each connection's ClientHello without terminating TLS, and
//! passes the whole stream, ClientHello included, to the unit the server
//! name picks, from the client's own address. It follows the routes file
//! as stack commands rewrite it, opening and closing listeners to match,
//! and never touches a connection it has already passed on. On SIGUSR2 it
//! hands its listeners to a new process started from its own path and
//! finishes the connections it carries ([`super::proxy_reload`]).
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arsonist_base::{info, warn};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::client_hello::{self, Hello, MAX_HELLO, Refusal};
use super::proxy_reload::{
    Handover, READY_TIMEOUT, await_successor, hand_to, reloading, start_successor, tell_systemd,
};
use super::splice::{can_be_transparent, connect_as, relay};
use super::tls_routes::{ROUTES_FILE, Routes};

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
    /// The connections the proxy holds, pending or passed on.
    carried: AtomicUsize,
    tally: Tally,
}

impl Shared {
    fn new() -> Arc<Shared> {
        Arc::new(Shared {
            routes: RwLock::default(),
            pending: Mutex::default(),
            carried: AtomicUsize::new(0),
            tally: Tally::default(),
        })
    }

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

    /// Counts a connection as carried until the guard is dropped.
    // [spec:ars:req:stack.network.tls.reload]
    fn carry(self: &Arc<Self>) -> Carried {
        self.carried.fetch_add(1, Ordering::Relaxed);
        Carried(self.clone())
    }

    fn carried(&self) -> usize {
        self.carried.load(Ordering::Relaxed)
    }
}

/// A connection the proxy holds, from its accepting until both sides have
/// closed, which a reload's old process waits for.
struct Carried(Arc<Shared>);

impl Drop for Carried {
    fn drop(&mut self) {
        self.0.carried.fetch_sub(1, Ordering::Relaxed);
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
    _carried: Carried,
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
        let carried = shared.carry();
        tokio::spawn(handle(
            stream,
            client,
            port,
            shared.clone(),
            pending,
            carried,
        ));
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

/// A port the proxy listens on: the socket's descriptor, which a reload
/// hands on, and the task accepting on it, which owns the socket.
struct Listening {
    fd: RawFd,
    task: JoinHandle<()>,
}

impl Listening {
    fn start(listener: TcpListener, port: u16, shared: &Arc<Shared>) -> Listening {
        Listening {
            fd: listener.as_raw_fd(),
            task: tokio::spawn(accept(listener, port, shared.clone())),
        }
    }
}

/// A listener for `port`: the one the process before this one handed
/// over, when it did, or a new one.
async fn listener(port: u16, handed: &mut Handover) -> std::io::Result<(TcpListener, bool)> {
    if let Some(listener) = handed.listeners.remove(&port) {
        listener.set_nonblocking(true)?;
        return Ok((TcpListener::from_std(listener)?, true));
    }
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await?;
    Ok((listener, false))
}

/// The listeners for `routes`' ports: those it does not name stop
/// accepting, and those it adds start. A port that cannot be bound is
/// tried again at the next look, and reported when its error changes.
// [spec:ars:req:stack.network.tls]
async fn listen(
    routes: &Routes,
    listeners: &mut BTreeMap<u16, Listening>,
    failed: &mut BTreeMap<u16, String>,
    shared: &Arc<Shared>,
    handed: &mut Handover,
) {
    listeners.retain(|port, listening| {
        let keep = routes.ports.contains_key(port);
        if !keep {
            listening.task.abort();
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
        match listener(port, handed).await {
            Ok((listener, taken)) => {
                failed.remove(&port);
                let how = if taken {
                    "took over the listener"
                } else {
                    "listening"
                };
                info!("publish: {how} on port {port}");
                listeners.insert(port, Listening::start(listener, port, shared));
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
    handed.listeners.clear();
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

/// Where the proxy stands in a reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Listening on its ports and following its routes.
    Serving,
    /// Still serving, while the process it started gets ready to listen.
    HandingOver,
    /// The new process listens in its place; it carries the connections it
    /// has until the last closes.
    Draining,
}

impl Phase {
    /// The phase a reload signal leads to, or none when it is ignored: one
    /// reload at a time, and none in the process it replaced.
    // [spec:ars:req:stack.network.tls.reload]
    fn reload(self) -> Option<Phase> {
        (self == Phase::Serving).then_some(Phase::HandingOver)
    }

    /// The phase once a handover has ended, well or not.
    // [spec:ars:req:stack.network.tls.reload]
    fn handed_over(self, listening: bool) -> Phase {
        match (self, listening) {
            (Phase::HandingOver, true) => Phase::Draining,
            (Phase::HandingOver, false) => Phase::Serving,
            (phase, _) => phase,
        }
    }

    /// Whether the proxy follows its routes, opening and closing listeners;
    /// not while the sockets it hands over must stay as they are.
    fn follows_routes(self) -> bool {
        self == Phase::Serving
    }

    /// Whether the process is done: replaced, and carrying nothing.
    // [spec:ars:req:stack.network.tls.reload]
    fn done(self, carried: usize) -> bool {
        self == Phase::Draining && carried == 0
    }
}

/// Starts a successor with the listening sockets `fds`, waits for it to
/// listen, and makes it systemd's main process.
// [spec:ars:req:stack.network.tls.reload]
async fn hand_over(fds: Vec<RawFd>) -> Result<u32> {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(exe) = argv.first() {
        info!(
            "publish: reloading: starting {} beside this process",
            Path::new(exe).display()
        );
    }
    let reader = tokio::task::spawn_blocking(move || start_successor(&argv, &fds)).await??;
    let pid = await_successor(reader, READY_TIMEOUT).await?;
    match tokio::task::spawn_blocking(move || hand_to(pid)).await? {
        Ok(()) => Ok(pid),
        Err(e) => {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
            Err(e.context(format!("making process {pid} the main process; stopped it")))
        }
    }
}

/// The proxy between events.
struct Proxy {
    dir: PathBuf,
    shared: Arc<Shared>,
    listeners: BTreeMap<u16, Listening>,
    failed: BTreeMap<u16, String>,
    handed: Handover,
    phase: Phase,
    /// Whether the routes file has been read whole once.
    loaded: bool,
    /// Whether systemd, or the process before this one, knows it listens.
    ready: bool,
    seen: Option<(u64, i64, i64, u64)>,
    read_at: Instant,
    read_failed: String,
    reported_at: Instant,
    handovers: mpsc::UnboundedSender<Result<u32>>,
}

impl Proxy {
    /// Rereads the routes file when it has changed, or every
    /// [`REREAD_INTERVAL`], keeping the routes it had when it cannot.
    fn reread(&mut self) {
        let path = self.dir.join(ROUTES_FILE);
        let now = fingerprint(&path);
        if now == self.seen && self.read_at.elapsed() < REREAD_INTERVAL {
            return;
        }
        self.read_at = Instant::now();
        match Routes::load(&self.dir) {
            Ok(routes) => {
                self.seen = now;
                self.loaded = true;
                self.read_failed.clear();
                if **self.shared.routes.read().expect("routes lock") != routes {
                    info!("publish: routing {}", describe(&routes));
                    *self.shared.routes.write().expect("routes lock") = Arc::new(routes);
                }
            }
            Err(e) if format!("{e:#}") != self.read_failed => {
                self.read_failed = format!("{e:#}");
                warn!("publish: {}; keeping the routes it had", self.read_failed);
            }
            Err(_) => {}
        }
    }

    /// Follows the routes, and tells whoever waits for it that it listens:
    /// systemd after its first look at them, or the process before this one
    /// once it has read them whole.
    // [spec:ars:req:stack.network.tls]
    // [spec:ars:req:stack.network.tls.reload]
    async fn follow(&mut self) -> Result<()> {
        self.reread();
        let routes = self.shared.routes.read().expect("routes lock").clone();
        if self.handed.awaited() && !self.loaded {
            return Ok(());
        }
        let (listeners, failed) = (&mut self.listeners, &mut self.failed);
        listen(&routes, listeners, failed, &self.shared, &mut self.handed).await;
        if !self.ready {
            self.ready = true;
            if self.handed.awaited() {
                self.handed.report_ready()?;
            } else if let Err(e) = tell_systemd("READY=1\n") {
                warn!("publish: {e:#}");
            }
        }
        Ok(())
    }

    /// SIGUSR2: starts handing over to a new process, unless a handover is
    /// under way or done.
    // [spec:ars:req:stack.network.tls.reload]
    fn reload(&mut self) {
        let Some(next) = self.phase.reload() else {
            info!("publish: SIGUSR2 while {:?}; ignored", self.phase);
            return;
        };
        self.phase = next;
        if let Err(e) = tell_systemd(&reloading()) {
            warn!("publish: {e:#}");
        }
        let fds = self.listeners.values().map(|l| l.fd).collect();
        let handovers = self.handovers.clone();
        tokio::spawn(async move {
            let _ = handovers.send(hand_over(fds).await);
        });
    }

    /// The end of a handover: closes this process's listeners once the new
    /// process listens on the same sockets, or goes on serving.
    // [spec:ars:req:stack.network.tls.reload]
    fn handed_over(&mut self, outcome: Result<u32>) {
        self.phase = self.phase.handed_over(outcome.is_ok());
        match outcome {
            Ok(pid) => {
                for (_, listening) in std::mem::take(&mut self.listeners) {
                    listening.task.abort();
                }
                info!(
                    "publish: handed over to process {pid}; finishing {} connection(s)",
                    self.shared.carried()
                );
            }
            Err(e) => {
                warn!("publish: the reload failed: {e:#}; going on as before");
                if let Err(e) = tell_systemd("READY=1\n") {
                    warn!("publish: {e:#}");
                }
            }
        }
    }

    fn report(&mut self) {
        if self.reported_at.elapsed() >= REPORT_INTERVAL {
            self.reported_at = Instant::now();
            if let Some(line) = self.shared.tally.report() {
                info!("{line}");
            }
        }
    }
}

/// Follows the routes file in `dir` until SIGTERM or SIGINT, or, once
/// replaced by a reload, until its last connection closes.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.reload]
async fn serve(dir: PathBuf, handed: Handover) -> Result<()> {
    can_be_transparent().context(
        "the publish proxy cannot open connections from its clients' addresses (IP_TRANSPARENT needs CAP_NET_ADMIN or CAP_NET_RAW)",
    )?;
    let (handovers, mut handed_over) = mpsc::unbounded_channel();
    let mut proxy = Proxy {
        dir,
        shared: Shared::new(),
        listeners: BTreeMap::new(),
        failed: BTreeMap::new(),
        handed,
        phase: Phase::Serving,
        loaded: false,
        ready: false,
        seen: None,
        read_at: Instant::now(),
        read_failed: String::new(),
        reported_at: Instant::now(),
        handovers,
    };
    let (mut term, mut int, mut usr2) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
        signal(SignalKind::user_defined2())?,
    );
    let mut tick = tokio::time::interval(FOLLOW_INTERVAL);
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = usr2.recv() => proxy.reload(),
            Some(outcome) = handed_over.recv() => proxy.handed_over(outcome),
            _ = tick.tick() => {
                if proxy.phase.done(proxy.shared.carried()) {
                    info!("publish: its last connection has closed; exiting");
                    return Ok(());
                }
                if proxy.phase.follows_routes() {
                    proxy.follow().await?;
                }
                proxy.report();
            }
        }
    }
    info!(
        "publish: stopping, with {} connection(s) open",
        proxy.shared.carried()
    );
    Ok(())
}

/// Runs the proxy for the routes file in `dir`, taking over from the
/// process before it in a reload.
pub fn run(dir: &Path) -> Result<()> {
    let handed = Handover::take()?;
    raise_file_limit();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("publish")
        .enable_all()
        .build()?;
    runtime.block_on(serve(dir.to_path_buf(), handed))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn pending_connections_are_bounded_per_source() {
        let shared = Shared::new();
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

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_reload_hands_over_once_then_drains() -> anyhow::Result<()> {
        struct Walk {
            serving: (bool, bool),
            from_serving: Option<Phase>,
            during: (Option<Phase>, bool),
            failed: Phase,
            draining: (Option<Phase>, bool, bool, bool),
            stray: Phase,
        }
        fn walk() -> Walk {
            let serving = Phase::Serving;
            let handing = Phase::HandingOver;
            let draining = Phase::Draining;
            Walk {
                serving: (serving.follows_routes(), serving.done(0)),
                from_serving: serving.reload(),
                during: (handing.reload(), handing.follows_routes()),
                failed: handing.handed_over(false),
                draining: (
                    draining.reload(),
                    draining.follows_routes(),
                    draining.done(2),
                    draining.done(0),
                ),
                stray: serving.handed_over(true),
            }
        }
        fn check(
            Walk {
                serving,
                from_serving,
                during,
                failed,
                draining,
                stray,
            }: Walk,
        ) -> anyhow::Result<()> {
            anyhow::ensure!(
                serving == (true, false),
                "serving follows routes: {serving:?}"
            );
            anyhow::ensure!(from_serving == Some(Phase::HandingOver), "{from_serving:?}");
            anyhow::ensure!(during == (None, false), "one reload at a time: {during:?}");
            anyhow::ensure!(failed == Phase::Serving, "a failed reload: {failed:?}");
            anyhow::ensure!(
                draining == (None, false, false, true),
                "replaced, it drains: {draining:?}"
            );
            anyhow::ensure!(stray == Phase::Serving, "no handover under way: {stray:?}");
            Ok(())
        }
        check(walk())
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn carried_connections_are_counted_until_dropped() -> anyhow::Result<()> {
        struct Counts {
            both: usize,
            one: usize,
            none: usize,
        }
        fn count() -> Counts {
            let shared = Shared::new();
            let (a, b) = (shared.carry(), shared.carry());
            let both = shared.carried();
            drop(a);
            let one = shared.carried();
            drop(b);
            Counts {
                both,
                one,
                none: shared.carried(),
            }
        }
        fn check(Counts { both, one, none }: Counts) -> anyhow::Result<()> {
            anyhow::ensure!((both, one, none) == (2, 1, 0), "{both} {one} {none}");
            Ok(())
        }
        check(count())
    }
}
