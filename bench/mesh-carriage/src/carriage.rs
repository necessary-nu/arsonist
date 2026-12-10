//! The prototype carriage: one iroh connection between two hosts (more
//! with `--conns`, as an experiment), a TUN device with offloads on each,
//! one IPv4 packet per QUIC datagram.

use std::{
    fs::File,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use iroh::{
    Endpoint, EndpointAddr, SecretKey,
    endpoint::{Connection, MtuDiscoveryConfig, QuicTransportConfig, SendDatagramError, presets},
};

use crate::{
    cc::PermissiveConfig,
    cpu,
    offload::{self, Coalescer, SegError, VNET_HDR_LEN, VnetHdr},
    tun::{self, Tun},
};

pub const ALPN: &[u8] = b"arsonist/mesh-carriage-bench/0";

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cc {
    /// The permissive controller in cc.rs.
    Permissive,
    /// What iroh uses when nothing is set: noq's default, CUBIC.
    Default,
    /// noq's BBRv3.
    Bbr3,
}

#[derive(clap::Args, Debug)]
pub struct Args {
    #[arg(long)]
    pub listen: SocketAddr,
    #[arg(long)]
    pub peer: SocketAddr,
    /// This host's iroh key is derived from this byte (benchmark only).
    #[arg(long)]
    pub seed: u8,
    #[arg(long)]
    pub peer_seed: u8,
    /// Open the connection (the other side accepts).
    #[arg(long)]
    pub connect: bool,
    #[arg(long, default_value = "arsmesh0")]
    pub tun: String,
    #[arg(long, value_enum, default_value = "permissive")]
    pub cc: Cc,
    /// Largest UDP payload MTU discovery may reach: the uplink MTU less
    /// IPv4 and UDP headers.
    #[arg(long, default_value_t = 1472)]
    pub max_udp_payload: u16,
    /// This host's address block, e.g. 10.77.1.0/24.
    #[arg(long)]
    pub own_block: String,
    #[arg(long)]
    pub peer_block: String,
    /// Source of ICMP errors sent back to local units.
    #[arg(long)]
    pub icmp_src: Ipv4Addr,
    /// Written once the connection is up and the TUN device exists.
    #[arg(long)]
    pub ready_file: PathBuf,
    #[arg(long)]
    pub stats_file: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    pub workers: usize,
    /// Connections between the two hosts, each inner flow (addresses,
    /// protocol, ports) hashed onto one, so that more than one connection
    /// driver can run at once. The design has one.
    #[arg(long, default_value_t = 1)]
    pub conns: usize,
    #[arg(long, default_value_t = 2 << 20)]
    pub send_buffer: usize,
    #[arg(long, default_value_t = 16 << 20)]
    pub recv_buffer: usize,
    /// Write each received datagram to the TUN device on its own.
    #[arg(long)]
    pub no_gro: bool,
    /// Do not ask the TUN device for UDP segmentation offload.
    #[arg(long)]
    pub no_uso: bool,
    /// Coalesce without checking each packet's checksum first.
    #[arg(long)]
    pub no_verify: bool,
    /// Turn off UDP GSO on iroh's socket.
    #[arg(long)]
    pub no_gso: bool,
    /// Ask the peer to acknowledge every N ack-eliciting packets.
    #[arg(long)]
    pub ack_every: Option<u32>,
    /// On SIGUSR1 start a CPU profile; on SIGUSR2 write it here (an SVG
    /// flame graph, and PATH.txt with the hottest functions).
    #[arg(long)]
    pub profile: Option<PathBuf>,
}

#[derive(Default)]
struct Stats {
    tun_reads: AtomicU64,
    tun_read_bytes: AtomicU64,
    super_reads: AtomicU64,
    dgrams_queued: AtomicU64,
    dgram_bytes_queued: AtomicU64,
    send_calls: AtomicU64,
    too_big: AtomicU64,
    not_ipv4: AtomicU64,
    malformed: AtomicU64,
    policy_tx: AtomicU64,
    send_errors: AtomicU64,
    dgrams_rx: AtomicU64,
    dgram_bytes_rx: AtomicU64,
    recv_calls: AtomicU64,
    tun_writes: AtomicU64,
    merged: AtomicU64,
    bad_csum: AtomicU64,
    policy_rx: AtomicU64,
    tun_write_errors: AtomicU64,
}

fn block(s: &str) -> Result<(u32, u32)> {
    let (a, p) = s.split_once('/').context("block must be ADDR/PREFIX")?;
    let a: Ipv4Addr = a.parse()?;
    let p: u32 = p.parse()?;
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    Ok((u32::from(a) & mask, mask))
}

fn in_block(addr: &[u8], (net, mask): (u32, u32)) -> bool {
    u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) & mask == net
}

fn transport(args: &Args) -> QuicTransportConfig {
    let mut mtud = MtuDiscoveryConfig::default();
    mtud.upper_bound(args.max_udp_payload);
    mtud.interval(Duration::from_secs(30));
    let mut b = QuicTransportConfig::builder()
        .mtu_discovery_config(Some(mtud))
        .datagram_send_buffer_size(args.send_buffer)
        .datagram_receive_buffer_size(Some(args.recv_buffer))
        .enable_segmentation_offload(!args.no_gso);
    if let Some(n) = args.ack_every {
        let mut af = iroh::endpoint::AckFrequencyConfig::default();
        af.ack_eliciting_threshold(n.into());
        af.max_ack_delay(Some(Duration::from_millis(1)));
        b = b.ack_frequency_config(Some(af));
    }
    match args.cc {
        Cc::Permissive => {
            b = b.congestion_controller_factory(Arc::new(PermissiveConfig::default()))
        }
        Cc::Default => {}
        Cc::Bbr3 => {
            b = b.congestion_controller_factory(Arc::new(
                noq_proto::congestion::Bbr3Config::default(),
            ))
        }
    }
    b.build()
}

static PROFILE_START: AtomicBool = AtomicBool::new(false);
static PROFILE_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_: libc::c_int) {
    PROFILE_START.store(true, Relaxed);
}

extern "C" fn on_usr2(_: libc::c_int) {
    PROFILE_STOP.store(true, Relaxed);
}

pub fn run(args: Args) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers)
        .thread_name("iroh-rt")
        .enable_all()
        .build()?;
    let stats = Arc::new(Stats::default());
    let own = block(&args.own_block)?;
    let peer_block = block(&args.peer_block)?;

    // Dropping the endpoint would close the connections.
    let (_endpoint, conns) = rt.block_on(connect(&args))?;
    // Wait for MTU discovery to reach the uplink's ceiling, so the unit's
    // route can carry it from the first measured packet.
    let want = usize::from(args.max_udp_payload) - 60;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mds = |c: &[Connection]| {
        c.iter()
            .map(|c| c.max_datagram_size().unwrap_or(0))
            .min()
            .unwrap_or(0)
    };
    while mds(&conns) < want && Instant::now() < deadline {
        // Probes only go out while something is being sent.
        for c in &conns {
            let _ = c.send_datagram(Bytes::from_static(&[0u8; 1]));
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let tun = Tun::open(&args.tun, !args.no_uso)?;
    let ready = serde_json::json!({
        "max_datagram_size": mds(&conns),
        "uso": tun.uso,
        "cc": format!("{:?}", args.cc),
        "conns": conns.len(),
        "paths": conns[0].paths().iter().map(|p| format!("{:?} selected={}", p.remote_addr(), p.is_selected())).collect::<Vec<_>>(),
    });
    File::create(&args.ready_file)?.write_all(format!("{ready}\n").as_bytes())?;

    let mut threads = Vec::new();
    {
        let (tun, conns, stats) = (tun.try_clone()?, conns.clone(), stats.clone());
        let icmp_src = args.icmp_src.octets();
        threads.push(
            std::thread::Builder::new()
                .name("tun-tx".into())
                .spawn(move || tx_loop(tun, conns, peer_block, icmp_src, stats))?,
        );
    }
    for conn in &conns {
        let (tun, conn, stats) = (tun.try_clone()?, conn.clone(), stats.clone());
        let handle = rt.handle().clone();
        let gro = !args.no_gro;
        let co = Coalescer::new(tun.uso && gro, !args.no_verify);
        threads.push(
            std::thread::Builder::new()
                .name("tun-rx".into())
                .spawn(move || rx_loop(handle, tun, conn, own, peer_block, co, gro, stats))?,
        );
    }

    if args.profile.is_some() {
        unsafe {
            libc::signal(libc::SIGUSR1, on_usr1 as *const () as libc::sighandler_t);
            libc::signal(libc::SIGUSR2, on_usr2 as *const () as libc::sighandler_t);
        }
    }
    let mut guard = None;
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        if let Some(path) = &args.stats_file {
            write_stats(path, &conns, &stats, started)?;
        }
        if PROFILE_START.swap(false, Relaxed) {
            guard = Some(
                pprof::ProfilerGuardBuilder::default()
                    .frequency(499)
                    .build()?,
            );
        }
        if PROFILE_STOP.swap(false, Relaxed)
            && let (Some(g), Some(path)) = (guard.take(), &args.profile)
        {
            write_profile(g, path)?;
        }
        if threads.iter().any(|t| t.is_finished()) {
            let why = conns[0].close_reason();
            bail!("a carriage thread stopped; connection: {why:?}");
        }
    }
}

async fn connect(args: &Args) -> Result<(Endpoint, Vec<Connection>)> {
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[args.seed; 32]))
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr(args.listen)?
        .transport_config(transport(args))
        .bind()
        .await?;
    let peer_id = SecretKey::from_bytes(&[args.peer_seed; 32]).public();
    let mut conns = Vec::new();
    if args.connect {
        let addr = EndpointAddr::new(peer_id).with_ip_addr(args.peer);
        let deadline = Instant::now() + Duration::from_secs(30);
        while conns.len() < args.conns {
            match ep.connect(addr.clone(), ALPN).await {
                Ok(c) => conns.push(c),
                Err(e) if Instant::now() < deadline => {
                    eprintln!("connect: {e}; retrying");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
        return Ok((ep, conns));
    }
    while conns.len() < args.conns {
        let incoming = ep.accept().await.context("endpoint closed")?;
        let conn = incoming.await?;
        if conn.remote_id() == peer_id {
            conns.push(conn);
        } else {
            conn.close(1u32.into(), b"not a peer");
        }
    }
    Ok((ep, conns))
}

/// Picks the connection for an inner IPv4 packet by its flow.
fn flow_index(pkt: &[u8], n: usize) -> usize {
    if n == 1 || pkt.len() < 20 {
        return 0;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |b: &[u8]| {
        for &x in b {
            h = (h ^ u64::from(x)).wrapping_mul(0x100_0000_01b3);
        }
    };
    mix(&pkt[9..10]);
    mix(&pkt[12..20]);
    if matches!(pkt[9], 6 | 17) && pkt.len() >= ihl + 4 {
        mix(&pkt[ihl..ihl + 4]);
    }
    (h % n as u64) as usize
}

fn tx_loop(
    tun: Tun,
    conns: Vec<Connection>,
    peer: (u32, u32),
    icmp_src: [u8; 4],
    stats: Arc<Stats>,
) -> Result<()> {
    tun.set_nonblocking(true)?;
    let mut buf = vec![0u8; 65536 + VNET_HDR_LEN];
    let mut arena = BytesMut::with_capacity(1 << 20);
    let mut segs: Vec<Bytes> = Vec::with_capacity(64);
    let mut batches: Vec<Vec<Bytes>> = (0..conns.len()).map(|_| Vec::with_capacity(1024)).collect();
    let mut icmp = vec![0u8; VNET_HDR_LEN];
    loop {
        tun::wait_readable(&tun.file, None)?;
        let max = conns
            .iter()
            .map(|c| c.max_datagram_size().unwrap_or(1200))
            .min()
            .unwrap_or(1200);
        let (mut reads, mut bytes, mut supers, mut queued) = (0u64, 0u64, 0u64, 0usize);
        loop {
            let n = match tun::read(&tun.file, &mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            };
            reads += 1;
            bytes += (n - VNET_HDR_LEN) as u64;
            let hdr = VnetHdr::decode(&buf[..VNET_HDR_LEN]);
            if hdr.gso_type != offload::GSO_NONE {
                supers += 1;
            }
            let pkt = &mut buf[VNET_HDR_LEN..n];
            if pkt.len() >= 20 && pkt[0] >> 4 == 4 && !in_block(&pkt[16..20], peer) {
                stats.policy_tx.fetch_add(1, Relaxed);
                continue;
            }
            let idx = flow_index(pkt, conns.len());
            match offload::segment(&hdr, pkt, max, &mut arena, &mut segs) {
                Ok(()) => {}
                Err(SegError::TooBig { mtu }) => {
                    stats.too_big.fetch_add(1, Relaxed);
                    icmp.truncate(VNET_HDR_LEN);
                    icmp.fill(0);
                    icmp.extend_from_slice(&offload::icmp_frag_needed(pkt, icmp_src, mtu as u16));
                    let _ = tun::write(&tun.file, &icmp);
                }
                Err(SegError::NotIpv4) => {
                    stats.not_ipv4.fetch_add(1, Relaxed);
                }
                Err(SegError::Malformed) => {
                    stats.malformed.fetch_add(1, Relaxed);
                }
            }
            queued += segs.len();
            batches[idx].append(&mut segs);
            if reads >= 64 || queued >= 512 {
                break;
            }
        }
        stats.tun_reads.fetch_add(reads, Relaxed);
        stats.tun_read_bytes.fetch_add(bytes, Relaxed);
        stats.super_reads.fetch_add(supers, Relaxed);
        for (conn, batch) in conns.iter().zip(&mut batches) {
            if batch.is_empty() {
                continue;
            }
            let total: usize = batch.iter().map(Bytes::len).sum();
            stats.send_calls.fetch_add(1, Relaxed);
            match conn.send_many_datagrams(batch) {
                Ok(n) => {
                    stats.dgrams_queued.fetch_add(n as u64, Relaxed);
                    stats.dgram_bytes_queued.fetch_add(total as u64, Relaxed);
                }
                Err(SendDatagramError::TooLarge) => {
                    // The path shrank between max_datagram_size and here.
                    for d in batch.iter() {
                        if conn.send_datagram(d.clone()).is_err() {
                            stats.send_errors.fetch_add(1, Relaxed);
                        }
                    }
                }
                Err(SendDatagramError::ConnectionLost(e)) => bail!("connection lost: {e}"),
                Err(_) => {
                    stats.send_errors.fetch_add(batch.len() as u64, Relaxed);
                }
            }
            batch.clear();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rx_loop(
    handle: tokio::runtime::Handle,
    tun: Tun,
    conn: Connection,
    own: (u32, u32),
    peer: (u32, u32),
    mut co: Coalescer,
    gro: bool,
    stats: Arc<Stats>,
) -> Result<()> {
    let mut bufs = vec![Bytes::new(); 256];
    let mut frame = vec![0u8; 65536 + VNET_HDR_LEN];
    loop {
        let n = handle.block_on(conn.read_many_datagrams(&mut bufs))?;
        let mut bytes = 0u64;
        for b in &mut bufs[..n] {
            bytes += b.len() as u64;
            let p = std::mem::take(b);
            if p.len() < 20
                || p[0] >> 4 != 4
                || !in_block(&p[12..16], peer)
                || !in_block(&p[16..20], own)
            {
                stats.policy_rx.fetch_add(1, Relaxed);
                continue;
            }
            if gro {
                co.push(&p);
            } else {
                frame[..VNET_HDR_LEN].fill(0);
                frame[VNET_HDR_LEN..VNET_HDR_LEN + p.len()].copy_from_slice(&p);
                if tun::write(&tun.file, &frame[..VNET_HDR_LEN + p.len()]).is_err() {
                    stats.tun_write_errors.fetch_add(1, Relaxed);
                }
                co.stats.writes += 1;
            }
        }
        if gro {
            let mut errs = 0;
            co.flush(|f| {
                if tun::write(&tun.file, f).is_err() {
                    errs += 1;
                }
            });
            stats.tun_write_errors.fetch_add(errs, Relaxed);
        }
        stats.dgrams_rx.fetch_add(n as u64, Relaxed);
        stats.dgram_bytes_rx.fetch_add(bytes, Relaxed);
        stats.recv_calls.fetch_add(1, Relaxed);
        let c = std::mem::take(&mut co.stats);
        stats.tun_writes.fetch_add(c.writes, Relaxed);
        stats.merged.fetch_add(c.merged, Relaxed);
        stats.bad_csum.fetch_add(c.bad_csum, Relaxed);
    }
}

fn write_stats(path: &PathBuf, conns: &[Connection], s: &Stats, started: Instant) -> Result<()> {
    let all: Vec<_> = conns.iter().map(Connection::stats).collect();
    let sum = |f: fn(&iroh::endpoint::ConnectionStats) -> u64| all.iter().map(f).sum::<u64>();
    let paths: Vec<_> = conns
        .iter()
        .flat_map(|c| {
            c.paths()
                .iter()
                .map(|p| (p.remote_addr().clone(), p.is_selected(), p.stats()))
                .collect::<Vec<_>>()
        })
        .map(|(remote, selected, ps)| {
            serde_json::json!({
                "remote": format!("{remote:?}"),
                "selected": selected,
                "rtt_us": ps.rtt.as_micros() as u64,
                "cwnd": ps.cwnd,
                "mtu": ps.current_mtu,
                "congestion_events": ps.congestion_events,
                "lost_packets": ps.lost_packets,
                "sent_packets": ps.sent_packets,
            })
        })
        .collect();
    let threads = cpu::threads(std::process::id());
    let v = serde_json::json!({
        "t": started.elapsed().as_secs_f64(),
        "max_datagram_size": conns[0].max_datagram_size(),
        "tun_reads": s.tun_reads.load(Relaxed),
        "tun_read_bytes": s.tun_read_bytes.load(Relaxed),
        "super_reads": s.super_reads.load(Relaxed),
        "dgrams_queued": s.dgrams_queued.load(Relaxed),
        "dgram_bytes_queued": s.dgram_bytes_queued.load(Relaxed),
        "send_calls": s.send_calls.load(Relaxed),
        "too_big": s.too_big.load(Relaxed),
        "not_ipv4": s.not_ipv4.load(Relaxed),
        "malformed": s.malformed.load(Relaxed),
        "policy_tx": s.policy_tx.load(Relaxed),
        "send_errors": s.send_errors.load(Relaxed),
        "dgrams_rx": s.dgrams_rx.load(Relaxed),
        "dgram_bytes_rx": s.dgram_bytes_rx.load(Relaxed),
        "recv_calls": s.recv_calls.load(Relaxed),
        "tun_writes": s.tun_writes.load(Relaxed),
        "merged": s.merged.load(Relaxed),
        "bad_csum": s.bad_csum.load(Relaxed),
        "policy_rx": s.policy_rx.load(Relaxed),
        "tun_write_errors": s.tun_write_errors.load(Relaxed),
        "quic_udp_tx_datagrams": sum(|c| c.udp_tx.datagrams),
        "quic_udp_rx_datagrams": sum(|c| c.udp_rx.datagrams),
        "quic_sent_packets": sum(|c| c.sent_packets),
        "quic_lost_packets": sum(|c| c.lost_packets),
        "quic_datagram_frames_tx": sum(|c| c.frame_tx.datagram),
        "quic_datagram_frames_rx": sum(|c| c.frame_rx.datagram),
        "quic_acks_tx": sum(|c| c.frame_tx.acks + c.frame_tx.path_acks),
        "quic_acks_rx": sum(|c| c.frame_rx.acks + c.frame_rx.path_acks),
        "paths": paths,
        "threads": threads,
    });
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{v}\n"))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn write_profile(guard: pprof::ProfilerGuard<'_>, path: &PathBuf) -> Result<()> {
    use std::collections::HashMap;
    let report = guard.report().build()?;
    report.flamegraph(File::create(path)?)?;
    let mut leaf: HashMap<String, isize> = HashMap::new();
    let mut incl: HashMap<String, isize> = HashMap::new();
    let mut by_thread: HashMap<String, isize> = HashMap::new();
    let mut total = 0isize;
    for (frames, &count) in &report.data {
        total += count;
        *by_thread.entry(frames.thread_name.clone()).or_default() += count;
        let names: Vec<String> = frames
            .frames
            .iter()
            .flat_map(|f| f.iter().map(|s| s.name()))
            .collect();
        if let Some(first) = names.first() {
            *leaf.entry(first.clone()).or_default() += count;
        }
        let mut seen = std::collections::HashSet::new();
        for n in names {
            if seen.insert(n.clone()) {
                *incl.entry(n).or_default() += count;
            }
        }
    }
    let mut out = format!("samples {total}\n\n== by thread\n");
    let mut t: Vec<_> = by_thread.into_iter().collect();
    t.sort_by_key(|(_, c)| -c);
    for (n, c) in t {
        out += &format!("{:6.2}%  {n}\n", 100.0 * c as f64 / total as f64);
    }
    for (title, map) in [("self", leaf), ("inclusive", incl)] {
        out += &format!("\n== {title}\n");
        let mut v: Vec<_> = map.into_iter().collect();
        v.sort_by_key(|(_, c)| -c);
        for (n, c) in v.into_iter().take(60) {
            out += &format!("{:6.2}%  {n}\n", 100.0 * c as f64 / total as f64);
        }
    }
    std::fs::write(path.with_extension("txt"), out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(proto: u8, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    #[test]
    fn blocks_parse_and_match() {
        let b = block("10.77.1.0/24").unwrap();
        assert!(in_block(&[10, 77, 1, 9], b));
        assert!(!in_block(&[10, 77, 2, 9], b));
        // Host bits in the address are ignored.
        assert_eq!(block("10.77.1.7/24").unwrap(), b);
        assert!(in_block(&[192, 0, 2, 1], block("0.0.0.0/0").unwrap()));
        assert!(block("10.77.1.0").is_err());
        assert!(block("10.77.1.0/x").is_err());
    }

    #[test]
    fn a_flow_always_takes_the_same_connection() {
        let p = packet(6, [10, 77, 1, 2], [10, 77, 2, 2], 40000, 5201);
        let i = flow_index(&p, 4);
        for _ in 0..10 {
            assert_eq!(flow_index(&p, 4), i);
        }
        // Payload and IP fields outside the flow key do not move it.
        let mut q = p.clone();
        q[2] = 0x05;
        q[30] = 0xff;
        assert_eq!(flow_index(&q, 4), i);
        assert_eq!(flow_index(&p, 1), 0);
        assert_eq!(flow_index(&p[..10], 4), 0);
    }

    #[test]
    fn flows_spread_over_connections() {
        let mut counts = [0usize; 4];
        for port in 0..4000u16 {
            let p = packet(6, [10, 77, 1, 2], [10, 77, 2, 2], 30000 + port, 5201);
            counts[flow_index(&p, 4)] += 1;
        }
        assert!(
            counts.iter().all(|&c| (800..1200).contains(&c)),
            "{counts:?}"
        );
        // Ports count only for TCP and UDP.
        let a = packet(1, [10, 77, 1, 2], [10, 77, 2, 2], 1, 2);
        let b = packet(1, [10, 77, 1, 2], [10, 77, 2, 2], 3, 4);
        assert_eq!(flow_index(&a, 4), flow_index(&b, 4));
    }
}
