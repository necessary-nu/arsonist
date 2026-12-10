//! Bulk TCP and fixed-rate UDP between two units, standing in for iperf3
//! (not installed on the benchmark host). The receiver counts what
//! arrives; the sender takes two marks over a control connection and
//! reports the goodput between them, with CPU and counters for the same
//! window.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::cpu;

#[derive(clap::Args, Debug)]
pub struct ServerArgs {
    #[arg(long)]
    pub bind: SocketAddr,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Tcp,
    Udp,
}

#[derive(clap::Args, Debug)]
pub struct ClientArgs {
    #[arg(long)]
    pub to: SocketAddr,
    #[arg(long, value_enum)]
    pub mode: Mode,
    #[arg(long, default_value_t = 1)]
    pub streams: usize,
    /// Seconds measured, after `omit`.
    #[arg(long, default_value_t = 10.0)]
    pub duration: f64,
    /// Seconds of warm-up (slow start) left out.
    #[arg(long, default_value_t = 2.0)]
    pub omit: f64,
    /// The sending TCP's congestion control.
    #[arg(long, default_value = "cubic")]
    pub cc: String,
    /// UDP payload bits per second.
    #[arg(long, default_value_t = 1_000_000_000)]
    pub rate: u64,
    /// UDP payload bytes per datagram.
    #[arg(long, default_value_t = 1372)]
    pub size: usize,
    /// NAME=PID of processes whose CPU time to report (with their threads).
    #[arg(long)]
    pub cpu: Vec<String>,
    /// NAME=PID of processes whose network namespace's TCP/UDP counters
    /// to report.
    #[arg(long)]
    pub netns: Vec<String>,
    /// NAME=PATH of carriage stats files to report the change in.
    #[arg(long)]
    pub stats: Vec<String>,
    /// A proc mount of the host's PID namespace, for kernel threads.
    #[arg(long)]
    pub host_proc: Option<String>,
    /// KEY=VALUE copied into the result.
    #[arg(long)]
    pub label: Vec<String>,
}

#[derive(Default)]
struct Counters {
    tcp_bytes: AtomicU64,
    udp_pkts: AtomicU64,
    udp_bytes: AtomicU64,
}

pub fn server(args: ServerArgs) -> Result<()> {
    let c = Arc::new(Counters::default());
    let start = Instant::now();
    let udp = UdpSocket::bind(args.bind)?;
    set_buf(&udp, libc::SO_RCVBUF, 16 << 20);
    {
        let c = c.clone();
        std::thread::Builder::new()
            .name("udp-rx".into())
            .spawn(move || udp_rx(udp, c))?;
    }
    let listener = TcpListener::bind(args.bind)?;
    eprintln!("listening on {}", args.bind);
    for s in listener.incoming() {
        let mut s = s?;
        let c = c.clone();
        std::thread::spawn(move || -> Result<()> {
            let mut kind = [0u8; 1];
            s.read_exact(&mut kind)?;
            if kind[0] == b'D' {
                let mut buf = vec![0u8; 1 << 18];
                loop {
                    let n = s.read(&mut buf)?;
                    if n == 0 {
                        return Ok(());
                    }
                    c.tcp_bytes.fetch_add(n as u64, Relaxed);
                }
            }
            let mut r = BufReader::new(s.try_clone()?);
            let mut line = String::new();
            while r.read_line(&mut line)? > 0 {
                let reply = format!(
                    "{} {} {} {}\n",
                    c.tcp_bytes.load(Relaxed),
                    c.udp_pkts.load(Relaxed),
                    c.udp_bytes.load(Relaxed),
                    start.elapsed().as_nanos()
                );
                s.write_all(reply.as_bytes())?;
                line.clear();
            }
            Ok(())
        });
    }
    Ok(())
}

fn set_buf(sock: &impl AsRawFd, opt: libc::c_int, size: libc::c_int) {
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
}

fn udp_rx(sock: UdpSocket, c: Arc<Counters>) -> Result<()> {
    const N: usize = 64;
    const SZ: usize = 9216;
    let mut bufs = vec![[0u8; SZ]; N];
    let mut iov: Vec<libc::iovec> = bufs
        .iter_mut()
        .map(|b| libc::iovec {
            iov_base: b.as_mut_ptr().cast(),
            iov_len: SZ,
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = iov
        .iter_mut()
        .map(|v| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_iov = v;
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    loop {
        let n = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                msgs.as_mut_ptr(),
                N as u32,
                libc::MSG_WAITFORONE,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        let bytes: u64 = msgs[..n as usize]
            .iter()
            .map(|m| u64::from(m.msg_len))
            .sum();
        c.udp_pkts.fetch_add(n as u64, Relaxed);
        c.udp_bytes.fetch_add(bytes, Relaxed);
    }
}

fn kv(v: &[String]) -> Result<Vec<(String, String)>> {
    v.iter()
        .map(|s| {
            s.split_once('=')
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .context("expected NAME=VALUE")
        })
        .collect()
}

struct Snapshot {
    at: Instant,
    server: [u128; 4],
    sent_bytes: u64,
    sent_pkts: u64,
    own: u64,
    procs: BTreeMap<String, (u64, BTreeMap<String, u64>)>,
    kernel: BTreeMap<u32, (&'static str, u64)>,
    snmp: BTreeMap<String, BTreeMap<String, i64>>,
    netdev: BTreeMap<String, BTreeMap<String, i64>>,
    softnet_dropped: i64,
    stats: BTreeMap<String, Value>,
    retrans: u64,
    system: Vec<u64>,
}

struct Ctx {
    procs: Vec<(String, u32)>,
    netns: Vec<(String, u32)>,
    stats: Vec<(String, String)>,
    host_proc: Option<String>,
}

fn system_cpu() -> Vec<u64> {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| {
            s.lines().next().map(|l| {
                l.split_whitespace()
                    .skip(1)
                    .filter_map(|x| x.parse().ok())
                    .collect()
            })
        })
        .unwrap_or_default()
}

fn tcp_retrans(streams: &[TcpStream]) -> u64 {
    streams
        .iter()
        .map(|s| {
            let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::tcp_info>() as u32;
            unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    (&mut info as *mut libc::tcp_info).cast(),
                    &mut len,
                )
            };
            u64::from(info.tcpi_total_retrans)
        })
        .sum()
}

fn tcp_info_json(s: &TcpStream) -> Value {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as u32;
    unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    json!({
        "rtt_us": info.tcpi_rtt,
        "snd_cwnd": info.tcpi_snd_cwnd,
        "snd_mss": info.tcpi_snd_mss,
        "total_retrans": info.tcpi_total_retrans,
    })
}

fn snapshot(
    ctl: &mut TcpStream,
    ctl_r: &mut BufReader<TcpStream>,
    ctx: &Ctx,
    sent: &Counters,
    streams: &[TcpStream],
) -> Result<Snapshot> {
    ctl.write_all(b"MARK\n")?;
    let mut line = String::new();
    ctl_r.read_line(&mut line)?;
    let at = Instant::now();
    let v: Vec<u128> = line
        .split_whitespace()
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() != 4 {
        bail!("bad reply from server: {line:?}");
    }
    let mut procs = BTreeMap::new();
    for (name, pid) in &ctx.procs {
        procs.insert(
            name.clone(),
            (cpu::process("/proc", *pid).unwrap_or(0), cpu::threads(*pid)),
        );
    }
    let mut snmp = BTreeMap::new();
    let mut netdev = BTreeMap::new();
    for (name, pid) in &ctx.netns {
        snmp.insert(name.clone(), cpu::snmp("/proc", *pid));
        netdev.insert(name.clone(), cpu::netdev("/proc", *pid));
    }
    netdev.insert("unit-a".into(), cpu::netdev("/proc", std::process::id()));
    snmp.insert("unit-a".into(), cpu::snmp("/proc", std::process::id()));
    let mut stats = BTreeMap::new();
    for (name, path) in &ctx.stats {
        if let Ok(s) = std::fs::read_to_string(path)
            && let Ok(v) = serde_json::from_str::<Value>(&s)
        {
            stats.insert(name.clone(), v);
        }
    }
    Ok(Snapshot {
        at,
        server: [v[0], v[1], v[2], v[3]],
        sent_bytes: sent.tcp_bytes.load(Relaxed) + sent.udp_bytes.load(Relaxed),
        sent_pkts: sent.udp_pkts.load(Relaxed),
        own: cpu::process("/proc", std::process::id()).unwrap_or(0),
        procs,
        kernel: ctx
            .host_proc
            .as_deref()
            .map(cpu::kernel_threads)
            .unwrap_or_default(),
        snmp,
        netdev,
        softnet_dropped: cpu::softnet_dropped(),
        stats,
        retrans: tcp_retrans(streams),
        system: system_cpu(),
    })
}

fn diff_json(a: &Value, b: &Value) -> Value {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(x), Some(y)) => json!(y - x),
            _ => json!(y.as_f64().unwrap_or(0.0) - x.as_f64().unwrap_or(0.0)),
        },
        (Value::Object(x), Value::Object(y)) => {
            let mut out = serde_json::Map::new();
            for (k, vb) in y {
                match x.get(k) {
                    Some(va) => {
                        out.insert(k.clone(), diff_json(va, vb));
                    }
                    None => {
                        out.insert(k.clone(), vb.clone());
                    }
                }
            }
            Value::Object(out)
        }
        _ => b.clone(),
    }
}

fn report(a: &Snapshot, b: &Snapshot, args: &ClientArgs, streams: &[TcpStream]) -> Value {
    let secs = (b.server[3] - a.server[3]) as f64 / 1e9;
    let local_secs = (b.at - a.at).as_secs_f64();
    let mut procs = serde_json::Map::new();
    for (name, (t1, th1)) in &b.procs {
        let (t0, th0) = a.procs.get(name).cloned().unwrap_or_default();
        let threads: BTreeMap<_, _> = th1
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    (v - th0.get(k).copied().unwrap_or(0)) as f64 / cpu::HZ / local_secs,
                )
            })
            .collect();
        procs.insert(
            name.clone(),
            json!({ "cores": (t1 - t0) as f64 / cpu::HZ / local_secs, "threads": threads }),
        );
    }
    procs.insert(
        "load-client".into(),
        json!({ "cores": (b.own - a.own) as f64 / cpu::HZ / local_secs }),
    );
    let kernel: BTreeMap<_, _> = cpu::kernel_delta(&a.kernel, &b.kernel)
        .into_iter()
        .map(|(k, v)| (k, v as f64 / cpu::HZ / local_secs))
        .collect();
    let mut snmp = serde_json::Map::new();
    for (name, m1) in &b.snmp {
        let m0 = a.snmp.get(name).cloned().unwrap_or_default();
        let d: BTreeMap<_, _> = m1
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "TcpRetransSegs"
                        | "TcpInSegs"
                        | "TcpOutSegs"
                        | "UdpInDatagrams"
                        | "UdpOutDatagrams"
                        | "UdpInErrors"
                        | "UdpRcvbufErrors"
                        | "UdpSndbufErrors"
                        | "UdpNoPorts"
                )
            })
            .map(|(k, v)| (k.clone(), v - m0.get(k).copied().unwrap_or(0)))
            .collect();
        snmp.insert(name.clone(), json!(d));
    }
    let mut netdev = serde_json::Map::new();
    for (name, m1) in &b.netdev {
        let m0 = a.netdev.get(name).cloned().unwrap_or_default();
        let d: BTreeMap<_, _> = m1
            .iter()
            .map(|(k, v)| (k.clone(), v - m0.get(k).copied().unwrap_or(0)))
            .filter(|(_, v)| *v != 0)
            .collect();
        netdev.insert(name.clone(), json!(d));
    }
    let mut stats = serde_json::Map::new();
    for (name, v1) in &b.stats {
        if let Some(v0) = a.stats.get(name) {
            let mut d = diff_json(v0, v1);
            if let (Some(o), Some(p)) = (d.as_object_mut(), v1.get("paths")) {
                o.insert("paths".into(), p.clone());
                o.insert("max_datagram_size".into(), v1["max_datagram_size"].clone());
            }
            stats.insert(name.clone(), d);
        }
    }
    let sys: Vec<u64> = b.system.iter().zip(&a.system).map(|(y, x)| y - x).collect();
    let sys_total: u64 = sys.iter().sum();
    let sys_busy = sys_total
        .saturating_sub(sys.get(3).copied().unwrap_or(0) + sys.get(4).copied().unwrap_or(0));
    let labels: BTreeMap<_, _> = kv(&args.label).unwrap_or_default().into_iter().collect();
    let mut out = json!({
        "labels": labels,
        "mode": format!("{:?}", args.mode).to_lowercase(),
        "streams": args.streams,
        "cc": args.cc,
        "secs": secs,
        "cpu": procs,
        "kernel_threads": kernel,
        "system_busy_cores": sys_busy as f64 / cpu::HZ / local_secs,
        "loadavg": std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
        "cpu_pressure_avg10": cpu::cpu_pressure(),
        "snmp": snmp,
        "netdev": netdev,
        "softnet_dropped": b.softnet_dropped - a.softnet_dropped,
        "carriage": stats,
    });
    match args.mode {
        Mode::Tcp => {
            let bytes = (b.server[0] - a.server[0]) as f64;
            out["goodput_bps"] = json!(bytes * 8.0 / secs);
            out["sent_bps"] = json!((b.sent_bytes - a.sent_bytes) as f64 * 8.0 / local_secs);
            out["retrans"] = json!(b.retrans - a.retrans);
            out["tcp_info"] = json!(streams.iter().map(tcp_info_json).collect::<Vec<_>>());
        }
        Mode::Udp => {
            let rx = (b.server[1] - a.server[1]) as f64;
            let tx = (b.sent_pkts - a.sent_pkts) as f64;
            out["udp_sent_pkts"] = json!(tx);
            out["udp_recv_pkts"] = json!(rx);
            out["udp_loss_pct"] = json!(if tx > 0.0 {
                (1.0 - rx / tx).max(0.0) * 100.0
            } else {
                0.0
            });
            out["udp_offered_bps"] = json!(tx * args.size as f64 * 8.0 / local_secs);
            out["goodput_bps"] = json!((b.server[2] - a.server[2]) as f64 * 8.0 / secs);
        }
    }
    out
}

pub fn client(args: ClientArgs) -> Result<()> {
    let ctx = Ctx {
        procs: kv(&args.cpu)?
            .into_iter()
            .map(|(n, p)| Ok((n, p.parse()?)))
            .collect::<Result<_>>()?,
        netns: kv(&args.netns)?
            .into_iter()
            .map(|(n, p)| Ok((n, p.parse()?)))
            .collect::<Result<_>>()?,
        stats: kv(&args.stats)?,
        host_proc: args.host_proc.clone(),
    };
    let mut ctl = TcpStream::connect_timeout(&args.to, Duration::from_secs(5))
        .context("control connection")?;
    ctl.write_all(b"C")?;
    // The control connection shares the path under test; when that path
    // starves it, fail the measurement rather than wait forever.
    ctl.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut ctl_r = BufReader::new(ctl.try_clone()?);
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(Counters::default());
    let mut streams = Vec::new();
    let mut threads = Vec::new();
    match args.mode {
        Mode::Tcp => {
            for _ in 0..args.streams {
                let s = connect_tcp(args.to, &args.cc)?;
                streams.push(s.try_clone()?);
                let (stop, sent) = (stop.clone(), sent.clone());
                threads.push(std::thread::spawn(move || tcp_tx(s, stop, sent)));
            }
        }
        Mode::Udp => {
            let s = UdpSocket::bind("0.0.0.0:0")?;
            s.connect(args.to)?;
            set_buf(&s, libc::SO_SNDBUF, 4 << 20);
            let (stop, sent, rate, size) = (stop.clone(), sent.clone(), args.rate, args.size);
            threads.push(std::thread::spawn(move || {
                udp_tx(s, rate, size, stop, sent)
            }));
        }
    }
    std::thread::sleep(Duration::from_secs_f64(args.omit));
    let a = snapshot(&mut ctl, &mut ctl_r, &ctx, &sent, &streams)?;
    std::thread::sleep(Duration::from_secs_f64(args.duration));
    let b = snapshot(&mut ctl, &mut ctl_r, &ctx, &sent, &streams)?;
    let out = report(&a, &b, &args, &streams);
    stop.store(true, Relaxed);
    for s in &streams {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
    for t in threads {
        let _ = t.join();
    }
    println!("{out}");
    Ok(())
}

fn connect_tcp(to: SocketAddr, cc: &str) -> Result<TcpStream> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        bail!(std::io::Error::last_os_error());
    }
    let s = unsafe { <TcpStream as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            cc.as_ptr().cast(),
            cc.len() as u32,
        )
    };
    if r < 0 {
        bail!("TCP_CONGESTION {cc}: {}", std::io::Error::last_os_error());
    }
    let SocketAddr::V4(v4) = to else {
        bail!("IPv4 only")
    };
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    sa.sin_port = v4.port().to_be();
    sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
    let r = unsafe {
        libc::connect(
            fd,
            (&sa as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as u32,
        )
    };
    if r < 0 {
        bail!("connect: {}", std::io::Error::last_os_error());
    }
    let mut s = s;
    s.write_all(b"D")?;
    Ok(s)
}

fn tcp_tx(mut s: TcpStream, stop: Arc<AtomicBool>, sent: Arc<Counters>) {
    let buf = vec![0x5au8; 1 << 17];
    while !stop.load(Relaxed) {
        match s.write(&buf) {
            Ok(n) => {
                sent.tcp_bytes.fetch_add(n as u64, Relaxed);
            }
            Err(_) => return,
        }
    }
}

fn udp_tx(s: UdpSocket, rate: u64, size: usize, stop: Arc<AtomicBool>, sent: Arc<Counters>) {
    const BATCH: usize = 64;
    let pps = rate as f64 / (size as f64 * 8.0);
    let mut bufs = vec![vec![0u8; size]; BATCH];
    let mut seq: u64 = 0;
    let start = Instant::now();
    while !stop.load(Relaxed) {
        let due = (start.elapsed().as_secs_f64() * pps) as u64;
        if due <= seq {
            std::thread::sleep(Duration::from_micros(100));
            continue;
        }
        let k = ((due - seq) as usize).min(BATCH);
        let mut iov: Vec<libc::iovec> = bufs[..k]
            .iter_mut()
            .enumerate()
            .map(|(i, b)| {
                b[..8].copy_from_slice(&(seq + i as u64).to_be_bytes());
                libc::iovec {
                    iov_base: b.as_mut_ptr().cast(),
                    iov_len: size,
                }
            })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = iov
            .iter_mut()
            .map(|v| {
                let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                m.msg_hdr.msg_iov = v;
                m.msg_hdr.msg_iovlen = 1;
                m
            })
            .collect();
        let n = unsafe { libc::sendmmsg(s.as_raw_fd(), msgs.as_mut_ptr(), k as u32, 0) };
        if n > 0 {
            sent.udp_pkts.fetch_add(n as u64, Relaxed);
            sent.udp_bytes.fetch_add(n as u64 * size as u64, Relaxed);
            seq += n as u64;
        } else {
            // A full socket buffer: the datagrams were never offered.
            seq += k as u64;
            std::thread::sleep(Duration::from_micros(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_subtracts_numbers_and_recurses() {
        let a = json!({"n": 10, "f": 1.5, "o": {"x": 1, "y": 5}, "s": "old", "gone": 3});
        let b = json!({"n": 25, "f": 2.0, "o": {"x": 4, "y": 5, "z": 9}, "s": "new"});
        let d = diff_json(&a, &b);
        assert_eq!(d["n"], json!(15));
        assert_eq!(d["f"], json!(0.5));
        assert_eq!(d["o"], json!({"x": 3, "y": 0, "z": 9}));
        assert_eq!(d["s"], json!("new"));
        assert!(d.get("gone").is_none());
    }

    #[test]
    fn diff_of_counters_that_go_down_is_negative() {
        assert_eq!(diff_json(&json!(7), &json!(3)), json!(-4));
    }

    #[test]
    fn name_value_pairs_split_at_the_first_equals() {
        let v = vec!["carriage-a=123".to_string(), "label=a=b".to_string()];
        assert_eq!(
            kv(&v).unwrap(),
            vec![
                ("carriage-a".into(), "123".into()),
                ("label".into(), "a=b".into())
            ]
        );
        assert!(kv(&["novalue".to_string()]).is_err());
    }
}
