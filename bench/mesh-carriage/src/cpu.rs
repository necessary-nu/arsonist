//! CPU time and network counters from /proc. CPU time is in clock ticks
//! (USER_HZ, 100 per second).

use std::collections::BTreeMap;

pub const HZ: f64 = 100.0;

/// comm and utime + stime from the text of a `stat` file. comm may itself
/// hold spaces and parentheses, so fields count from the last `)`.
fn parse_stat(s: &str) -> Option<(String, u64)> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s[open + 1..close].to_string();
    let f: Vec<&str> = s.get(close + 2..)?.split_whitespace().collect();
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    Some((comm, utime + stime))
}

/// A whole process: all its threads, live and exited.
pub fn process(proc_root: &str, pid: u32) -> Option<u64> {
    parse_stat(&std::fs::read_to_string(format!("{proc_root}/{pid}/stat")).ok()?).map(|(_, t)| t)
}

/// Per thread name, summed over threads that share it.
pub fn threads(pid: u32) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for e in dir.flatten() {
            let p = format!("/proc/{pid}/task/{}/stat", e.file_name().to_string_lossy());
            if let Some((comm, t)) = std::fs::read_to_string(&p)
                .ok()
                .and_then(|s| parse_stat(&s))
            {
                *out.entry(comm).or_default() += t;
            }
        }
    }
    out
}

/// The kernel threads that do network work outside any process: kworkers
/// (kernel WireGuard encrypts and decrypts on them) and ksoftirqd.
fn kernel_class(comm: &str) -> Option<&'static str> {
    if comm.starts_with("kworker") {
        Some("kworker")
    } else if comm.starts_with("ksoftirqd") {
        Some("ksoftirqd")
    } else {
        None
    }
}

/// Those threads' CPU time by PID, since kworkers come and go.
pub fn kernel_threads(proc_root: &str) -> BTreeMap<u32, (&'static str, u64)> {
    let mut out = BTreeMap::new();
    if let Ok(dir) = std::fs::read_dir(proc_root) {
        for e in dir.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Some((comm, t)) = std::fs::read_to_string(format!("{proc_root}/{pid}/stat"))
                .ok()
                .and_then(|s| parse_stat(&s))
                && let Some(class) = kernel_class(&comm)
            {
                out.insert(pid, (class, t));
            }
        }
    }
    out
}

/// CPU ticks each class of kernel thread used between two snapshots. A
/// thread that appeared in between counts in full; one that exited is lost.
pub fn kernel_delta(
    a: &BTreeMap<u32, (&'static str, u64)>,
    b: &BTreeMap<u32, (&'static str, u64)>,
) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (pid, (class, t1)) in b {
        let t0 = a.get(pid).map_or(0, |(_, t)| *t);
        *out.entry(class.to_string()).or_default() += t1.saturating_sub(t0);
    }
    out
}

/// The Tcp and Udp fields of an snmp file, which alternates a line of
/// names with a line of values per protocol.
fn parse_snmp(s: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let lines: Vec<&str> = s.lines().collect();
    for pair in lines.chunks(2) {
        let [names, values] = pair else { continue };
        let (Some((proto, names)), Some((_, values))) =
            (names.split_once(':'), values.split_once(':'))
        else {
            continue;
        };
        if proto != "Tcp" && proto != "Udp" {
            continue;
        }
        for (n, v) in names.split_whitespace().zip(values.split_whitespace()) {
            if let Ok(v) = v.parse() {
                out.insert(format!("{proto}{n}"), v);
            }
        }
    }
    out
}

/// TCP and UDP counters of the network namespace `pid` is in.
pub fn snmp(proc_root: &str, pid: u32) -> BTreeMap<String, i64> {
    parse_snmp(&std::fs::read_to_string(format!("{proc_root}/{pid}/net/snmp")).unwrap_or_default())
}

/// rx and tx packets and drops per interface (not lo), from a net/dev file.
fn parse_netdev(s: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for line in s.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name == "lo" {
            continue;
        }
        let v: Vec<i64> = rest
            .split_whitespace()
            .filter_map(|x| x.parse().ok())
            .collect();
        if v.len() < 12 {
            continue;
        }
        out.insert(format!("{name}.rx_packets"), v[1]);
        out.insert(format!("{name}.rx_drop"), v[3]);
        out.insert(format!("{name}.tx_packets"), v[9]);
        out.insert(format!("{name}.tx_drop"), v[11]);
    }
    out
}

/// Interface counters of the network namespace `pid` is in.
pub fn netdev(proc_root: &str, pid: u32) -> BTreeMap<String, i64> {
    parse_netdev(&std::fs::read_to_string(format!("{proc_root}/{pid}/net/dev")).unwrap_or_default())
}

/// The second, hexadecimal, column of softnet_stat summed over CPUs.
fn parse_softnet(s: &str) -> i64 {
    s.lines()
        .filter_map(|l| {
            l.split_whitespace()
                .nth(1)
                .and_then(|x| i64::from_str_radix(x, 16).ok())
        })
        .sum()
}

/// Packets dropped because a CPU's input backlog was full, all CPUs.
pub fn softnet_dropped() -> i64 {
    parse_softnet(&std::fs::read_to_string("/proc/net/softnet_stat").unwrap_or_default())
}

/// `some avg10` from a pressure file.
fn parse_pressure(s: &str) -> f64 {
    s.lines()
        .next()
        .and_then(|l| l.split_whitespace().find_map(|f| f.strip_prefix("avg10=")))
        .and_then(|v| v.parse().ok())
        .unwrap_or(f64::NAN)
}

/// The share of the last ten seconds in which some runnable task waited
/// for a CPU, in percent.
pub fn cpu_pressure() -> f64 {
    parse_pressure(&std::fs::read_to_string("/proc/pressure/cpu").unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_counts_fields_from_the_last_parenthesis() {
        let line = "4321 (tokio (rt) worker) S 1 4321 4321 0 -1 4194560 2416 0 0 0 \
                    137 42 0 0 20 0 9 0 8812 0 0";
        assert_eq!(
            parse_stat(line),
            Some(("tokio (rt) worker".to_string(), 179))
        );
        assert_eq!(parse_stat("4321 (short) S 1"), None);
        assert_eq!(parse_stat(""), None);
    }

    #[test]
    fn kernel_threads_are_classed_by_name() {
        assert_eq!(kernel_class("kworker/3:1-wg-crypt-wg0"), Some("kworker"));
        assert_eq!(kernel_class("kworker/u64:2"), Some("kworker"));
        assert_eq!(kernel_class("ksoftirqd/7"), Some("ksoftirqd"));
        assert_eq!(kernel_class("rcu_preempt"), None);
        assert_eq!(kernel_class("mesh-carriage"), None);
    }

    #[test]
    fn kernel_delta_handles_threads_that_come_and_go() {
        let a = BTreeMap::from([
            (10, ("kworker", 100)),
            (11, ("kworker", 50)),
            (12, ("ksoftirqd", 7)),
        ]);
        // 11 exited, 13 appeared, 12's counter went backwards (a reused PID).
        let b = BTreeMap::from([
            (10, ("kworker", 130)),
            (12, ("ksoftirqd", 5)),
            (13, ("kworker", 20)),
        ]);
        let d = kernel_delta(&a, &b);
        assert_eq!(d.get("kworker"), Some(&50));
        assert_eq!(d.get("ksoftirqd"), Some(&0));
    }

    #[test]
    fn snmp_keeps_tcp_and_udp_only() {
        let s = "Ip: Forwarding DefaultTTL\n\
                 Ip: 1 64\n\
                 Tcp: RtoAlgorithm InSegs OutSegs RetransSegs\n\
                 Tcp: 1 1000 2000 7\n\
                 Udp: InDatagrams NoPorts InErrors RcvbufErrors\n\
                 Udp: 55 0 3 3\n\
                 UdpLite: InDatagrams\n\
                 UdpLite: 0\n";
        let m = parse_snmp(s);
        assert_eq!(m.get("TcpRetransSegs"), Some(&7));
        assert_eq!(m.get("TcpOutSegs"), Some(&2000));
        assert_eq!(m.get("UdpRcvbufErrors"), Some(&3));
        assert!(!m.contains_key("IpForwarding"));
        assert!(!m.keys().any(|k| k.starts_with("UdpLite")));
        assert!(parse_snmp("Tcp: InSegs\n").is_empty());
    }

    #[test]
    fn netdev_reads_packets_and_drops() {
        let s = "Inter-|   Receive                                                |  Transmit\n \
                 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
                 lo:     100       2    0    0    0     0          0         0      100       2    0    0    0     0       0          0\n\
                 arsmesh0: 9000 6 0 1 0 0 0 0 4500000 3000 0 465853 0 0 0 0\n";
        let m = parse_netdev(s);
        assert_eq!(m.get("arsmesh0.rx_packets"), Some(&6));
        assert_eq!(m.get("arsmesh0.rx_drop"), Some(&1));
        assert_eq!(m.get("arsmesh0.tx_packets"), Some(&3000));
        assert_eq!(m.get("arsmesh0.tx_drop"), Some(&465853));
        assert!(!m.keys().any(|k| k.starts_with("lo.")));
    }

    #[test]
    fn softnet_sums_hex_drops() {
        let s = "0000a1b2 0000000f 00000000\n00000010 00000001 00000000\n";
        assert_eq!(parse_softnet(s), 16);
        assert_eq!(parse_softnet(""), 0);
    }

    #[test]
    fn pressure_reads_some_avg10() {
        let s = "some avg10=12.50 avg60=3.00 avg300=1.00 total=5602739023\n\
                 full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_pressure(s), 12.5);
        assert!(parse_pressure("").is_nan());
    }
}
