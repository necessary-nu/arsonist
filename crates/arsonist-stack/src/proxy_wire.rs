//! `arsonist stack publish wire PID`, which arsonist-publish.service runs
//! as root once the proxy has started in a network namespace of its own:
//! the veth between the two, with the host's side named and addressed like
//! a unit's tap in the proxy's block, and the routes that bring the units'
//! answers to the proxy.
//!
//! systemd starts the command in the proxy's namespace, since the `+` on
//! its ExecStartPost lifts the service's user, capabilities and file
//! system sandbox but not `PrivateNetwork=`, so the wiring moves to the
//! host's namespace before anything else: PID 1's, unless
//! `ARSONIST_HOST_NETNS` names another.
//!
//! The proxy opens its connections to units from its clients' addresses,
//! which route back out of the uplink or another tap rather than its veth,
//! so the kernel's reverse-path filter (`rp_filter`), strict, drops them on
//! the host's side of the veth. The wiring turns it off there. The kernel
//! applies the greater of a device's value and `all`'s; `all` is the
//! host's, which the wiring leaves alone and warns of while it is strict.
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use arsonist_base::cmd::Cmd;
use arsonist_base::net::SlotAddress;
use arsonist_config::Config;
use arsonist_vm::net;

use super::address::{Assignments, unit_address};
use super::proxy_rules::{PUBLISH_MARK, PUBLISH_TABLE, REVERSE_PREF};
use super::{StacksLock, network};

const PROXY_DEVICE: &str = "eth0";
/// Where the kernel keeps each device's IPv4 settings, and `all`'s.
pub const IPV4_CONF: &str = "/proc/sys/net/ipv4/conf";

/// Turns the kernel's reverse-path filter off on `tap`, the host's side of
/// the proxy's veth, under `conf`.
// [spec:ars:req:stack.network.tls.reverse-path]
fn reverse_path_off(conf: &Path, tap: &str) -> Result<()> {
    let path = conf.join(tap).join("rp_filter");
    fs::write(&path, "0").with_context(|| format!("writing {}", path.display()))
}

/// The warning while `all`'s `rp_filter` under `conf` is 1, strict, which
/// overrides the 0 on the proxy's veth. Loose (2) passes the proxy's
/// connections, whose clients' addresses have routes.
// [spec:ars:req:stack.network.tls.reverse-path]
pub fn strict_reverse_path(conf: &Path) -> Option<String> {
    let all = fs::read_to_string(conf.join("all").join("rp_filter")).ok()?;
    (all.trim() == "1").then(|| {
        "net.ipv4.conf.all.rp_filter is 1, strict, which overrides the 0 arsonist keeps on the \
         publish proxy's veth: the kernel drops the connections the proxy opens to units from \
         its clients' addresses, so no tls publish reaches its unit; at 0 or 2 they do"
            .to_string()
    })
}

fn ip(args: &[&str]) -> Result<()> {
    Cmd::new("ip").args(args).run().map(drop)
}

/// Runs `f` on a thread of its own in the network namespace at `ns`, so
/// that what it opens and the commands it starts are in that namespace.
fn in_netns<T: Send>(ns: &Path, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    let file = File::open(ns).with_context(|| format!("opening {}", ns.display()))?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // SAFETY: setns on this thread alone, with a descriptor that
                // stays open for the call.
                if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("entering {}", ns.display()));
                }
                f()
            })
            .join()
            .map_err(|_| anyhow::anyhow!("the thread in {} panicked", ns.display()))?
    })
}

/// Moves the calling thread to the host's network namespace, at `host`,
/// unless it is there already, and refuses when that is the proxy's
/// namespace, at `proxy`. `wire` calls it on the main thread before it
/// starts any other, so the commands it runs after are on the host's
/// network.
fn enter_host_network(host: &Path, proxy: &Path) -> Result<()> {
    let file = File::open(host).with_context(|| format!("opening {}", host.display()))?;
    let id = |meta: fs::Metadata| (meta.dev(), meta.ino());
    let host_id = id(file.metadata()?);
    let namespace = |path: &Path| {
        fs::metadata(path)
            .map(id)
            .with_context(|| format!("reading {}", path.display()))
    };
    if host_id == namespace(proxy)? {
        bail!(
            "{} is the publish proxy's own network namespace, not the host's",
            host.display()
        );
    }
    if host_id == namespace(Path::new("/proc/thread-self/ns/net"))? {
        return Ok(());
    }
    // SAFETY: setns on this thread alone, with a descriptor that stays
    // open for the call.
    if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("entering {}", host.display()));
    }
    Ok(())
}

/// The proxy's side: its address, a default route through the host's side
/// of the veth, and every packet the veth brings delivered to the proxy,
/// whatever its destination, since the units' answers are addressed to
/// the clients the proxy speaks for. Nothing in it speaks IPv6.
// [spec:ars:req:stack.network.tls]
fn proxy_side(link: &SlotAddress) -> Result<()> {
    if net::host_has_ipv6() {
        for conf in ["all", "default", PROXY_DEVICE] {
            let path = format!("/proc/sys/net/ipv6/conf/{conf}/disable_ipv6");
            std::fs::write(&path, "1\n").with_context(|| format!("writing {path}"))?;
        }
    }
    let table = PUBLISH_TABLE.to_string();
    ip(&["link", "set", "lo", "up"])?;
    ip(&[
        "addr",
        "add",
        &format!("{}/30", link.guest_ip),
        "dev",
        PROXY_DEVICE,
    ])?;
    ip(&["link", "set", PROXY_DEVICE, "up"])?;
    ip(&["route", "add", "default", "via", &link.host_ip.to_string()])?;
    ip(&[
        "rule",
        "add",
        "pref",
        &table,
        "iif",
        PROXY_DEVICE,
        "lookup",
        &table,
    ])?;
    ip(&[
        "route",
        "add",
        "local",
        "0.0.0.0/0",
        "dev",
        "lo",
        "table",
        &table,
    ])
}

/// The host's rules for what [`PUBLISH_MARK`] marks, as `ip rule add` takes
/// them: at [`REVERSE_PREF`] for the reverse-path filter's lookups, and at
/// [`PUBLISH_TABLE`] for the packets themselves, to the proxy behind `tap`.
/// No packet from `tap` carries the mark, so the first rule meets only
/// lookups.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.strict-taps]
fn host_rules(tap: &str) -> [String; 2] {
    let mark = format!("fwmark {PUBLISH_MARK:#x}/{PUBLISH_MARK:#x}");
    [
        format!("pref {REVERSE_PREF} iif {tap} {mark} lookup main"),
        format!("pref {PUBLISH_TABLE} {mark} lookup {PUBLISH_TABLE}"),
    ]
}

/// The host's side: the tap-named end of the veth, with the kernel's
/// reverse-path filter off, and the rules and route that send what
/// [`PUBLISH_MARK`] marks to the proxy.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.reverse-path]
fn host_side(link: &SlotAddress, pid: u32) -> Result<()> {
    let tap = link.tap.as_str();
    if Cmd::new("ip").args(["link", "show", tap]).succeeds() {
        ip(&["link", "del", tap])?;
    }
    let pid = pid.to_string();
    ip(&[
        "link",
        "add",
        tap,
        "type",
        "veth",
        "peer",
        "name",
        PROXY_DEVICE,
        "netns",
        &pid,
    ])?;
    net::disable_ipv6(tap)?;
    reverse_path_off(Path::new(IPV4_CONF), tap)?;
    ip(&["addr", "add", &format!("{}/30", link.host_ip), "dev", tap])?;
    ip(&["link", "set", tap, "up"])?;
    remove_rules()?;
    for rule in host_rules(tap) {
        let mut args = vec!["rule", "add"];
        args.extend(rule.split(' '));
        ip(&args)?;
    }
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        &link.guest_ip.to_string(),
        "dev",
        tap,
        "table",
        &PUBLISH_TABLE.to_string(),
    ])
}

/// Removes the host's rules of [`host_rules`], which outlive the veth and
/// its route.
// [spec:ars:req:stack.network.tls.strict-taps]
pub fn remove_rules() -> Result<()> {
    for pref in [REVERSE_PREF, PUBLISH_TABLE].map(|pref| pref.to_string()) {
        while Cmd::new("ip")
            .args(["rule", "show", "pref", &pref])
            .run()?
            .stdout
            .trim()
            != ""
        {
            ip(&["rule", "del", "pref", &pref])?;
        }
    }
    Ok(())
}

/// Joins the proxy, process `pid`, to the host, whose network namespace is
/// at `host_net`, in the proxy's block, under the stacks lock and only
/// while the stack firewall is loaded, as a unit's tap is made.
// [spec:ars:req:stack.network.tls]
// [spec:ars:req:stack.network.tls.reverse-path]
pub fn wire(config: &Config, pid: u32, host_net: &Path) -> Result<()> {
    arsonist_config::backend::Backend::Firecracker.check_host()?;
    let proxy_net = format!("/proc/{pid}/ns/net");
    enter_host_network(host_net, Path::new(&proxy_net))?;
    let stacks = config.stacks()?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    if !network::table_present()? {
        bail!("the stack firewall is not loaded; `arsonist stack network up` loads it");
    }
    let Some(block) = Assignments::load(&lock)?.publish_block() else {
        bail!("no tls publish has been registered, so the publish proxy has no address");
    };
    let link = unit_address(stacks, block)?.link;
    host_side(&link, pid)?;
    in_netns(Path::new(&proxy_net), || proxy_side(&link))?;
    arsonist_base::info!(
        "publish: the proxy (pid {pid}) is at {} behind {}",
        link.guest_ip,
        link.tap
    );
    if let Some(warning) = strict_reverse_path(Path::new(IPV4_CONF)) {
        arsonist_base::warn!("publish: {warning}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;
    use crate::testing::temp_dir;

    #[test]
    fn wire_refuses_the_proxys_namespace_as_the_hosts() -> Result<()> {
        struct Entered {
            refused: String,
            stayed: bool,
            net: String,
        }
        fn enter() -> Entered {
            let own = Path::new("/proc/thread-self/ns/net");
            let refused =
                enter_host_network(own, own).map_or_else(|e| format!("{e:#}"), |()| String::new());
            // Another namespace's file stands in for the proxy's, which an
            // unprivileged test cannot make.
            let stayed = enter_host_network(own, Path::new("/proc/thread-self/ns/uts")).is_ok();
            let net =
                fs::read_link(own).map_or_else(|e| e.to_string(), |l| l.display().to_string());
            Entered {
                refused,
                stayed,
                net,
            }
        }
        fn check(
            Entered {
                refused,
                stayed,
                net,
            }: Entered,
        ) -> Result<()> {
            ensure!(
                refused
                    == "/proc/thread-self/ns/net is the publish proxy's own network namespace, \
                        not the host's",
                "{refused}"
            );
            ensure!(stayed, "already on the host's network");
            let before = fs::read_link("/proc/self/ns/net")?;
            ensure!(
                net == before.display().to_string(),
                "{net} after, {} before",
                before.display()
            );
            Ok(())
        }
        check(std::thread::spawn(enter).join().expect("the thread"))
    }

    // scripts/stack-netns-test.sh sends real answers past a strict filter.
    // [spec:ars:req:stack.network.tls.strict-taps/test]
    #[test]
    fn reverse_lookups_skip_the_proxys_table() -> Result<()> {
        struct Rules {
            reverse: String,
            answers: String,
        }
        fn rules() -> Rules {
            let [reverse, answers] = host_rules("arsvc5");
            Rules { reverse, answers }
        }
        fn check(Rules { reverse, answers }: Rules) -> Result<()> {
            ensure!(
                reverse == "pref 1442 iif arsvc5 fwmark 0x20000000/0x20000000 lookup main",
                "{reverse}"
            );
            ensure!(
                answers == "pref 1443 fwmark 0x20000000/0x20000000 lookup 1443",
                "{answers}"
            );
            Ok(())
        }
        check(rules())
    }

    // [spec:ars:req:stack.network.tls.reverse-path/test]
    #[test]
    fn the_veth_goes_to_zero_strict_all_warns() -> Result<()> {
        struct Filters {
            veth: String,
            strict: Option<String>,
            all: String,
            loose: Vec<Option<String>>,
            missing: bool,
        }
        fn wire() -> Filters {
            let conf = temp_dir("publish-rp");
            let path = |device: &str| conf.join(device).join("rp_filter");
            for device in ["all", "arsvc5"] {
                fs::create_dir_all(conf.join(device)).expect("a device");
                fs::write(path(device), "1\n").expect("its rp_filter");
            }
            reverse_path_off(&conf, "arsvc5").expect("turned off");
            let read = |device: &str| fs::read_to_string(path(device)).expect("rp_filter");
            let (veth, strict, all) = (read("arsvc5"), strict_reverse_path(&conf), read("all"));
            let loose = ["0\n", "2\n"]
                .map(|value| {
                    fs::write(path("all"), value).expect("all's rp_filter");
                    strict_reverse_path(&conf)
                })
                .to_vec();
            Filters {
                veth,
                strict,
                all,
                loose,
                missing: reverse_path_off(&conf, "arsvc9").is_err(),
            }
        }
        fn check(
            Filters {
                veth,
                strict,
                all,
                loose,
                missing,
            }: Filters,
        ) -> Result<()> {
            ensure!(veth == "0", "the proxy's veth: {veth:?}");
            let strict = strict.unwrap_or_default();
            ensure!(
                strict.starts_with("net.ipv4.conf.all.rp_filter is 1, strict,"),
                "{strict}"
            );
            ensure!(all == "1\n", "all is the host's to set: {all:?}");
            ensure!(loose == [None, None], "no warning at 0 or 2: {loose:?}");
            ensure!(missing, "no such device");
            Ok(())
        }
        check(wire())
    }
}
