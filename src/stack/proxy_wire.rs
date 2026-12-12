//! `arsonist stack publish wire PID`, which arsonist-publish.service runs
//! as root on the host's network once the proxy has started in a network
//! namespace of its own: the veth between the two, with the host's side
//! named and addressed like a unit's tap in the proxy's block, and the
//! routes that bring the units' answers to the proxy.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::address::{Assignments, unit_address};
use super::proxy_rules::{PUBLISH_MARK, PUBLISH_TABLE};
use super::{StacksLock, network};
use crate::cmd::Cmd;
use crate::config::Config;
use crate::net::{self, SlotAddress};

const PROXY_DEVICE: &str = "eth0";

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

/// The host's side: the tap-named end of the veth, and the rule and route
/// that send what [`PUBLISH_MARK`] marks to the proxy.
// [spec:ars:req:stack.network.tls]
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
    ip(&["addr", "add", &format!("{}/30", link.host_ip), "dev", tap])?;
    ip(&["link", "set", tap, "up"])?;
    remove_rule()?;
    let (table, mark) = (
        PUBLISH_TABLE.to_string(),
        format!("{PUBLISH_MARK:#x}/{PUBLISH_MARK:#x}"),
    );
    ip(&[
        "rule", "add", "pref", &table, "fwmark", &mark, "lookup", &table,
    ])?;
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        &link.guest_ip.to_string(),
        "dev",
        tap,
        "table",
        &table,
    ])
}

/// Removes the host's rule for [`PUBLISH_TABLE`], which outlives the veth
/// and its route.
pub fn remove_rule() -> Result<()> {
    let table = PUBLISH_TABLE.to_string();
    while Cmd::new("ip")
        .args(["rule", "show", "pref", &table])
        .run()?
        .stdout
        .trim()
        != ""
    {
        ip(&["rule", "del", "pref", &table])?;
    }
    Ok(())
}

/// Joins the proxy, process `pid`, to the host, in the proxy's block, under
/// the stacks lock and only while the stack firewall is loaded, as a unit's
/// tap is made.
// [spec:ars:req:stack.network.tls]
pub fn wire(config: &Config, pid: u32) -> Result<()> {
    crate::backend::Backend::Firecracker.check_host()?;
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
    in_netns(Path::new(&format!("/proc/{pid}/ns/net")), || {
        proxy_side(&link)
    })?;
    crate::info!(
        "publish: the proxy (pid {pid}) is at {} behind {}",
        link.guest_ip,
        link.tap
    );
    Ok(())
}
