//! The kernel's reverse-path filter (`rp_filter`) on the mesh's devices.
//!
//! Neither device carries an IPv4 address, and on a device without one
//! the kernel forwards a packet, at any non-zero `rp_filter`, strict or
//! loose, only when the best route back to its source leaves by that same
//! device. While a pair moves between the iroh carriage and WireGuard, its
//! two hosts' routes disagree for up to a tick, and a peer's packets
//! arrive on the device this host's routes do not name. The stack
//! firewall checks the two devices' sources instead (a source must route
//! back to one of them), and each device takes from a peer only its
//! blocks.
//!
//! So the mesh runs both with `rp_filter` 0. It writes 0 as it brings each
//! up, and puts 0 back wherever something wrote another value since, as
//! udev does when it applies systemd's `net.ipv4.conf.*.rp_filter = 2` to
//! a device it has just seen appear: each second, and before it adds a
//! peer to WireGuard.
//! The kernel takes the greater of a device's value and `all`'s. `all` is
//! the host's: the mesh leaves it alone, and warns while it is not 0.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use arsonist_base::{info, warn};

use crate::mesh::device::{MESH_DEVICE, WIREGUARD_DEVICE};
use crate::mesh::device::{MESH_SYSCTL, SYSCTL_DIR};

/// Where the kernel keeps each device's IPv4 settings, and `all`'s.
const CONF: &str = "/proc/sys/net/ipv4/conf";

fn key(conf: &Path, device: &str) -> PathBuf {
    conf.join(device).join("rp_filter")
}

/// Writes 0 to `device`'s `rp_filter` as the mesh brings it up. udev may
/// write 2 over it some time later; [`Hold`] and [`settle`] put 0 back.
// [spec:ars:req:network.wireguard]
pub fn turn_off(device: &str) -> Result<()> {
    let path = key(Path::new(CONF), device);
    fs::write(&path, "0").with_context(|| format!("writing {}", path.display()))
}

/// What `mesh status` and the log say while `all` is `value`.
fn all_warning(value: &str) -> String {
    format!(
        "net.ipv4.conf.all.rp_filter is {value}, which overrides the 0 the mesh keeps on \
         {MESH_DEVICE} and {WIREGUARD_DEVICE}: the kernel drops a peer's packets on them while \
         the pair moves between the carriage and WireGuard; at 0, each device's own value applies"
    )
}

/// Keeps the mesh's devices at `rp_filter` 0, and watches `all`.
pub struct Hold {
    conf: PathBuf,
    devices: Vec<&'static str>,
    /// Whether writing 0 failed on each device the last time it was tried,
    /// so that a failure is logged once.
    failing: Vec<bool>,
    /// `all`'s value at the last look.
    all: String,
}

impl Hold {
    /// Holds `arsmesh0`, and `arswg0` when the mesh has it.
    pub fn new(wireguard: bool) -> Hold {
        let mut devices = vec![MESH_DEVICE];
        if wireguard {
            devices.push(WIREGUARD_DEVICE);
        }
        Hold {
            conf: PathBuf::from(CONF),
            failing: vec![false; devices.len()],
            devices,
            all: "0".into(),
        }
    }

    /// Puts 0 back on each device where it finds another value, logging
    /// it, and returns the warning for `all` while it is not 0, logged as
    /// it changes. Only a pair moving between the two devices loses
    /// anything to `all`, so a mesh without WireGuard warns of nothing.
    // [spec:ars:req:network.wireguard]
    // [spec:ars:req:mesh.status]
    pub fn check(&mut self) -> Option<String> {
        for (device, failing) in self.devices.iter().zip(&mut self.failing) {
            *failing = hold(&self.conf, device, *failing);
        }
        let all = fs::read_to_string(key(&self.conf, "all")).ok()?;
        let all = all.trim();
        let wireguard = self.devices.contains(&WIREGUARD_DEVICE);
        if all != self.all && wireguard {
            if all == "0" {
                info!("mesh: net.ipv4.conf.all.rp_filter is 0 again");
            } else {
                warn!("mesh: {}", all_warning(all));
            }
        }
        self.all = all.to_string();
        (wireguard && all != "0").then(|| all_warning(all))
    }
}

/// Puts 0 back on both devices before a peer is added to `arswg0`, which
/// may send over it as soon as their handshake completes, ahead of this
/// host's routes, as the carriage may when the pair falls back. Within a
/// second of the mesh making its devices, udev's 2 may still be there.
// [spec:ars:req:network.wireguard]
pub fn settle() {
    for device in [MESH_DEVICE, WIREGUARD_DEVICE] {
        hold(Path::new(CONF), device, false);
    }
}

/// Puts 0 back on `device`, logging what it found there, or why it could
/// not unless it is `failing` already; returns whether it could not.
fn hold(conf: &Path, device: &str, failing: bool) -> bool {
    let put = put_back(&key(conf, device));
    match &put {
        Ok(Some(value)) => warn!(
            "mesh: {device}'s rp_filter was {value}, set back to 0; the kernel's reverse-path \
             filter drops a peer's packets on it while the pair moves between devices \
             ({SYSCTL_DIR}/{MESH_SYSCTL}, which `arsonist install` writes, keeps udev from \
             setting it)"
        ),
        Err(e) if !failing => warn!("mesh: setting {device}'s rp_filter to 0: {e}"),
        _ => {}
    }
    put.is_err()
}

/// Writes 0 to the `rp_filter` at `path` where it holds another value, and
/// returns that value. A device that has gone holds none.
fn put_back(path: &Path) -> io::Result<Option<String>> {
    let value = match fs::read_to_string(path) {
        Ok(v) => v.trim().to_string(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if value == "0" {
        return Ok(None);
    }
    fs::write(path, "0")?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arsonist_base::testing::temp_dir;

    /// A stand-in for /proc/sys/net/ipv4/conf with `all` and `devices`.
    fn conf(name: &str, all: &str, devices: &[(&str, &str)]) -> arsonist_base::testing::TempDir {
        let dir = temp_dir(name);
        for (device, value) in [("all", all)].iter().chain(devices) {
            fs::create_dir_all(dir.join(device)).unwrap();
            fs::write(key(&dir, device), format!("{value}\n")).unwrap();
        }
        dir
    }

    fn value(conf: &Path, device: &str) -> String {
        fs::read_to_string(key(conf, device)).unwrap().trim().into()
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn devices_go_back_to_zero_all_stays() {
        let dir = conf("rp-hold", "0", &[("arsmesh0", "2"), ("arswg0", "1")]);
        let mut hold = Hold::new(true);
        hold.conf = dir.to_path_buf();
        assert_eq!(hold.check(), None);
        assert_eq!(value(&dir, "arsmesh0"), "0");
        assert_eq!(value(&dir, "arswg0"), "0");
        fs::write(key(&dir, "arswg0"), "2\n").unwrap();
        hold.check();
        assert_eq!(value(&dir, "arswg0"), "0", "udev wrote 2 again");
        assert_eq!(value(&dir, "all"), "0");

        let dir = conf(
            "rp-hold-carriage",
            "0",
            &[("arsmesh0", "2"), ("arswg0", "2")],
        );
        let mut hold = Hold::new(false);
        hold.conf = dir.to_path_buf();
        hold.check();
        assert_eq!(value(&dir, "arsmesh0"), "0");
        assert_eq!(value(&dir, "arswg0"), "2", "not the mesh's this run");
        fs::remove_dir_all(dir.join("arsmesh0")).unwrap();
        assert_eq!(hold.check(), None, "a device gone is passed over");
    }

    // [spec:ars:req:mesh.status/test]
    #[test]
    fn a_nonzero_all_is_warned_of_not_changed() {
        let dir = conf("rp-all", "1", &[("arsmesh0", "0"), ("arswg0", "0")]);
        let mut hold = Hold::new(true);
        hold.conf = dir.to_path_buf();
        let warning = hold.check().expect("all is 1");
        assert!(warning.starts_with("net.ipv4.conf.all.rp_filter is 1, "));
        assert!(warning.contains("drops a peer's packets on them while the pair moves"));
        assert_eq!(value(&dir, "all"), "1", "the host's to set");
        fs::write(key(&dir, "all"), "0\n").unwrap();
        assert_eq!(hold.check(), None);

        let mut carriage = Hold::new(false);
        let spare = conf("rp-all-carriage", "2", &[("arsmesh0", "0")]);
        carriage.conf = spare.to_path_buf();
        assert_eq!(carriage.check(), None, "no pair moves without WireGuard");
    }
}
