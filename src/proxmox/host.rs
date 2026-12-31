//! Read-only Proxmox VE host detection for `arsonist install` and
//! `arsonist doctor`: detects `vmbr*` uplink bridges, shared `/dev/kvm`
//! access, memory/vCPU headroom, and `pve-firewall`/`proxmox-firewall`
//! coexistence without ever modifying `/etc/pve` or Proxmox services.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::config::Config;

/// Read-only Proxmox VE host capability and headroom report.
// [spec:ars:req:proxmox.kvm.coexistence]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxmoxHostReport {
    pub is_proxmox_ve: bool,
    pub vmbr_bridges: Vec<String>,
    pub recommended_uplink: Option<String>,
    pub kvm_available: bool,
    pub vhost_vsock_available: bool,
    pub host_cpus: usize,
    pub total_memory_mib: u64,
    pub available_memory_mib: u64,
    pub pve_firewall_active: bool,
}

/// Parses `MemTotal` and `MemAvailable` (in MiB) from `/proc/meminfo` text.
pub fn parse_meminfo_mib(meminfo: &str) -> (u64, u64) {
    let mut total_kib = 0u64;
    let mut avail_kib = 0u64;
    for line in meminfo.lines() {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next().and_then(|v| v.parse::<u64>().ok()),
        ) {
            (Some("MemTotal:"), Some(kb)) => total_kib = kb,
            (Some("MemAvailable:"), Some(kb)) => avail_kib = kb,
            _ => {}
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

/// Builds a [`ProxmoxHostReport`] from observed host inputs without touching
/// `/etc/pve`, Proxmox systemd units, or QEMU/LXC guests.
// [spec:ars:req:proxmox.kvm.coexistence]
pub fn detect_proxmox_host_from(
    pve_dir: Option<&Path>,
    interfaces: &[String],
    kvm_available: bool,
    vhost_vsock_available: bool,
    host_cpus: usize,
    meminfo: &str,
    pve_firewall_active: bool,
) -> ProxmoxHostReport {
    let is_proxmox_ve = pve_dir.is_some_and(Path::is_dir);
    let mut vmbr_bridges: Vec<String> = interfaces
        .iter()
        .filter(|name| name.starts_with("vmbr"))
        .cloned()
        .collect();
    vmbr_bridges.sort();
    vmbr_bridges.dedup();

    let recommended_uplink = if vmbr_bridges.iter().any(|b| b == "vmbr0") {
        Some("vmbr0".into())
    } else {
        vmbr_bridges.first().cloned()
    };

    let (total_memory_mib, available_memory_mib) = parse_meminfo_mib(meminfo);
    ProxmoxHostReport {
        is_proxmox_ve,
        vmbr_bridges,
        recommended_uplink,
        kvm_available,
        vhost_vsock_available,
        host_cpus,
        total_memory_mib,
        available_memory_mib,
        pve_firewall_active,
    }
}

/// Inspects the current host read-only for Proxmox VE bridges, `/dev/kvm`,
/// memory/vCPU headroom, and Proxmox firewall presence.
// [spec:ars:req:proxmox.kvm.coexistence]
pub fn detect_proxmox_host() -> ProxmoxHostReport {
    let interfaces = fs::read_dir("/sys/class/net")
        .ok()
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let kvm_available = Path::new("/dev/kvm").exists();
    let vhost_vsock_available = Path::new("/dev/vhost-vsock").exists();
    let host_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();

    let nft_tables = crate::cmd::Cmd::new("nft")
        .args(["list", "tables"])
        .run()
        .map(|out| out.stdout)
        .unwrap_or_default();
    let mut active_units = Vec::new();
    for unit in ["pve-firewall.service", "proxmox-firewall.service"] {
        if crate::cmd::Cmd::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .succeeds()
        {
            active_units.push(unit);
        }
    }
    let pve_firewall_active = super::detect_proxmox_firewall(&nft_tables, &active_units);

    detect_proxmox_host_from(
        Some(Path::new("/etc/pve")),
        &interfaces,
        kvm_available,
        vhost_vsock_available,
        host_cpus,
        &meminfo,
        pve_firewall_active,
    )
}

/// Formats a concise diagnostic summary for `arsonist doctor`.
// [spec:ars:req:proxmox.kvm.coexistence]
pub fn format_doctor_report(report: &ProxmoxHostReport, config: Option<&Config>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "proxmox-ve: {}",
        if report.is_proxmox_ve {
            "detected (/etc/pve untouched)"
        } else {
            "not detected"
        }
    );
    let bridges = if report.vmbr_bridges.is_empty() {
        "none".into()
    } else {
        report.vmbr_bridges.join(", ")
    };
    let _ = writeln!(out, "vmbr bridges: {bridges}");
    if let Some(uplink) = &report.recommended_uplink {
        let _ = writeln!(out, "recommended uplink: {uplink}");
    }
    let _ = writeln!(
        out,
        "kvm: {} (vhost-vsock: {})",
        if report.kvm_available {
            "shared /dev/kvm available"
        } else {
            "missing"
        },
        if report.vhost_vsock_available {
            "available"
        } else {
            "missing"
        }
    );
    let _ = writeln!(
        out,
        "headroom: {} vCPUs, {} MiB available / {} MiB total RAM",
        report.host_cpus, report.available_memory_mib, report.total_memory_mib
    );
    let _ = writeln!(
        out,
        "proxmox firewall: {}",
        if report.pve_firewall_active {
            "active (coexisting in isolated arsonist nftables tables)"
        } else {
            "inactive"
        }
    );
    if let Some(cfg) = config {
        let configured_uplink = cfg.network.uplink.as_deref().unwrap_or("auto");
        let _ = writeln!(out, "configured uplink: {configured_uplink}");
        if let Some(stacks) = &cfg.stacks {
            let granted_vcpus: u32 = stacks.grants.values().map(|g| g.vcpus).sum();
            let granted_mib: u64 = stacks.grants.values().map(|g| g.memory.0 >> 20).sum();
            let _ = writeln!(
                out,
                "stack grants: {} stacks, {granted_vcpus} vCPUs, {granted_mib} MiB RAM",
                stacks.grants.len()
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::testing::{DIGEST, temp_dir};

    // [spec:ars:req:proxmox.kvm.coexistence/test]
    #[test]
    fn proxmox_doctor_detects_vmbr_and_kvm_read_only() -> Result<(), String> {
        struct Facts {
            report: ProxmoxHostReport,
            doctor_output: String,
            pve_entries_before: Vec<String>,
            pve_entries_after: Vec<String>,
            pve_content_unchanged: bool,
        }
        fn produce() -> Facts {
            let dir = temp_dir("pve-detect");
            let fake_pve = dir.join("pve");
            fs::create_dir_all(&fake_pve).unwrap();
            let sentinel = fake_pve.join("corosync.conf");
            fs::write(&sentinel, "cluster_name: homelab\n").unwrap();

            let list_entries = |p: &Path| -> Vec<String> {
                let mut names: Vec<String> = fs::read_dir(p)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            };
            let pve_entries_before = list_entries(&fake_pve);

            let meminfo = "MemTotal:       65536000 kB\nMemFree:        10240000 kB\nMemAvailable:   49152000 kB\n";
            let interfaces = vec![
                "lo".into(),
                "eno1".into(),
                "vmbr1".into(),
                "vmbr0".into(),
                "tap100i0".into(),
            ];
            let report = detect_proxmox_host_from(
                Some(&fake_pve),
                &interfaces,
                true,
                true,
                16,
                meminfo,
                true,
            );

            let cfg_text = format!(
                r#"
[network]
uplink = "vmbr0"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.app]
vcpus = 4
memory = "4G"
"#
            );
            let cfg = Config::parse(&cfg_text, Path::new("c.toml"), 16).unwrap();
            let doctor_output = format_doctor_report(&report, Some(&cfg));

            let pve_entries_after = list_entries(&fake_pve);
            let pve_content_unchanged =
                fs::read_to_string(&sentinel).unwrap() == "cluster_name: homelab\n";
            let _ = fs::remove_dir_all(&dir);

            Facts {
                report,
                doctor_output,
                pve_entries_before,
                pve_entries_after,
                pve_content_unchanged,
            }
        }
        fn check(
            Facts {
                report,
                doctor_output,
                pve_entries_before,
                pve_entries_after,
                pve_content_unchanged,
            }: Facts,
        ) -> Result<(), String> {
            if !report.is_proxmox_ve
                || report.vmbr_bridges != vec!["vmbr0", "vmbr1"]
                || report.recommended_uplink.as_deref() != Some("vmbr0")
                || !report.kvm_available
                || report.host_cpus != 16
                || report.total_memory_mib != 64_000
                || report.available_memory_mib != 48_000
                || !report.pve_firewall_active
            {
                return Err(format!("unexpected proxmox host report: {report:?}"));
            }
            if !doctor_output.contains("vmbr0, vmbr1")
                || !doctor_output.contains("shared /dev/kvm available")
                || !doctor_output.contains("48000 MiB available / 64000 MiB total RAM")
            {
                return Err(format!("doctor output missing fields:\n{doctor_output}"));
            }
            if pve_entries_before != pve_entries_after || !pve_content_unchanged {
                return Err("proxmox detection modified /etc/pve state".into());
            }
            Ok(())
        }
        check(produce())
    }
}
