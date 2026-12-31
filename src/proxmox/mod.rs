//! Proxmox VE host coexistence and Proxmox Backup Server (PBS) integration
//! (`[dec:ars:proxmox-host]`).

pub mod firewall;
pub mod host;
pub mod pbs;
pub mod zfs;

pub use firewall::{
    ARSONIST_NFT_TABLES, detect_proxmox_firewall, teardown_commands, verify_nft_coexistence,
};
pub use host::{
    ProxmoxHostReport, detect_proxmox_host, detect_proxmox_host_from, format_doctor_report,
    parse_meminfo_mib,
};
pub use pbs::{HostPbsClient, PbsClient, PbsConfig, PbsInvocation, ProxmoxConfig};
#[cfg(unix)]
pub use pbs::{backup_stack_volume, restore_stack_volume};
pub use zfs::{
    HostZfsCli, ZfsCli, ZfsDataset, ZfsSnapshotGuard, detect_dataset_for_path, parse_zfs_list,
    with_volume_snapshot,
};
