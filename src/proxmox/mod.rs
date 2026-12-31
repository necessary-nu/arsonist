//! Proxmox VE host coexistence and Proxmox Backup Server (PBS) integration
//! (`[dec:ars:proxmox-host]`).

pub mod firewall;

pub use firewall::{
    ARSONIST_NFT_TABLES, detect_proxmox_firewall, teardown_commands, verify_nft_coexistence,
};
