---
id [dec:ars:proxmox-host]
epitome "Arsonist coexists with Proxmox VE and Proxmox Backup Server as a peer Linux host citizen: isolated nftables tables, ZFS-aware volume snapshots, and host-side PBS volume backup/restore via `proxmox-backup-client` without linking AGPL Proxmox libraries."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-30T22:18:00Z"
scope {
    elements ([arch:ars:proxmox-host] [arch:ars:network] [arch:ars:stacks])
    rules (
        [spec:ars:req:proxmox.firewall.coexistence]
        [spec:ars:req:proxmox.kvm.coexistence]
        [spec:ars:req:proxmox.zfs.snapshots]
        [spec:ars:req:proxmox.pbs.backup]
        [spec:ars:req:proxmox.pbs.restore]
    )
}
establishes ([arch:ars:proxmox-host])
edges {
    requires ([dec:ars:stacks])
}
alternatives (
    {option "Run Arsonist inside a Proxmox QEMU VM instead of directly on the PVE host.", rejected_because "Nested virtualization adds latency and double networking layers and loses direct host ZFS/KVM ergonomics."}
    {option "Link `proxmox-rs` or `proxmox-backup` Rust crates directly into Arsonist.", rejected_because "Proxmox's Rust crates are AGPL-3 and their native HTTP/backup clients pull in OpenSSL; invoking the host's `proxmox-backup-client` CLI over a subprocess boundary keeps Arsonist EUPL-1.2 and `aws-lc-rs`-only."}
    {option "Have Arsonist rewrite or manage `pve-firewall` / `proxmox-firewall` rules.", rejected_because "Proxmox VE owns cluster and QEMU/LXC firewall policy; Arsonist must stay strictly inside its own named nftables tables with non-colliding hook priorities."}
)
consequences {
    accepted (
        "Arsonist's nftables tables (`ip arsonist`, `ip6 arsonist`, `ip arsonist_stacks`) coexist with `pve-firewall`, `proxmox-firewall`, and `vmbr*`/SDN bridges without flushing or shadowing Proxmox chains."
        "Host installation and `arsonist doctor` recognize PVE bridges and `/dev/kvm` sharing without touching `/etc/pve` or QEMU services."
        "Stack volumes stored on ZFS can use atomic read-only ZFS snapshots for export and backup preparation."
        "Host-side PBS backup and restore invoke `proxmox-backup-client` with secrets and OpenBao AES-256-GCM encryption keys passed only via file descriptors or mode-0600 temporary files."
    )
    deferred (
        "Proxmox VE API orchestration (creating QEMU VMs, ZFS pools, or Corosync cluster changes), which belongs in `ndeploy`."
        "Live dirty-bitmap incremental PBS backups of mounted ext4 microVM disks without a ZFS snapshot or brief quiesce."
    )
}
---

## Rationale

Proxmox VE hosts are Debian Linux machines with KVM, ZFS, and existing bridge
networking—an ideal home for Firecracker microVMs side-by-side with full QEMU
VMs and LXC containers. Treating Proxmox VE as a peer host citizen rather than
embedding Proxmox orchestration keeps Arsonist small, license-clean, and
predictable while letting `ndeploy` unify Proxmox VE, PBS, and Arsonist under
one control plane.

See the [requirements](../../docs/spec/proxmox.md).
