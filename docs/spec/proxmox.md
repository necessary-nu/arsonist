# Proxmox VE and Backup Server integration

Arsonist runs directly on Proxmox VE Linux hosts alongside QEMU VMs, LXC
containers, ZFS storage, and Proxmox Backup Server (PBS) without modifying
Proxmox cluster state or linking AGPL Proxmox libraries. See
`[dec:ars:proxmox-host]`.

## Proxmox VE host coexistence

> [spec:ars:req:proxmox.firewall.coexistence]
> On Linux hosts running `pve-firewall` or `proxmox-firewall`, Arsonist's
> `ip arsonist`, `ip6 arsonist`, and `ip arsonist_stacks` nftables tables MUST
> operate strictly within their own named tables and hook priorities so that
> setup and reload never flush, replace, or shadow Proxmox firewall chains or
> `vmbr*`/SDN forwarding traffic, and teardown MUST remove only Arsonist's
> tables.

> [spec:ars:req:proxmox.kvm.coexistence]
> `arsonist host install` and `arsonist doctor` on a Proxmox VE host MUST
> detect PVE uplink bridges (`vmbr*`), shared `/dev/kvm` access, and available
> memory/vCPU headroom while leaving `/etc/pve`, Proxmox systemd units, and
> QEMU/LXC guests untouched.

## ZFS volume snapshots

> [spec:ars:req:proxmox.zfs.snapshots]
> When a stack's volume storage resides on a ZFS dataset, Arsonist MAY back
> stack volumes with ZFS datasets or zvols and MUST take an atomic read-only
> ZFS snapshot when preparing a volume export or backup, destroying any
> temporary snapshot on completion or error so no orphaned snapshots remain.

## Proxmox Backup Server volume backup and restore

> [spec:ars:req:proxmox.pbs.backup]
> `arsonist stack volume backup <stack> <volume>` (and the matching remote API
> endpoint) MUST invoke `proxmox-backup-client` against a configured PBS
> repository, datastore, and optional namespace using a consistent volume
> snapshot (ZFS snapshot or quiesced read-only image copy). PBS API token
> secrets, repository fingerprints, and any OpenBao-managed AES-256-GCM
> encryption key MUST be passed only via inherited file descriptors,
> environment variables isolated to the child process, or mode-`0600`
> ephemeral files removed on exit—never on the command line or in logs.

> [spec:ars:req:proxmox.pbs.restore]
> `arsonist stack volume restore <stack> <volume> <snapshot>` (and the
> matching remote API endpoint) MUST refuse to overwrite a volume currently
> locked by a running stack unit, restore the selected PBS snapshot into a
> staging image via `proxmox-backup-client`, verify integrity before swapping
> the staged image into place atomically, and leave the existing volume intact
> if the restore fails.
