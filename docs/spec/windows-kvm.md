# Windows KVM: Windows guests on Linux `/dev/kvm`

Arsonist runs Windows x86_64 guests on Linux x86_64 `/dev/kvm` hosts using
`backend = "windows-kvm"`. One backend supports both direct full Windows VMs
(Windows Server and Windows 11 with OVMF Secure Boot and optional `swtpm`
vTPM 2.0) and stock `windows/amd64` OCI container images hosted inside a
warm-snapshotted Windows Server 2025 LTSC Server Core KVM Utility VM using
process-isolated HCS (`HvPartition: false`). The
[design](../design/windows-kvm.md) explains how.

## Host platform and configuration

> [spec:ars:req:windows-kvm.host.platform]
> `backend = "windows-kvm"` MUST run on `linux/x86_64` hosts with `/dev/kvm`,
> accept `windows/amd64` OCI images, validate Windows guest paths (`C:\...`)
> for cache paths and volume targets, and check host prerequisites
> (`qemu-system-x86_64`, `qemu-img`, OVMF firmware, `swtpm`, `mkfs.ntfs`, and
> `/dev/vhost-vsock`) in `arsonist setup`. Existing Firecracker, Crabapple,
> and Arrowslit backends MUST remain unchanged.

## Images and copy-on-write cloning

> [spec:ars:req:windows-kvm.images.vm]
> A direct `windows-kvm` VM image MUST be a `windows/amd64` OCI image whose
> layers provide `/disk.vhdx` or `/disk.qcow2` and `/windows.json` (plus
> optional `/ovmf_vars.fd`). Arsonist MUST extract the base disk sparsely into
> an immutable generation directory and create a fresh per-boot `qcow2`
> backing-file overlay for every run without mutating the published
> generation.

## Guest transport (`viosock`)

> [spec:ars:req:windows-kvm.guest.viosock]
> `arsonist windows-guest` MUST support `virtio-vsock` (`viosock`) alongside
> `AF_HYPERV` over the same port assignments (`1021` control, `1022` SSH
> agent, `1023` framed stdio, `1024 + i` scoped bridges), auto-detecting the
> available transport at startup and resynchronizing the guest UTC clock when
> a job arrives after warm snapshot restore.

## QEMU/KVM executor and confinement

> [spec:ars:req:windows-kvm.executor.qmp]
> Each `windows-kvm` boot MUST launch one unprivileged `qemu-system-x86_64`
> process under the slot's UID (`uid_base + index`) with `-enable-kvm`, `q35`,
> Hyper-V CPU enlightenments, OVMF Secure Boot with a per-boot writable
> `OVMF_VARS.fd` copy, optional per-boot `swtpm` vTPM 2.0, `vhost-vsock-pci`,
> `virtio-rng-pci`, `virtio-scsi-pci`, `-sandbox on`, and a QMP Unix socket
> for SCSI disk hot-attach, ACPI powerdown, snapshot migration, and teardown.

> [spec:ars:req:windows-kvm.executor.privilege-drop]
> A privileged supervisor launching QEMU or `swtpm` MUST clear the child's
> inherited supplementary groups before setting its primary GID and UID. QEMU
> MAY retain only the group required to open `/dev/kvm`; `swtpm` MUST retain no
> supplementary group unless one is explicitly required for its private boot
> resources. Failure to establish the exact group set, GID or UID MUST refuse
> the launch.

## Network isolation

> [spec:ars:req:windows-kvm.isolation.network]
> `windows-kvm` MUST enforce all three Arsonist network modes on the Linux
> host outside the guest: `none` (no `virtio-net-pci` device or TAP attached,
> while `AF_VSOCK` channels keep working), `egress` (existing per-slot TAP and
> `nftables` blocking host addresses, the slot subnet, loopback, and
> broadcast), and `allowlist` (default-deny `nftables` permitting only
> explicit IPv4 CIDRs and host-resolved hostnames while retaining all
> host/slot/loopback/broadcast denials).

## Slot lifecycle, cache, and signing

> [spec:ars:req:windows-kvm.lifecycle]
> `windows-kvm` MUST implement Arsonist's `Runtime` and `Boot` traits with
> per-slot NTFS cache disks (formatted via `mkfs.ntfs`, subject to
> `reset_usage` and image-change resets), `AF_VSOCK` job delivery and OpenBao
> SSH agent relay scoped to the boot's lifetime, graceful drain
> (`ToGuest::Drain` plus QMP `system_powerdown`) before forced QMP `quit`, and
> orphan process/boot-dir cleanup on disposal.

## On-demand sandboxes

> [spec:ars:req:windows-kvm.sandbox]
> `windows-kvm` MUST support on-demand sandboxes through Linux's `SO_PEERCRED`
> Unix-socket `arsonist serve` and `arsonist run`, using `flock`-locked NTFS
> per-tenant volume disks hot-attached over `virtio-scsi` via QMP, bounded
> 64 KiB framed stdio over `AF_VSOCK` port `1023`, and scoped host-service
> bridges over `AF_VSOCK` ports `1024 + i`.

## Warm snapshots (`MAP_PRIVATE` shared memory)

> [spec:ars:req:windows-kvm.snapshot]
> `windows-kvm` MUST support host-local warm snapshots keyed by
> `(image_digest, cpus, memory, mac, arsonist_version, qemu_version)`. Warm
> boots MUST map the saved RAM file read-only copy-on-write
> (`memory-backend-file,share=off`), clone `OVMF_VARS.fd`, optional `swtpm`
> state, and a fresh `qcow2` overlay off the snapshotted disk, hot-attach
> cache and per-tenant disks via QMP after restore, and delete stale or
> corrupt snapshots to fall back cleanly to a cold boot.

## Windows OCI containers via KVM UVM

> [spec:ars:req:windows-kvm.uvm.container]
> When `windows_kvm.uvm_image` is configured and a pool or sandbox references
> a standard `windows/amd64` OCI container image (without `/disk.vhdx` or
> `/disk.qcow2`), Arsonist MUST prepare its finalized container layer disk via
> a short-lived UVM prep boot and execute each run inside a fresh
> warm-restored Windows Server 2025 LTSC KVM UVM using process-isolated HCS
> (`HvPartition: false`) over `AF_VSOCK`.
