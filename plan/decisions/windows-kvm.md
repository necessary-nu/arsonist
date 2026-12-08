---
id [dec:ars:windows-kvm]
epitome "Windows guests on Linux KVM run under unprivileged QEMU/OVMF/swtpm with viosock, MAP_PRIVATE warm snapshots, and optional Server 2025 LTSC UVM container hosting."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-08T19:45:00Z"
scope {
    elements ([arch:ars:control] [arch:ars:configuration] [arch:ars:images] [arch:ars:network] [arch:ars:signing] [arch:ars:windows-guest] [arch:ars:windows-kvm])
    rules (
        [spec:ars:req:windows-kvm.host.platform]
        [spec:ars:req:windows-kvm.images.vm]
        [spec:ars:req:windows-kvm.guest.viosock]
        [spec:ars:req:windows-kvm.executor.qmp]
        [spec:ars:req:windows-kvm.isolation.network]
        [spec:ars:req:windows-kvm.lifecycle]
        [spec:ars:req:windows-kvm.sandbox]
        [spec:ars:req:windows-kvm.snapshot]
        [spec:ars:req:windows-kvm.uvm.container]
    )
}
establishes ([arch:ars:windows-kvm])
alternatives (
    {option "Boot Windows guests under Firecracker.", rejected_because "Firecracker lacks UEFI/OVMF, ACPI PCIe/Hyper-V enlightenments, vTPM 2.0, and display support required by Windows."}
    {option "Use Cloud Hypervisor for Windows guests.", rejected_because "Cloud Hypervisor lacks mature Windows 11 vTPM 2.0, full Hyper-V enlightenments, and file-backed MAP_PRIVATE Windows snapshot restore."}
    {option "Patch and boot Microsoft's UtilityVM directly from OCI container layers on Linux.", rejected_because "Replaying Windows NTFS security descriptors, $CI.CATALOGHINT extended attributes, registry hive deltas, and undocumented Server Silo bring-up natively on Linux is fragile across Windows builds."}
    {option "Run nested Hyper-V inside a KVM VM for Windows containers.", rejected_because "Process-isolated Windows containers (HvPartition: false) inside a warm-snapshotted Windows Server 2025 LTSC KVM UVM already get full hardware KVM isolation per run with zero nested virtualization."}
)
consequences {
    accepted (
        "One Linux backend (`backend = \"windows-kvm\"`) runs both direct Windows VMs (VHDX/qcow2 OCI images) and stock `windows/amd64` OCI container images (via a warm-snapshotted Windows Server 2025 LTSC Server Core UVM using `HvPartition: false`)."
        "Reuses Arsonist's existing Linux host stack (systemd, journald, TAP + nftables, flock volumes, SO_PEERCRED daemon, bao-ssh-agent) and Windows guest agent (`arsonist windows-guest` via `viosock`)."
        "Warm snapshots map guest memory from a shared read-only file (`memory-backend-file,share=off`) so concurrent Windows VMs share clean OS pages in host RAM via MAP_PRIVATE copy-on-write."
    )
    deferred (
        "Live Windows 11 vTPM 2.0 and Windows Server 2025 LTSC UVM ISO builds require target Windows installation ISOs on the build host."
    )
}
---

## Rationale

Linux hosts with `/dev/kvm` already run Arsonist's full host control plane
(systemd units, journald logging, per-slot `/30` TAP + `nftables` filtering,
`flock` volume locks, `SO_PEERCRED` `arsonist serve`, and `bao-ssh-agent`).
Adding `backend = "windows-kvm"` lets those same Linux hosts run isolated
Windows workloads without requiring a separate Windows Hyper-V machine.

QEMU with KVM, OVMF Secure Boot, optional `swtpm` vTPM 2.0, and Hyper-V CPU
enlightenments is the standard production VMM for Windows Server and Windows
11 guests on Linux. Running QEMU unprivileged under each slot's UID with
`-sandbox on`, pre-opened TAP file descriptors, QMP hot-attach `virtio-scsi`
disks, and `vhost-vsock-pci` (`viosock`) preserves Arsonist's confinement and
boot-private channel model.

To avoid forcing users to build custom VM disk images for every headless
Windows workload, `windows-kvm` also supports an optional Windows Server 2025
LTSC Server Core UVM image (`windows_kvm.uvm_image`). Restored from a shared
`MAP_PRIVATE` warm snapshot, each run boots in its own hardware-isolated KVM
VM and launches the target OCI container image with process-isolated HCS
(`HvPartition: false`) via `crates/arrowslit` — zero nested virtualization,
full KVM isolation per run, and official Windows layer/Silo semantics.

See the [requirements](../../docs/spec/windows-kvm.md) and
[component design](../../docs/design/windows-kvm.md).
