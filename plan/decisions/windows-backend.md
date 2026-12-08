---
id [dec:ars:windows-backend]
epitome "Arrowslit runs Windows Hyper-V containers and full Gen 2 VMs over HCS with HNS ACL networking."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-08T14:58:00Z"
scope {
    elements ([arch:ars:control] [arch:ars:configuration] [arch:ars:images] [arch:ars:signing] [arch:ars:arrowslit] [arch:ars:windows-adapter] [arch:ars:windows-guest])
    rules (
        [spec:ars:req:arrowslit.boundary]
        [spec:ars:req:arrowslit.host.platform]
        [spec:ars:req:arrowslit.executor.config]
        [spec:ars:req:arrowslit.executor.process]
        [spec:ars:req:arrowslit.confinement.identity]
        [spec:ars:req:arrowslit.isolation.network]
    )
}
establishes ([arch:ars:arrowslit] [arch:ars:windows-adapter] [arch:ars:windows-guest])
alternatives (
    {option "Use Hyper-V WMIv2 (Msvm_VirtualSystemManagementService) as the primary API.", rejected_because "VMMS keeps a persistent VM database with heavier COM/WMI lifecycle overhead; retained only as a documented fallback if HCS VirtualMachine hits a Windows 11 vTPM save/restore blocker on host validation."}
    {option "Build on WHP (WinHvPlatform.dll) with a custom or QEMU VMM.", rejected_because "Emulating UEFI, ACPI, Hyper-V enlightenments, vTPM and snapshot restore for Windows guests is high-cost and slower than native Hyper-V."}
    {option "Support only full VMs or only Hyper-V containers.", rejected_because "Headless CI/sandbox jobs benefit from stock Windows OCI container images while GUI/desktop and full-OS workloads require a UI-capable Gen 2 Windows VM."}
    {option "Tunnel guest egress through userspace smoltcp over AF_HYPERV and guest Wintun.", rejected_because "HNS NAT with VFP endpoint ACLs enforces egress and allowlist policies at kernel speed on the host without installing a network driver inside guests."}
)
consequences {
    accepted (
        "Two explicit Windows backends are exposed: `windows-container` (HCS Container + HvRuntime) and `windows-hyperv` (HCS Schema v2 VirtualMachine)."
        "Both share HCS (`computecore.dll`), HNS (`computenetwork.dll`), `VirtDisk.dll` VHDX operations, `AF_HYPERV`, Windows Services, Event Log and named-pipe daemon IPC."
        "Each compute system runs in a Hyper-V partition under `NT VIRTUAL MACHINE\\<VM-GUID>` with explicit per-boot NTFS DACLs."
    )
    deferred (
        "Live Windows 11 Pro (Build 26200) validation confirmed HCS v1 Container (`HvPartition` + `HvRuntime` + `vmcompute.dll` layers/sandboxes), HCS v2 VirtualMachine boot/pause/save/restore/SCSI hot-attach, HNS NAT + VFP `none`/`egress`/`allowlist` ACLs, overlapped SDDL named pipes, and Job Objects; Windows 11 vTPM guest image validation and Windows Server 2022/2025 host validation remain to be exercised on target hosts."
    )
}
---

## Rationale

Arsonist runs native guests on each host OS using the platform's first-party
hypervisor: Firecracker/KVM on Linux, Crabapple/Virtualization.framework on
macOS, and Arrowslit/Hyper-V HCS on Windows x86_64.

Windows workloads split naturally into two use cases that share one host
virtualization stack:

1. **`backend = "windows-container"`** — Hyper-V-isolated Windows containers
   via HCS (`Container` schema + `HvRuntime`). Consumes standard `windows/amd64`
   OCI images directly with fast startup and hardware VM isolation per run.
2. **`backend = "windows-hyperv"`** — Full Generation 2 UEFI Windows VMs via
   HCS (`VirtualMachine` Schema v2) booted from differencing VHDX clones.
   Supports UI-available sessions, full Windows Services, Windows 11 guests,
   and arbitrary Windows tooling.

Both modes use `computecore.dll` (HCS) for stateless JSON-driven compute system
lifecycles, `VirtDisk.dll` for instant O(1) differencing VHDX clones on NTFS or
ReFS, `computenetwork.dll` (HNS + VFP endpoint ACLs) for `egress` and
`allowlist` filtering (`none` attaches no NIC), and `AF_HYPERV` / HCS exec
channels for boot-private control, framed stdio, OpenBao SSH signing relay, and
scoped host-service bridges.

See the [requirements](../../docs/spec/arrowslit.md) and
[component design](../../docs/design/arrowslit.md).
