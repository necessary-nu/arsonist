---
id [dec:ars:macos-confinement]
epitome "Use App Sandbox, private slot state and supplied descriptors for the Rust executor."
state @decided
decided_at "2026-12-01T21:36:57Z"
category @property
establishes ([arch:ars:crabapple] [arch:ars:apple-adapter])
author "brendan@necessary.nu"
scope {
    elements ([arch:ars:crabapple] [arch:ars:apple-adapter])
    rules ([spec:ars:req:crabapple.confinement.identity] [spec:ars:req:crabapple.confinement.resources])
}
edges { requires ([dec:ars:macos-backend]) }
consequences {
    accepted ("Virtualization permission alone is insufficient confinement; Crabapple refuses to boot unsandboxed." "Apple's Virtualization helper, which emulates the guest's devices, is outside the boundary.")
    deferred ("Dedicated slot accounts and the system launchd daemons are untested, as tests run unprivileged.")
}
---

## Rationale

Firecracker's jailer confines Firecracker because Firecracker emulates the
guest's devices. On macOS Apple's `com.apple.Virtualization.VirtualMachine`
helper does that, and Crabapple only configures the VM and hands it the
network descriptor; it never parses guest data. So Crabapple gets the
jailer's treatment, and the helper is Apple's: a slot user per slot, the App
Sandbox with only the sandbox and virtualization entitlements, boot files in
its container, a cleared environment, and no descriptors but stdio and the
guest's network on fd 3.

## Evidence

On 2026-12-01, an ad hoc signed, sandboxed probe with exactly those two
entitlements booted the `tahoe-base-divvun` image as uid 501 on macOS 27.2
(26B123):

| Observation | Result |
| --- | --- |
| Unsandboxed signed control, same UID | Synthetic host/sibling files, sibling signal, TCP listener and raw disk attachment were accessible. |
| Sandbox before boot and with VM running | File opens, sibling signal and independent TCP connect returned EPERM. |
| Disk outside the container | Direct open returned EPERM; VZ refused the attachment. DiskImages2 logged EPERM but the VZ API reported NSPOSIXErrorDomain 45 (ENOTSUP). |
| Supplied connected datagram descriptor | Both executor markers reached the peer; real guest DHCP, ARP and ICMP replies were received. The peer never forwards traffic to a host interface. |
| Intentionally inherited file descriptor | Read succeeded even though opening its path was denied. With CLOEXEC preserved, reading the descriptor returned EBADF. |
| Existing file in the application container | Read succeeded in successive executor processes. The container persists across executions. |
| VM lifecycle | Configuration validated, the real guest ran for 60 seconds, and explicit stop completed with state 0. |

A later test found that the sandboxed process can also start a VM with
Apple's NAT attachment: the helper, not the caller, provides that network,
under Apple's own sandbox. Arsonist never attaches it, so it matters only if
a guest escapes into the helper, which no Crabapple confinement would
prevent. A host that must rule it out disables Apple's VM networking for
every VM (`launchctl disable system/com.apple.NetworkSharing`, then a
restart); Arsonist does not depend on it.
