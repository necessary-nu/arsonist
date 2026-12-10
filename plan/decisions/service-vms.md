---
id [dec:ars:service-vms]
epitome "Long-lived services run one Firecracker VM each, on routed /30 links with explicit nftables edges, private volumes and digest-pinned images."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-10T07:43:57Z"
scope {
    elements ([arch:ars:stacks] [arch:ars:network] [arch:ars:linux-runtime] [arch:ars:images] [arch:ars:control])
    rules (
        [spec:ars:req:stack.address]
        [spec:ars:req:stack.network.isolation]
        [spec:ars:req:stack.network.modes]
        [spec:ars:req:stack.network.publish]
        [spec:ars:req:stack.network.links]
        [spec:ars:req:stack.network.rules]
        [spec:ars:req:stack.files]
        [spec:ars:req:stack.files.at-rest]
        [spec:ars:req:stack.volumes]
        [spec:ars:req:stack.volumes.transfer]
        [spec:ars:req:stack.images]
        [spec:ars:req:stack.lifecycle]
    )
}
establishes ([arch:ars:stacks])
edges {
    enables ([dec:ars:stacks])
}
alternatives (
    {option "Run every service of an application in one VM.", rejected_because "Internet-facing services would share a kernel and a disk with the database and object store, and upstream images such as FoundationDB's and Garage's could not boot as they are."}
    {option "Put service VMs on a shared bridge.", rejected_because "Guests on one layer-2 segment reach each other before any host rule applies and can spoof each other's addresses; per-edge rules between routed point-to-point links are simpler to audit."}
    {option "Carry links between services over iroh.", rejected_because "FoundationDB and Garage speak plain TCP, so every link would need a tunnel process in the traffic path, and on one host it adds no isolation over host routing. It remains an option for links between hosts."}
    {option "Carry links over vsock proxies, as sandbox bridges do.", rejected_because "FoundationDB processes advertise their own addresses to clients, which a proxy in each guest would have to rewrite."}
    {option "Share a volume between running services.", rejected_because "Firecracker has no shared filesystem device, and two VMs cannot mount one ext4 image safely."}
    {option "Back up volumes by mounting them on the host, or as tar archives.", rejected_because "The host kernel would parse filesystems a compromised guest wrote. Raw images are copied as bytes and only ever parsed by a guest kernel."}
    {option "Keep service volumes in the sandbox volume store.", rejected_because "Any permitted sandbox caller can name a sandbox volume, and so could attach a service's data."}
    {option "Add service rules to the slot table and service images to the slot image store.", rejected_because "On a host where another program runs slots through Arsonist as a library, at its own revision, each side would replace the other's rules and prune the other's images."}
)
consequences {
    accepted (
        "Each service gets its own /30, tap, host UID, jail, scratch disk and volumes, and boots fresh from its pinned image every time; only volumes persist."
        "Published ports are forwarded with DNAT from the host's own addresses, so builder slots reach them through the host's public address and services see clients' real addresses."
        "A link allows one service to open connections to named ports of another; everything else between taps is dropped, including slot to service."
        "A service's secrets reach it only through its initramfs, which is removed from the host once Firecracker has loaded it."
        "Cold backups stop a service, export its volumes as raw images and start it again."
        "Stacks own their nftables table, image store, kernel pin, jails and volumes, so a host can run them beside slots or sandbox runs driven by another Arsonist revision. The slot rules leave traffic between slot and stack taps to the stack table, which builders need to reach a stack's published ports."
    )
    deferred (
        "IPv6 for published ports and egress."
        "Growing a volume in place."
        "Restarting a service that stops answering its readiness check."
        "Links between services on different hosts."
    )
}
---

## Rationale

cicada's control plane is four long-lived processes: two internet-facing
services, FoundationDB and Garage. Moving them off Docker onto the hosts'
existing VM runtime keeps one isolation model for everything a CI host
runs. Builder slots were already supervised loops of fresh VMs; a service
is the same loop with a process that is meant to keep running, ports that
are meant to be reached, and state that is meant to survive.

The security posture follows from treating every service as untrusted by
its neighbours. Each sits behind its own point-to-point link, where the
host decides every packet's fate on the tap it arrived from. A compromised
internet-facing service reaches only the ports of the services it links
to, and never a builder, the host, or a volume that is not its own.

See the [requirements](../../docs/spec/stacks.md) and the
[design](../../docs/design/stacks.md).
