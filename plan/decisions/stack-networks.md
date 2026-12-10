---
id [dec:ars:stack-networks]
epitome "Named IPv4 networks join units of any stack on any host, carried between hosts by each host's mesh over iroh, with a userspace data path built for throughput."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-10T16:44:07Z"
scope {
    elements ([arch:ars:mesh] [arch:ars:stacks] [arch:ars:network] [arch:ars:linux-runtime])
    rules (
        [spec:ars:req:mesh.key]
        [spec:ars:req:mesh.membership]
        [spec:ars:req:mesh.relays]
        [spec:ars:req:network.agreement]
        [spec:ars:req:network.directory]
        [spec:ars:req:network.access]
        [spec:ars:req:network.isolation]
        [spec:ars:req:network.carriage]
        [spec:ars:req:network.transport]
        [spec:ars:req:network.throughput]
        [spec:ars:req:network.mtu]
        [spec:ars:req:network.failure]
    )
}
establishes ([arch:ars:mesh])
edges {
    requires ([dec:ars:guest-init] [dec:ars:stacks])
    related_to ([dec:ars:service-vms])
}
alternatives (
    {option "Kernel WireGuard as the primary data plane.", rejected_because "It needs its own key distribution and rendezvous for hosts with no inbound reachability, and has no relay fallback. It stays the fallback for direct paths, with iroh as its control plane, if the userspace carriage misses its throughput target."}
    {option "Terminate TCP at each host and carry it on QUIC streams.", rejected_because "Connections to an unreachable peer would appear to succeed and then reset, every connection gets a proxy, and UDP still needs another path."}
    {option "IP over QUIC streams.", rejected_because "Reliable streams under TCP stall the inner connections on any loss."}
    {option "A fixed, conservative MTU.", rejected_because "About 20% more packets on every path; Garage carries bulk data, so throughput matters."}
    {option "Addresses written into stack files.", rejected_because "Every stack file would carry other hosts' addresses; names under each host's identity keep files portable without agreement between hosts."}
    {option "Public relays by default.", rejected_because "A third party would see which hosts talk to which; relays are self-hosted only."}
    {option "A layer-2 bridge between hosts.", rejected_because "Units reach each other before any host rule applies, as in the service-vms decision."}
)
consequences {
    accepted (
        "Each host has a mesh name bound to an iroh key, and members are named <member>.<host>; each host owns an address block in each network and announces only its own members."
        "Units declare served ports and links by member name; both ends enforce them, and builder slots and sandbox runs never reach a network."
        "The data path uses an offloaded TUN device, segmentation and coalescing in the mesh, UDP GSO/GRO and a permissive outer congestion controller, gated by a benchmark against kernel WireGuard."
        "Hosts without inbound reachability rendezvous through self-hosted relays and hole-punch; pairs that cannot punch use the relay on any networks and are unreachable on direct ones."
        "Same-host members never use the mesh, so iroh carries traffic between hosts only."
    )
    deferred (
        "IPv6 networks."
        "Updating a running unit's hosts entries when a peer's directory changes."
        "Networks for builder slots."
    )
}
---

## Rationale

cicada places its roles on any mix of hosts: its own services, FoundationDB
and Garage, each as stacks, alone or beside builder pools. FoundationDB has
no authentication and must never be published, and every process must
reach every other at one address. Published ports and same-stack links
cannot express that. Networks can, with the same rules on one host or many.

Throughput decides the data path, because Garage moves object data over
it. See the [requirements](../../docs/spec/networks.md) and the
[design](../../docs/design/stack-networks.md).
