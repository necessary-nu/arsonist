---
id [dec:ars:mesh-data-plane]
epitome "The iroh carriage carries the mesh on ordinary paths, kernel WireGuard carries jumbo-frame direct paths, and arsonist builds against necessary-nu forks of iroh and noq."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-11T14:01:48Z"
scope {
    elements ([arch:ars:mesh])
    rules (
        [spec:ars:req:network.carriage]
        [spec:ars:req:network.datagrams]
        [spec:ars:req:network.wireguard]
    )
}
edges {
    requires ([dec:ars:stack-networks])
}
alternatives (
    {option "Kernel WireGuard on every direct path, the iroh carriage only on relay paths.", rejected_because "On 1500-byte paths the carriage reached 129-145% of WireGuard's goodput at under half its CPU per Gbit/s."}
    {option "The iroh carriage alone, accepting jumbo-frame LANs at about 30% of WireGuard.", rejected_because "Garage replication on a jumbo-frame LAN would run at a third of what the hardware carries."}
    {option "Stock iroh and noq.", rejected_because "iroh 1.6 fixes the UDP payload at 1472 bytes, noq sends 10 datagrams per UDP send (filling sends to 64 KiB gave +42% at a third less CPU), and noq's black-hole detection drops lossy paths to 1200 bytes."}
    {option "Upstream pull requests first.", rejected_because "The changes are needed now; upstreaming stays possible from the forks."}
)
consequences {
    accepted (
        "Two data planes behind one seam: the iroh carriage and kernel WireGuard, with iroh as the control plane for both."
        "arsonist depends on git forks of iroh and noq under necessary-nu: iroh's mesh patches sit on necessary/relay-aws-lc-rs, which lets ring be banned, and noq's on the noq revision that branch uses; both are rebased for each release arsonist takes."
        "WireGuard keys are per mesh run, in memory only, exchanged over the authenticated iroh connection."
    )
    deferred (
        "Upstreaming the iroh and noq changes."
        "A kernel module of our own, if kernel WireGuard falls short."
    )
}
---

## Rationale

The [benchmark](../../bench/mesh-carriage/RESULTS.md) measured the
offloaded iroh carriage against kernel WireGuard. On 1500-byte paths, the
internet and most LANs, the carriage was faster and cheaper; on 9000-byte
LANs WireGuard was three times faster, and still 1.4-1.7 times faster than a
carriage with every iroh and noq change. Each plane is used where it wins.
The [design](../../docs/design/stack-networks.md) describes both.
