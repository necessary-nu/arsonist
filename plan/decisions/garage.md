---
id [dec:ars:garage]
epitome "Garage ships beside arsonist as stacks and a setup program with an image of its own, which alone calls Garage's admin API, while arsonist takes only the parts any clustered service needs."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-19T10:28:00Z"
scope {
    elements ([arch:ars:garage] [arch:ars:stacks] [arch:ars:mesh])
    rules (
        [spec:ars:def:garage.setup]
        [spec:ars:syn:garage.setup.file]
        [spec:ars:req:garage.setup.file]
        [spec:ars:req:garage.setup.node-key]
        [spec:ars:req:garage.setup.cluster]
        [spec:ars:req:garage.setup.single]
        [spec:ars:req:garage.setup.keys]
        [spec:ars:req:garage.setup.image]
        [spec:ars:req:garage.stacks]
    )
}
edges {
    requires ([dec:ars:stacks] [dec:ars:stack-networks])
    related_to ([dec:ars:network-names])
}
alternatives (
    {option "Leave Garage in cicada, as cicada garage setup and the bundle's stacks.", rejected_because "Some cicada deployments run no Garage at all, keeping their artifacts in an external S3 service or in Azure Blob, and any other application on arsonist that wants an object store would copy cicada's stacks and setup."}
    {option "Put the Garage setup in the arsonist binary.", rejected_because "arsonist would then depend on Garage's admin API, its layout versions and its key rules, and change with each Garage release. A program of its own can follow Garage without an arsonist release."}
    {option "A program in arsonist's own workspace.", rejected_because "Its image would build from the whole repository and its lock file, iroh's pinned forks included, and arsonist's Windows and macOS CI would build it too. A workspace of its own builds from its own directory with a few dependencies."}
    {option "Read the backups' key from FoundationDB's blob-credentials file, as cicada's backup-key did.", rejected_because "That puts one application's file format into the Garage setup. Keys are an ID file and a secret file each; an application that also needs another format keeps the two in step."}
    {option "Lay a single node out from the setup job too, with a node key made beforehand.", rejected_because "Garage's own --single-node setup lays a lone node out without a node key or a nodes list, so a single node needs neither."}
)
consequences {
    accepted (
        "arsonist itself takes what any clustered service needs: networks.balanced-names, networks.lost-host-reset, networks.shared-host-config and stacks.off-host-secrets."
        "crates/garage-setup is a workspace of its own with its own CI and nplan checks. CI pushes its image to ghcr.io/necessary-nu/arsonist-garage-setup from main, and releases carry its static binary for hosts' node-key."
        "One setup file, the same on every host, states the cluster's nodes, the keys and the buckets with each key's rights. On the buckets it names it is the whole truth: other keys lose their rights there."
        "Only the setup job and Garage hold the admin token, and no network carries the admin port."
        "Once the Garage stacks ship, cicada drops its own Garage stacks and setup and reaches S3 under a neutral name: the name `s3` on the network `s3`, which Brendan approved for cicada on 2026-12-19. Both stacks serve S3 there alone, so another S3 store's stack can take Garage's place without its clients changing, and a cluster's RPC alone stays on the network `garage`."
    )
    deferred (
        "Changing a running cluster's layout (garage.layout)."
        "Replacing a lost host under its node's old key (garage.replacement)."
    )
}
---

## Rationale

Brendan decided on 2026-12-19 that cicada should not own Garage, and chose
the split between arsonist and a Garage setup shipped beside it. The same
day he chose the setup's shape: a workspace of its own whose image CI
publishes, keys read from plain files, and both a single-node stack and a
three-node cluster stack driven by one setup program.

cicada had already proved the cluster on arsonist: three nodes, one per
host, on the network `garage`, each linking to all three names, its own
among them ([spec:ars:req:network.self-link]). Its setup came over with
it, generalised so that the keys and buckets are the deployment's rather
than cicada's control plane and backups. See the
[requirements](../../docs/spec/garage.md) and the
[design](../../docs/design/garage.md).
