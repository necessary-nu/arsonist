---
id [dec:ars:network-names]
epitome "A network's definition in the host configuration may map host-independent names to members, so application-shipped stack files never name a host."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-12T03:30:00Z"
scope {
    elements ([arch:ars:mesh] [arch:ars:stacks] [arch:ars:configuration])
    rules (
        [spec:ars:req:network.aliases]
        [spec:ars:req:network.agreement]
    )
}
edges {
    requires ([dec:ars:stack-networks])
}
alternatives (
    {option "A bare member name resolves whenever exactly one member across the network's hosts has it.", rejected_because "Any host in the network could claim a name by announcing it, and while a member moves both hosts claim it, so the name stops resolving until one lets go."}
    {option "Host-qualified names only, with stack files generated at install time.", rejected_because "Releases could not ship finished stack files; the files would carry deployment details."}
)
consequences {
    accepted (
        "Stack files and FoundationDB cluster files name members such as `fdb` without a host; the host configuration says which member that is."
        "The names table is part of the network's definition and its digest, so every member host must list the same table, and changing it refuses the network between hosts until all agree."
        "Moving a named member to another host is a change to every host's configuration, as changing the network's hosts already is."
    )
}
---

## Rationale

cicada ships complete releases: finished stack files with image digests and
nothing deployment-specific, so an operator fills in `/etc/cicada` and runs
`stack up`. Member names under each host's identity tie a stack file to
the host FoundationDB runs on. The host configuration is already
deployment-specific and already agreed across hosts for each network, so
the mapping lives there. See the
[design](../../docs/design/stack-networks.md).
