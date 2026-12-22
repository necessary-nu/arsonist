---
id [dec:ars:balanced-names]
epitome "A network name may stand for several members: each host gives it one address of its own, and its firewall sends each new connection to a live member, the host's own first."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-22T01:01:47Z"
scope {
    elements ([arch:ars:mesh] [arch:ars:stacks] [arch:ars:configuration])
    rules (
        [spec:ars:syn:network.balanced]
        [spec:ars:req:network.balanced.address]
        [spec:ars:req:network.balanced.link]
        [spec:ars:req:network.balanced.choice]
        [spec:ars:def:network.balanced.live-member]
        [spec:ars:req:network.balanced.live]
        [spec:ars:req:network.balanced.failover]
        [spec:ars:req:network.balanced.lost]
        [spec:ars:req:network.balanced.status]
    )
}
edges {
    requires ([dec:ars:network-names] [dec:ars:stack-networks])
    related_to ([dec:ars:garage])
}
alternatives (
    {option "Keep one member per name, and have an operator move the name when its host is lost.", rejected_because "Every client of a three-node store then depends on one node. Moving the name means editing every host's configuration, restarting each mesh and restarting each client."}
    {option "Put every member's address in /etc/hosts under the name and let clients try them.", rejected_because "Many clients try only the first address, or one at random. Those that try the rest wait out a timeout for each member that does not answer. A running unit's /etc/hosts is not updated either."}
    {option "A proxy or load balancer, as a unit or on each host.", rejected_because "As one unit it is another host to lose. On each host it is a process that copies every byte, and the member would see the proxy's address instead of the client's."}
    {option "One address for the name on every host, written in the network's definition.", rejected_because "An operator would have to pick an address outside every host's block, and some subnets have none. Nothing needs the address to match across hosts: it never leaves the host whose units use it."}
    {option "The kernel's IPVS.", rejected_because "It is a second system beside nftables, with a module and a control interface of its own, and the link rules would have to follow its translations. nftables already does the translation published ports use."}
    {option "Each host checks every member of a name itself, across the mesh.", rejected_because "The host is never on a network (network.isolation), so it would need an address and an exception there. A member's own host can check it without either, and also knows when it is being stopped."}
    {option "End a member's open connections when its check fails, too.", rejected_because "A member that is only slow would lose every transfer in progress, and its clients would reopen them all on the others at once. A failed check stops new connections; only a stopped member or a lost host ends open ones."}
    {option "A check of its own for being live, apart from ready.", rejected_because "Nothing needs it yet: ready already takes a port or a command. It can be added without changing what this decides."}
)
consequences {
    accepted (
        "A name written as a list needs no operator when a member or its host is lost, and its clients keep one address however the list changes."
        "The list is part of the network's digest, so changing it refuses the network between hosts until all agree, as any change to its names does. arsonist versions before this one refuse a configuration with a list, so every host is upgraded before the first one is written."
        "A service a balanced name lists has its ready check run for as long as it runs, not only until it first passes."
        "A check of a port does not catch a process that hangs with the port open, since the kernel still accepts connections for it. A service that should be caught then uses the command form."
        "The mesh owns a second nftables table and writes it without the stacks lock, so that a stack command or a booting unit cannot hold a failover back."
        "The mesh service gains CAP_NET_RAW, which ending the connection of a client that is only waiting to receive needs."
        "Links by balanced name are TCP only."
    )
    deferred (
        "UDP."
        "Catching a Garage that hangs. The Garage stacks keep their port check: `garage status` needs the node's public key in a file the cluster stack does not deliver (garage.hang-check)."
        "Weights, latency and keeping a client on one member."
        "Ending connections made by a member's own name when the member stops on a live host (networks.stopped-member-reset), and those of clients that are only waiting to receive when a host is lost. Both could use what this adds."
        "Changing a network's names on every host together (networks.shared-host-config)."
    )
}
---

## Rationale

cicada's trial runs Garage on three hosts, and any two of them keep it
serving. Its clients still name one member, through `s3`, so the loss of
that one host stops every client while two good nodes run on.

The name already exists, and so does the place that decides what it means:
the host configuration that every member host agrees on. This lets it list
several members, and has each host choose among them for its own units. No
host balances for another, so none is one more thing to lose.

The mechanism was tried on Linux 6.12 in network namespaces, with one
client and three members, and then with three meshes. The [design](../../docs/design/stack-networks.md)
gives the results, and the [requirements](../../docs/spec/networks.md) the
contract.
