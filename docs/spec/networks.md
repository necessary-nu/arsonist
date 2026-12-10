# Stack networks

A network is a named IPv4 network that units of any stack, on any member
host, join under a name and a fixed address. Between hosts it is carried by
each host's mesh over iroh; on one host it is routing between taps. The
[design](../design/stack-networks.md) and the
[decision](../../plan/decisions/stack-networks.md) describe the mechanics
and why.

## Mesh identity and membership

> [spec:ars:req:mesh.key]
> Each host MUST have one Ed25519 mesh key, readable only by root, created
> by `arsonist mesh init`, which MUST NOT overwrite an existing key. The
> key's public half, as an iroh EndpointId, is the host's identity, and
> `arsonist mesh id` prints it.

> [spec:ars:def:mesh.name]
> A host's mesh name is `[mesh] name`, which follows the pool name syntax.
> `[mesh.hosts]` binds each other host's name to its EndpointId.

> [spec:ars:req:mesh.membership]
> The mesh MUST connect only to, and accept connections only from, the
> EndpointIds its `[mesh.hosts]` lists, each under the one name it is
> listed with.

> [spec:ars:req:mesh.relays+1]
> The mesh MUST use only the relays `[mesh] relays` lists. With none, it
> MUST use direct paths only. With `[mesh] relay_ca` set, it MUST verify
> relay TLS certificates against that CA alone, not against any public or
> system roots.

## Networks

> [spec:ars:syn:network.definition]
> A `[networks.<name>]` table has an IPv4 `subnet`, a `transport` of
> `direct` or `any`, and `hosts`, mapping each member host's mesh name to an
> aligned block of the subnet. Blocks MUST NOT overlap. The subnet MUST NOT
> overlap `network.subnet`, `stacks.subnet`, another network, or any address
> or route the host has outside the mesh's own devices.

> [spec:ars:req:network.agreement]
> Two hosts MUST carry a network between them only when both list it with
> the same subnet, transport and hosts, compared by digest when they
> connect. A mismatch MUST refuse that network between them and be
> reported.

> [spec:ars:req:network.grant]
> A stack's units MAY join only the networks its
> `[stacks.grants.<stack>] networks` lists, and only networks that list
> the host itself.

> [spec:ars:def:network.names]
> A unit that joins a network is a member named `<member>.<host>`: the
> member part is its `name`, by default its unit name, and the host part
> is its host's mesh name. A member part MUST be unique on its host for
> that network, across all stacks.

> [spec:ars:req:network.addressing]
> A host MUST assign each of its members an address inside its own block
> when the member is first registered, or the address the member pins if
> that lies in the block and is free, and MUST keep it for as long as the
> member stays registered.

> [spec:ars:req:network.directory]
> Each host MUST announce its registered members on each network it shares
> with a peer (name, address and served ports), and MUST accept an
> announced entry only if its name ends in the announcing host's mesh name
> and its address lies in that host's block. Each host MUST keep the last
> directory it received from each peer across restarts.

> [spec:ars:req:network.access]
> A member's `serve` lists the ports it accepts from the network, and its
> `links` lists, by member name, the ports it may open. The source host
> MUST allow only the links and the target host MUST allow only the served
> ports, whether the two members share a host or not.

> [spec:ars:req:network.isolation]
> Builder slots and sandbox runs MUST NOT send to or receive from any
> network, on any host. Traffic on a network MUST NOT reach the host
> itself, another network, or the internet.

> [spec:ars:req:network.guest]
> A member's guest MUST carry its network address on `eth0`, a route for
> the network's subnet through its tap's gateway with that address as the
> source and the network's MTU, and `/etc/hosts` entries for its own
> member name and every link target. The supervisor MUST NOT boot the unit
> until every link target resolves.

> [spec:ars:req:network.same-host]
> Traffic between members on one host MUST be routed between their taps
> and MUST NOT pass through the mesh.

## Carriage between hosts

> [spec:ars:req:network.carriage]
> The mesh MUST carry each IPv4 packet in QUIC datagrams on its iroh
> connection to the host owning the packet's destination. On receipt it
> MUST drop any packet that is not IPv4, whose source lies outside the
> sending host's block, whose destination lies outside its own block, or
> whose network the two hosts do not both carry.

> [spec:ars:req:network.transport]
> On a `direct` network the mesh MUST send only while the connection's
> selected path is a direct IP path. An `any` network MAY use a relay path.

> [spec:ars:req:network.throughput]
> The mesh's TUN device MUST use virtio-net headers with TCP and UDP
> segmentation offload, and the mesh MUST segment super-packets into
> datagrams and coalesce received segments. Its UDP socket MUST use GSO and
> GRO where the kernel offers them. The connection between two hosts MUST
> NOT hold units' traffic below what their own congestion control allows,
> beyond pacing.

> [spec:ars:req:network.mtu]
> A member's route MTU MUST be derived from the uplink's MTU. When the
> current path carries less, the host MUST answer an oversize packet that
> has DF set with ICMP fragmentation-needed giving the current size, and
> MUST fragment one without DF.

> [spec:ars:req:network.failure]
> When the host owning a packet's destination has no usable path, the
> sending host MUST answer at once with ICMP host unreachable and MUST NOT
> queue the packet.

## Operations

> [spec:ars:req:mesh.status]
> `arsonist mesh status` MUST show each peer host's connection state,
> selected path (direct or relay), round-trip time, and packets dropped by
> reason.

> [spec:ars:req:mesh.check]
> `arsonist mesh check <network>` MUST try a connection to every other
> member host of the network and report, for each pair, whether a direct
> path was established, whether only a relay path was, or why neither was.
