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

> [spec:ars:req:mesh.hello]
> When two hosts connect, each MUST ignore any line of the other's hello
> whose first word it does not know, so that hosts running different
> versions still connect, and MUST refuse a hello that repeats a line it
> knows or gets one wrong.

> [spec:ars:def:mesh.addresses]
> `[mesh.addresses]` lists, for hosts in `[mesh.hosts]`, the UDP addresses
> at which each can be reached directly. With no relays, the mesh dials a
> host only at these.

> [spec:ars:req:mesh.relays+2]
> The mesh MUST use only the relays `[mesh] relays` lists, and MUST refuse
> a relay list without `[mesh] relay_ca`. With no relays, it MUST use direct
> paths only. It MUST verify relay TLS certificates against `relay_ca`
> alone, not against any public or system roots.

## Networks

> [spec:ars:syn:network.definition]
> A `[networks.<name>]` table has an IPv4 `subnet`, a `transport` of
> `direct` or `any`, and `hosts`, mapping each member host's mesh name to an
> aligned block of the subnet. Blocks MUST NOT overlap. The subnet MUST NOT
> overlap `network.subnet`, `stacks.subnet`, another network, or any address
> or route the host has outside the mesh's own devices.

> [spec:ars:req:network.agreement+1]
> Two hosts MUST carry a network between them only when both list it with
> the same subnet, transport, hosts and names, compared by digest when they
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

> [spec:ars:req:network.aliases]
> A network's `names` table MAY map a name to a member name
> `<member>.<host>` whose host the network lists. Each such name MUST
> follow the pool name syntax and so contain no dot, and MUST NOT equal the
> name of a unit in any stack that joins the network. Wherever a stack
> file or a unit's `/etc/hosts` names a member of that network, the name
> MUST stand for the member it maps to, and the member's own guest MUST
> resolve it to its network address.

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

> [spec:ars:req:network.self-link]
> A member's `links` MAY name the member itself, by its member name or by a
> name the network's `names` table maps to it, so that one stack file can
> serve every host such a table lists. `stack up` MUST accept such a link,
> and it MUST open nothing.

> [spec:ars:req:network.isolation]
> Builder slots and sandbox runs MUST NOT send to or receive from any
> network, on any host. Traffic on a network MUST NOT reach the host
> itself, another network, or the internet.

> [spec:ars:req:network.guest+1]
> A member's guest MUST carry its network address on `eth0`, a route for
> the network's subnet through its tap's gateway with that address as the
> source and the network's MTU, and `/etc/hosts` entries for its own
> member name and every link target. When a network's MTU exceeds the
> tap's, the member's tap and `eth0` MUST carry the largest of its
> networks' MTUs, and every other route in the guest MUST keep the MTU it
> has without networks. The supervisor MUST NOT boot the unit until every
> link target resolves.

> [spec:ars:req:network.same-host]
> Traffic between members on one host MUST be routed between their taps
> and MUST NOT pass through the mesh.

## Carriage between hosts

> [spec:ars:req:network.carriage+1]
> The mesh MUST carry each IPv4 packet to the host owning the packet's
> destination, in QUIC datagrams on its iroh connection to that host or, where
> network.wireguard applies, in kernel WireGuard. On receipt it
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

> [spec:ars:req:network.datagrams]
> The mesh MUST let path MTU discovery raise its datagrams up to the
> uplink's MTU, MUST send as many datagrams in one UDP send as fit in
> 64 KiB, and on a path with random loss but no MTU limit MUST keep the
> path MTU it discovered.

> [spec:ars:req:network.wireguard]
> When both hosts have kernel WireGuard and their iroh connection's
> selected path is direct and carries UDP payloads larger than 1472 bytes,
> the mesh MUST carry that pair's packets in kernel WireGuard to the peer's
> address on that path. Each mesh run MUST generate its own WireGuard key,
> MUST NOT write it to disk, and MUST exchange public keys only over the
> iroh connection. A peer's allowed addresses MUST be its blocks in the
> networks both hosts carry. The pair MUST return to the iroh carriage when
> the path stops being direct or WireGuard stops completing handshakes.

> [spec:ars:req:network.mtu]
> A member's route MTU MUST be derived from the uplink's MTU. When the
> current path carries less, the host MUST answer an oversize packet that
> has DF set with ICMP fragmentation-needed giving the current size, and
> MUST fragment one without DF.

> [spec:ars:req:network.failure]
> When the host owning a packet's destination has no usable path, the
> sending host MUST answer at once with ICMP host unreachable and MUST NOT
> queue the packet.

A TCP stack takes ICMP host unreachable as a soft error on a connection
already open, and keeps sending until its own timeout, minutes later. A
reset ends the connection at once, so a member's next send to a host the
mesh has lost fails, and the member can retry elsewhere.

> [spec:ars:req:network.failure.reset]
> Where network.failure applies to a TCP segment that is neither a reset
> nor a SYN without ACK, the sending host MUST answer it at once with a
> TCP reset in place of ICMP host unreachable: from the segment's
> destination address and port to its source's, made as RFC 9293 makes a
> reset for a segment that reaches no connection.

## Operations

> [spec:ars:req:mesh.status]
> `arsonist mesh status` MUST show each peer host's connection state,
> selected path (direct or relay), round-trip time, and packets dropped by
> reason.

> [spec:ars:req:mesh.check]
> `arsonist mesh check <network>` MUST try a connection to every other
> member host of the network and report, for each pair, whether a direct
> path was established, whether only a relay path was, or why neither was.
