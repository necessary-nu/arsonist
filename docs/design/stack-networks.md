# Stack networks: design

Status: approved design, not yet implemented.

Stacks today have two kinds of path: a published port, reachable from the
internet and from builder slots on the same host, and a link between two
units of one stack on one host. Neither fits a database. FoundationDB has
no authentication, so it must never be published, and its processes must
reach each other, and their clients, at one address that is the same from
every host. Garage's cluster RPC (3901) is in the same position.

A network is a third kind of path: a named IPv4 network that units of any
stack, on any member host, join under a name and a fixed address. Between
hosts it is carried over iroh; on one host it is plain routing between
taps. Either way the same names, addresses and rules apply.

## Names

Every arsonist host has its own identity on the mesh: a name such as
`arson-1`, bound to its iroh key. A unit that joins a network is a member
named under its host, `<member>.<host>`: `fdb.arson-1`, `fdb-3.arson-3`.
The member part defaults to the unit's name and is unique on its host for
that network, across all of the host's stacks.

Names, not addresses, are what stack files and FoundationDB cluster files
refer to. Each member also has a fixed address, because FoundationDB
advertises an IP address, and every host must reach it at that same
address.

A stack file that ships with an application cannot know which host
FoundationDB runs on, so a network can also give a member a name with no
host part. The host configuration's `[networks.<name>] names` table maps
such a name to a member, `names = { fdb = "fdb.arson-1" }`, and every
member host lists the same table: it is part of the network's definition,
compared by digest like the subnet and hosts. Stack files then link `fdb`,
FoundationDB's cluster file names `fdb:4500`, and moving FoundationDB to
another host means changing that one line on every host, not the stack
files. Names come only from the host configuration, never from announcements,
so no host can claim one. A name has no dot, and may not equal the name of a
unit in any stack that joins the network, so it never shadows a
stack-local name.

## What a unit sees

A unit that joins a network gets its network address as a second address
on `eth0`, and a route for the network's subnet through its own tap
gateway with that address as the source and the network's MTU. Its own
member name and its links' targets are added to `/etc/hosts`, each with
every name the network's `names` table maps to it. Nothing else changes:
its stack address, published ports and stack links work as before.

```text
eth0  172.31.0.10/30          stack address (unchanged)
      10.77.0.2/32            network "fdb", as server.arson-1
route 10.77.0.0/24 via 172.31.0.9 src 10.77.0.2 mtu 1414
/etc/hosts  10.77.0.2 server.arson-1
            10.77.0.1 fdb.arson-1 fdb
            10.77.0.33 fdb-3.arson-3
```

A unit's own member name maps to its network address, and each link
target's name to the target's. FoundationDB on `fdb.arson-1` binds and
advertises `10.77.0.1:4500`; every client and every other FoundationDB
process reaches it there, from any host. Its own `/etc/hosts` holds
`10.77.0.1 fdb.arson-1 fdb`, so `getent hosts fdb` gives it the address to
pass as `--public-address`.

On a host whose network MTU exceeds a tap's 1500 bytes, as a jumbo-frame
uplink's does (8914 on 9000), the member's tap and `eth0` carry the
largest of its networks' MTUs as well. A packet a network carries at its
MTU then fits the tap it is delivered to, and the stack firewall's MSS
clamp, which takes the smaller of the route out and the route back to the
sender, lets TCP over the mesh use the network's segment size (8874)
rather than the tap's (1460). Every other route in the guest keeps the
MTU it has without networks, so what the guest sends anywhere but a
network (egress, answers on published ports, stack links) still goes in
1500-byte packets and TCP there still offers 1460-byte segments:

```text
eth0  mtu 8914
route default via 172.31.0.9 mtu 1500
route 172.31.0.8/30 dev eth0 proto kernel scope link src 172.31.0.10 mtu 1500
route 10.77.0.0/24 via 172.31.0.9 src 10.77.0.2 mtu 8914
```

The supervisor sets the tap's MTU when it makes the tap. arsonist does not
have Firecracker advertise an MTU to the guest (`VIRTIO_NET_F_MTU`, which
Firecracker offers from 1.16), so `eth0` boots at 1500 with the link route
and the default route the kernel's `ip=` made, and those take 1500 from
it. The boot's configuration names `eth0`'s MTU; init gives each of those
routes the MTU `eth0` booted with, then raises `eth0`, then adds the
networks' routes. The guest already takes frames larger than its MTU from
the tap (Firecracker offers mergeable receive buffers and TCP offloads), so
raising `eth0` changes nothing in how it receives.

## Host configuration

```toml
[mesh]
name = "arson-1"                      # this host's identity
key_file = "/etc/arsonist/mesh.key"   # the default; created by `arsonist mesh init`, mode 0600
port = 7843                           # UDP port for direct paths; kernel WireGuard takes the next
relays = ["https://relay.example.org"]   # self-hosted iroh-relay only; none means direct only
relay_ca = "/etc/arsonist/relay-ca.pem" # OpenBao PKI CA; relays are trusted against it alone

[mesh.hosts]                          # the hosts this one talks to, by name and EndpointId
arson-2 = "b21a…9d"                   # 64 lowercase hex digits, as `arsonist mesh id` prints
arson-3 = "c4e1…02"

[mesh.addresses]                      # where other hosts are reachable directly, if known
arson-2 = ["203.0.113.7:7843"]

[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"        # "direct": never through a relay; "any": relay fallback
hosts = { arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28", arson-3 = "10.77.0.32/28" }
names = { fdb = "fdb.arson-1" }   # names with no host part, for members

[stacks.grants.fdb]
networks = ["fdb"]          # the networks this stack may join on this host
```

- A host's name is bound to its key by the other hosts' `[mesh.hosts]`. A
  host cannot claim another's name, because peers know which key each name
  belongs to. Host and network names follow the pool name syntax; an
  EndpointId is written as the 64 lowercase hex digits iroh displays (not
  iroh's base32 form), and no two names may share one. `[mesh.hosts]`
  lists only the other hosts, and every host a network lists must be this
  host or one of them.
- Every member host carries the same `subnet`, `transport`, `hosts` and
  `names` for a network; `transport` has no default. Hosts compare a
  digest of the definition when they connect and refuse a network whose
  definitions differ. The digest is SHA-256 over the subnet, transport,
  each host's name and block, and each name and the member it maps to,
  hosts and names each sorted by name, so the order they are listed in
  does not matter. A network without names has the digest that hosts
  which know no names table compute for it.
- Each of `names` follows the pool name syntax, so has no dot, is not
  `localhost`, and maps to a member `<member>.<host>` on a host the
  network lists. `stack up` refuses a stack that joins the network and has
  a unit of the same name. A registered stack is not checked again when
  the configuration changes: its units' `/etc/hosts` leave such a name out,
  so that there it still means the stack's own unit, and the journal says
  so.
- Blocks are aligned, inside the subnet, /30 or wider, and do not overlap.
- A host owns its block and assigns its members' addresses inside it, on
  first registration, keeping each for as long as the member stays
  registered (as stack addresses are kept today), in the same
  `addresses.json` as the units' blocks. It takes the lowest free address
  and never the block's first or last, so a block reads as a subnet and
  neither the network's first nor its last address is ever a member's. A
  member may pin any other address in the block that is free; moving the
  block moves its members.
- `arsonist mesh id` prints the host's EndpointId to put in other hosts'
  configurations.
- There are no public relays by default. Configure self-hosted iroh-relay
  servers, or every path is direct. The mesh looks up no addresses: a host
  dials another at the addresses `[mesh.addresses]` lists for it and
  through every listed relay, and without either waits for the other to
  dial it. Two hosts with no relay between them need at least one of them
  to list the other's address.
- Relay certificates come from OpenBao's PKI engine, and `relays` needs
  `relay_ca`. `relay_ca` names its CA
  certificate, and the mesh verifies relay TLS against that CA alone (iroh's
  custom roots), so a relay with a certificate from any other CA, public or
  private, is refused. The relay's operator renews its certificate from the
  same PKI mount.
- The mesh host key stays a root-only file rather than an OpenBao Transit
  key, unlike the SSH signing key: iroh signs every QUIC handshake with the
  raw key.
- The network subnet must not overlap `network.subnet`, `stacks.subnet` or
  another network, which loading the configuration checks, or any address
  or route the host has outside stack taps and `arsmesh0`, which `stack
  up` checks for the networks a stack joins, as for `stacks.subnet` today,
  and the mesh for every network when it starts.
- A grant that names a network the host does not define is a
  configuration error. `stack up` refuses a unit that joins a network the
  host does not define, one that does not list this host, or one the
  stack's grant does not list.

## Stack file

```toml
# stack "fdb" on arson-1: member fdb.arson-1, which names maps fdb to
[services.foundationdb]
image = "docker.io/foundationdb/foundationdb:7.4.11@sha256:…"
networks.fdb = { name = "fdb", serve = ["4500/tcp"], links = { "fdb-3.arson-3" = ["4500/tcp"] } }

# stack "cicada" on any member host
[services.server]
networks.fdb = { links = { fdb = ["4500/tcp"], "fdb-3.arson-3" = ["4500/tcp"] } }
```

- A member's name defaults to its unit name; `name` overrides it.
  `address` pins its address inside the host's block. `stack up` refuses
  a member part another unit on the host already has on that network, in
  any registered stack.
- Link targets are written `<member>.<host>`, quoted in TOML since they
  hold a dot, and their host must be one the network lists; or as a name
  from the network's `names` table, which stands for the member it maps
  to, and the link gate and the firewall resolve it as that member.
  FoundationDB's unit is not named `fdb`, since a unit of a stack on the
  network may not share one of its names.
- `serve` lists the ports a unit accepts from members of that network.
  Nothing else reaches it over the network.
- `links` lists what a unit may open, by member name and port. Nothing else
  leaves it onto the network. A link may name the member itself, as one
  stack file for every host of a Garage cluster links to all of
  `garage-1`, `garage-2` and `garage-3` and so on each host to itself:
  `stack up` accepts it, and it opens nothing.
- Both are enforced: `links` on the source host, `serve` on the target host,
  so a compromised member host still reaches only served ports.
- The same declarations work when both units are on one host, in one stack
  or two.

## Directory

Each host announces its registered members on each shared network to the
other member hosts: name, address and served ports. A peer accepts an
entry only if the name ends in the announcing host's own name and the
address lies in that host's block, so no host can speak for another and
no two hosts can disagree. Entries describe registrations, not running
VMs, so a member is known before it boots.

Hosts keep the last directory they received, so a unit can boot while a
peer host is down. A unit does not boot until every link target resolves,
in the same way the supervisor waits for `after` units today. `stack ps`
shows a link that is waiting on a name.

- Once two hosts' hellos agree, each opens a stream on their iroh
  connection and sends its members of the networks the two carry: the
  whole set, at once and again whenever it changes, so a member left out
  is removed. A message holds at most 1 MiB and 16384 entries. An entry
  the receiving host may not accept is refused and logged alone; the rest
  of the message stands.
- `stack up` and `stack down` do not talk to the mesh. The mesh looks at
  the registrations and `addresses.json` once a second, reads them under
  the stacks lock when a file was replaced, and announces what changed.
- The mesh keeps each peer's last directory, with each network's digest
  at the time, in `state_dir/mesh/directory.json` (root only, replaced
  whole). At start it drops what a changed configuration no longer
  allows: a host no longer in `[mesh.hosts]`, or under another key, and
  a network no longer defined alike. A connection whose hello no longer
  agrees on a network drops that network's entries at once.
- It hands the members to the firewall and the links gate in
  `state_dir/stacks/directory.json` and reloads the stack firewall
  whenever they change. A running unit's `/etc/hosts` is not updated.

## Balanced names

Status: decided in
[balanced-names](../../plan/decisions/balanced-names.md).

A name in the `names` table stands for one member. A service that runs on
several hosts, as Garage does, can then lose any one of them and keep
going, while every client that uses the name depends on one. A name can
instead list its members:

```toml
[networks.s3]
subnet = "10.78.0.0/24"
transport = "direct"
hosts = { arson-1 = "10.78.0.0/28", arson-2 = "10.78.0.16/28", arson-3 = "10.78.0.32/28" }
names = { s3 = ["garage.arson-1", "garage.arson-2", "garage.arson-3"] }
```

Stack files do not change: a client still links `s3 = ["3900/tcp"]`.

### One address per host

Each host gives the name an address of its own block, the highest free
one, kept in `addresses.json` beside its members' and refused to a member
that would pin it. A unit that links to the name finds that address in
`/etc/hosts`:

```text
/etc/hosts on arson-1   10.78.0.14 s3
/etc/hosts on arson-2   10.78.0.30 s3
```

The address differs from host to host and nothing needs it not to, since
it never leaves the host: the firewall translates it before a packet is
routed, and translates replies back. It stays the same when the list
changes, so clients need no restart then. A list may hold one member, for
a deployment that expects to grow.

A listed member resolves its own member name to its own address, as now.
It has the balanced name in `/etc/hosts` only if it links to it, and then
reaches the other members and never itself: a connection sent back to the
VM it came from does not work, as the VM drops a packet that arrives from
its own address.

### Choosing a member

Two nftables tables share the work. The stack table, `arsonist_stacks`,
says what is allowed and does not depend on who is live. A link to a
balanced name becomes a rule that names both the address the unit opened
and the members it may end at, so the link does not open a member's own
address:

```text
iifname "arsvc2" ct original ip daddr 10.78.0.14
  ip daddr { 10.78.0.1, 10.78.0.17, 10.78.0.33 } tcp dport 3900 ct state new ...
```

A second table, `arsonist_balance`, says who is chosen now. Only the mesh
writes it, whole, whenever that changes:

- in prerouting, a new connection to the address goes to a live member on
  this host if there is one, and otherwise to one of the other live ones
  at random. conntrack keeps the connection there afterwards;
- in forward, before the stack table's rules, a new connection still
  addressed to the balanced name found no live member and is refused with a
  reset, and a segment of a connection to a member that has gone is answered
  with one too.

It is a table of its own because of the stacks lock. A booting unit holds
that lock from its last checks until its tap is up, and the prune that ends
`stack up` and `stack down` holds it while it waits for an image conversion
in progress, which can take minutes. The mesh takes the lock today to
reload the stack table, so a failover done that way could wait for either.
The balance table needs no lock, because it has one writer.

The client's address is not changed, so the member sees who connected, and
its host checks `serve` as for any other link.

While no member is live, a client's connect fails at once with
ECONNREFUSED. The first version answered with ICMP host unreachable, which
the kernel sends one address at most about five times at once and then once
a second. A client that opened several connections at once, or retried
without a pause, got no answer to most of them: on the trial below, where
nine retried at once, 11 of 13 waited out the client's 3 s. Resets have no
such limit.

Only new connections are refused. conntrack leaves a segment that falls
outside its connection's window as it came, addressed to the name, and a
reset that answered it would end a connection to a live member.

### Who is live

Only a member's own host can tell whether it works, and the host is never
on a network, so the member's supervisor decides and the mesh passes it on:

- **Checks go on.** `ready` stops today once it first passes. For a service
  that a balanced name lists, the supervisor (`tcp`) or init (`command`)
  goes on running it every `interval_secs`. Three failures in a row and the
  member is not live; one pass and it is again. With the defaults, a port
  that stops answering is found in about seven seconds.
- **Stops are announced first.** The supervisor withdraws the member and
  asks the guest to stop a second later, or after half the stop timeout if
  that is shorter. By then the mesh has told the peers, so a planned restart
  costs no new connection as long as another member is live. The member
  keeps its open connections until its VM ends.
- **Exits count at once.** When the VM ends, however it ends, the member is
  gone.
- **Lost hosts** are the mesh's to see, as in network.failure: six seconds
  after a peer goes silent, or at once when it says goodbye.

The supervisor leaves the state in `live` in the unit's directory, where it
counts only while the unit's run lock is held, so a killed supervisor leaves
nothing live behind. The mesh looks every 100 ms, without the stacks lock,
and announces the state on the directory's stream as a line per listed
member, `state NETWORK MEMBER STATE`. Only hosts that know balanced names
can agree on a network that has one, so no older host is sent such a line.
What a peer said is kept in memory only and forgotten when its connection
is lost, so a member counts as live only once its host has said so again.

A supervisor decides at boot whether to go on checking. A unit that runs
when a list first names it is therefore not live until it restarts, and
`mesh status` says so.

A port check does not find a process that hangs with its port open: the
kernel goes on accepting connections for it. Such a service needs the
command form.

The Garage stacks keep `ready = { tcp = 3900 }` for now, so a hung Garage
stays live. `garage status` would find one, but it does not work in the
cluster stack as shipped: it looks for the node's ID in
`metadata_dir/node_key.pub`, which Garage writes only when it makes the key
itself, and the stack brings its own key. With that file in place it passed
in 0.1 s, before the cluster had a layout too, and wrote four lines to
Garage's log each time.

Live means that a member answers, not that a cluster behind it is healthy.

### Losing a member

Connections to a member that stopped, or whose host is lost, end with a
reset from the balanced name's address. For a unit that sends, or
retransmits, the table's own rule does it. A unit that has sent its request
and waits for the answer sends nothing, and would wait for its own timeout.
The mesh finds such connections in conntrack and sends the unit one segment
that does not fit the connection. TCP answers that with an acknowledgement,
which carries the exact sequence number a reset needs, and the table's rule
resets it. This takes a raw socket, so the mesh's service has `CAP_NET_RAW`.

A path that breaks for a moment should not end them. Connections to a
member whose host cannot be reached go on for a second, in case the peer
connects again. New ones avoid it at once. A mesh that stops in order treats
every peer as lost, and leaves a table that knows only its own host's
members.

A member that only fails its check keeps its connections. It may just be
slow, and ending every transfer on it would move all that load to the
others at once.

### Results

`scripts/mesh-balance-netns-test.py` runs three real meshes with the real
stack firewall in network namespaces, on Linux 6.12, with a garage on each
and a client on the first. It stands in for the supervisors, and holds
every host's stacks lock while it checks these. Six runs passed all 33:

| What happens | Until the client's new connections follow | Until its open ones are reset |
|---|---|---|
| A member on the client's host is asked to stop | 0.02 to 0.10 s | not reset |
| Its VM ends | | 0.10 to 0.20 s |
| A member on another host fails its check | 0.08 to 0.20 s | not reset |
| A member's host vanishes, from when the mesh loses it | under 0.1 s | 0.98 to 1.1 s |
| The client's own mesh stops | refused at once | 0.98 to 1.1 s |

The mesh takes 6 to 7 s to lose a host that vanishes without a word. The
client whose connections were reset was only waiting to receive. With no
live member, 50 connections opened at once were all refused within 10 ms,
where 42 to 45 of them had hung when the answer was ICMP.

cicada's trial ran the first version, 5a64848, on 2026-12-22: Garage in VMs
on three hosts, 27 to 47 ms apart over a tailnet, carried by iroh. A client
VM opened ten connections a second and held eight that only waited to
receive:

| What happened | Outcome |
|---|---|
| Garage on the client's host stopped, then started | 956 new connections, none failed; they left it within 0.3 s, and were back within 2.2 s of the start; the open ones lasted until Garage closed them, 11 s after the stop |
| The client's host cut off from one other host | the mesh lost it after 6.2 s; new connections were answered within 0.2 s of that, and the open ones reset after 1.0 s; those to the third host went on |
| The client's host cut off from both, its own Garage stopped | the open ones reset 1.0 s after the mesh lost their host; new ones answered again 1.7 s after the cut ended |

Not tried: pairs that kernel WireGuard carries, a member that fails its
check in a VM, and refusing a VM's connection with a reset.

### Moving a deployment to it

1. Install this version on every host of the network. An older one refuses
   a configuration that holds a list.
2. Change the `names` line on every host and restart its mesh, one host at a
   time. Hosts whose lines differ do not carry the network between them, so
   until the last is done a client reaches only a member on its own host.
   Restarting every mesh together also cuts what the members say to one
   another on other networks: the trial's Garage was without a quorum for up
   to 25 s after that.
3. Restart each listed member, one host at a time, so that its supervisor
   goes on checking it. Until one has restarted no member is live.
4. Restart each client. Its `/etc/hosts` still gives the old member's
   address, which its link no longer opens for new connections.

After that, losing a host or a member needs no operator.

## Carriage

```text
unit A ─tap─▶ host 1 ─route 10.77.0.16/28─▶ arsmesh0 (TUN)
                                             │ one IPv4 packet = one QUIC datagram
                                             ▼
                               iroh connection, host 1 ⇄ host 2
                                             │
host 2 ◀─arsmesh0 (TUN)◀─────────────────────┘
   └─tap─▶ unit B
```

- `arsonist-mesh.service` on each host owns the host key, one iroh endpoint,
  and a TUN device `arsmesh0`. It connects only to EndpointIds listed in its
  networks and accepts only from them.
- Routes send each remote host's block into `arsmesh0`. The mesh forwards a
  packet as one unreliable, unordered QUIC datagram on the connection to the
  owning host, which writes it into its own `arsmesh0`, from which it is
  routed to the unit's tap. IP needs nothing more: no streams, so no
  TCP-over-TCP stalls.
- On receipt, the mesh drops any datagram that is not IPv4, whose source is
  outside the sending host's block, whose destination is outside its own
  block, or whose network the two hosts do not both carry.
- Same-host members are routed tap to tap and never touch iroh. A network
  with one member host opens no connection.

### Transport policy

`transport = "direct"` carries a network's packets only while the
connection's selected path is a direct IP path (iroh reports the selected
path and its changes). When the selected path is a relay, or there is no
connection, the host answers the unit as below instead of sending. For
FoundationDB a relay path would be correct but slow enough to destabilise
the cluster, and failing fast is better.

`transport = "any"` falls back to the relay when no direct path exists.

### Throughput

Garage carries object data and replication over networks, so the carriage
is built the way fast userspace tunnels (wireguard-go, Tailscale) reach
multiple Gbit/s, not one packet per system call:

- `arsmesh0` is opened with `IFF_VNET_HDR` and TCP/UDP segmentation
  offload enabled (`TUNSETOFFLOAD`), so each read or write carries a
  super-packet of up to 64 KiB with a virtio-net header.
- The mesh segments each super-packet into datagrams the current path can
  carry, rewriting IP and TCP or UDP headers and checksums for each, and
  the receiving mesh coalesces consecutive segments of a flow back into
  super-packets before writing them to its own `arsmesh0`.
- iroh's UDP socket uses GSO and GRO, so many datagrams leave and arrive
  per system call.
- The iroh connection between two hosts uses a permissive congestion
  controller with pacing. Units' own TCP controls the rate, as it would
  over WireGuard, which has no congestion control of its own; a second
  controller underneath would halve throughput under loss.
- Datagrams are dropped rather than queued when the send buffer is full,
  which the units' TCP sees as ordinary loss.

A benchmark gated the design: bulk TCP between two hosts, at LAN speed with
1500- and 9000-byte MTUs and at 50 ms RTT with 0.5% loss, against kernel
WireGuard on the same paths, with a target of 80% of WireGuard's goodput on
direct paths ([results](../../bench/mesh-carriage/RESULTS.md)). On
1500-byte paths the carriage reached 129-145% of WireGuard at under half its
CPU per Gbit/s, and 96-139% on the lossy path. On 9000-byte LANs it reached
28-31%, and 59-71% with the iroh and noq changes below, so those paths use
kernel WireGuard.

#### Changes carried in iroh and noq

iroh 1.6 fixes its endpoint's largest UDP payload at 1472 bytes, noq sends at
most 10 datagrams per UDP send, and noq's black-hole detection takes random
loss for an MTU limit and drops a path to 1200 bytes. arsonist builds against
forks of both under `necessary-nu`: iroh's `necessary/mesh` branch sits on
`necessary/relay-aws-lc-rs`, the branch that builds iroh and its relay
without ring so that ring can be banned, and noq's on the noq revision that
branch uses. Each adds one small patch series:

- iroh lets the endpoint's largest UDP payload follow the uplink (its MTU
  less 48 bytes when the endpoint also takes IPv6, less 28 when only IPv4),
  so path MTU discovery can find jumbo-frame paths.
- noq fills each UDP send up to 64 KiB, capped so no send exceeds it.
- noq's black-hole detection, as the mesh configures it, declares a black
  hole only when large datagrams are lost while base-size ones around them
  arrive, so random loss leaves the path MTU alone.
- noq drops the datagrams still queued when the connection's datagrams
  start leaving on another path, at the moment it first schedules them
  there, so none queued for a `direct` network leave on a relay. The mesh
  still learns of the switch from iroh's path events a moment later and
  stops queuing for the relay only then, as it always has. This assumes
  one path carries the datagrams at a time, as iroh selects one.
- noq opens no second path to a remote beside an existing path whose
  local address a network change has just cleared. A change of the host's
  addresses, such as a DHCP renewal or an interface coming up, makes iroh
  probe the peer's addresses again, and the answer to the probe of the
  current path's address arrives with the local address set. Stock noq took
  that for another path and opened one, which had the same addresses as
  the first once that learned its local address again. iroh then let data
  leave on both, alternating between them, and each alternation dropped
  the queue: for a minute or more after the change the carriage lost
  packets, and some of WireGuard's liveness signals were lost with them.

#### Kernel WireGuard on jumbo-frame direct paths

When both hosts have kernel WireGuard and their iroh connection's selected
path is direct and carries UDP payloads above 1472 bytes (as discovery finds
on a jumbo-frame LAN), the pair moves its packets into kernel WireGuard on a
device `arswg0`, to the peer's address on that path. iroh stays the control
plane: host identities, the WireGuard key exchange, endpoint discovery, the
directory and the relay path. Each mesh run generates its own WireGuard key
in memory and sends its public half over the iroh connection; nothing is
written to disk. A peer's allowed addresses are its blocks in the networks
both hosts carry, so WireGuard's cryptokey routing enforces the source
check, and the forward chain treats `arswg0` as it treats `arsmesh0`.
Routes to the peer's blocks move to `arswg0` while WireGuard carries the
pair, and back to `arsmesh0` when the path stops being direct, handshakes
stop completing, WireGuard stops bringing anything from the peer, or the
peer says it left. Names, blocks, `serve`, `links`, isolation and
failure behaviour are the same on either device, so stack files and host
configurations do not change.

In detail:

- **Device and key.** The mesh makes `arswg0` when it makes `arsmesh0`,
  under the stacks lock and only with the stack firewall loaded, replacing
  any a killed run left. Its private key is 32 bytes from `getrandom`,
  clamped, handed to the kernel over WireGuard's generic netlink family
  and wiped; the public half is read back from the kernel. Requests that
  held the key, and every reply (reading the device returns the private
  key too), are wiped before their buffers are reused or freed.
  WireGuard listens on the mesh's port plus one (7844 by default).
- **Key exchange.** The hello gains a line `wireguard <public key> <port>`
  after `boot`, which a host without kernel WireGuard leaves out, and after
  it `wireguard-liveness 2`: the host takes the signals below, and answers
  requests as often as version 2 allows (below); a host that names a later
  version speaks the earlier ones too, and hosts before version 2 read any
  version as theirs. A peer whose key is this host's or another peer's is
  not given WireGuard.
- **When.** Each host decides for itself, every 100 ms: both hosts have
  WireGuard, the two carry at least one network, and the selected path is
  direct and carries UDP payloads above 1472 bytes (noq's current path
  MTU). It then adds the peer, with the endpoint at the peer's address on
  that path, its blocks as allowed addresses, and a keepalive each second;
  the host whose WireGuard key is the greater adds it 1 s later. Two hosts
  that add each other at the same instant send initiations that cross:
  each answers the other's and drops the answer to its own, its handshake
  having moved on, and WireGuard's retransmissions often cross again. With
  both peers added at once on a veth, 7 of 12 handshakes completed within
  10 s, against all of them in 10 ms with one added first; and hosts that
  leave WireGuard together (below) try again together. Routes move only
  once a handshake has completed: a host whose WireGuard cannot get
  through costs the carriage nothing.
- **Routes.** `arsmesh0` carries every other host's blocks at metric 20.
  Once WireGuard carries the pair, the peer's blocks are also routed to
  `arswg0` at metric 10, which wins. Falling back removes that route,
  leaving the carriage's in place, and reloading the firewall, which
  rewrites the metric-20 routes, never touches it. Each host moves its
  routes when it sees the switch, the two up to a tick (100 ms) apart, so
  meanwhile, switching in or falling back, one host sends over WireGuard
  while the other sends over the carriage. The firewall therefore passes
  a peer's packet on either device when its source is routed to either,
  and the kernel's own reverse-path filter is off on both (below).
  Each device takes from a peer only sources in the peer's blocks: the
  carriage checks each packet, and WireGuard allows only those. A check
  tied to the arrival device, as nft's `fib saddr . iif` is, sees only
  the best route back: on a veth, with 1000 datagrams a second each way,
  it dropped in each direction whatever was sent between the two hosts'
  moves (up to 103 ms of it, switching in or falling back), and a
  standby route to `arswg0` at metric 30, behind the carriage's, passed
  none of it. Passing either device, nothing was lost switching in (12
  runs, the hosts up to 79 ms apart), nor in the direction WireGuard still
  carried when it failed one way (6 runs, up to 100 ms apart), nor from
  the first host to leave when it failed both ways.

  The mesh moves these routes itself, from the thread that decides, over
  the kernel's routing netlink: it asks for what `ip route replace <block>
  dev arswg0 metric 10 mtu <mtu>` and `ip route del <block> dev arswg0
  metric 10` ask for, a unicast route in the main table, of scope link and
  protocol boot, which `ip -d route` shows the same either way, and a
  route already gone is no error. It once started an `ip` for each block:
  in the netns harness, from the decision to the route gone took 1.2 to
  1.9 ms with the machine otherwise idle, and 6 ms in the median with 45
  busy loops on 30 CPUs and 7 ms with 90, up to 16 and 112 ms, nearly all
  of it starting the process. Over netlink it takes 0.1 ms in the median
  and at most 6 ms, at each load. The host tells its peer before its
  routes move and removes the peer from WireGuard after; the kernel holds
  its routing lock while it does, which took up to 0.39 s with traffic
  crossing on a busy machine, and meanwhile nothing else on the host that
  needs the lock (changing a route or a device, or reading WireGuard's)
  goes on, the mesh's look at its other pairs included. In the harness,
  whose hosts share one kernel, the other host's next look waited for it
  too, and followed up to 0.5 s later.
- **Back to the carriage**, removing the peer and its routes:
  - at once (within 100 ms) when the connection closes, the selected path
    is no longer direct or carries 1472 bytes or less, or the peer comes
    back with another key;
  - at once when the peer says it left WireGuard (below);
  - when, asked over iroh to send, the peer says twice in a row that it
    did and nothing arrives over WireGuard soon after (below): within about
    a second of a path that stops carrying WireGuard while iroh still gets
    through, for a pair whose data was crossing WireGuard, and within about
    5.5 s for a pair at rest;
  - when nothing authenticated (data, keepalive or handshake) has arrived
    from the peer for 15 s: WireGuard's `KEEPALIVE_TIMEOUT` (10 s) and
    `REKEY_TIMEOUT` (5 s), as long as WireGuard itself waits for an answer
    to data it sent before it starts a new handshake. This is the bound
    when the peer cannot be asked: its iroh connection gets nothing through
    either, or it runs a version without the signals. A working peer can be
    quiet for most of that. WireGuard sends the keepalive only when nothing
    authenticated has crossed either way for a second, so what a peer
    receives holds its own back: one that receives data and has none to
    send answers only after `KEEPALIVE_TIMEOUT`, and between keepalives
    alone either side's can hold the other's back for a few seconds. On
    9000-byte veths in network namespaces, peers receiving one-way UDP sent
    nothing back for 10.1 to 11.9 s, and with nothing but keepalives a peer
    stayed quiet for up to 6.1 s, with 90 busy loops on 30 CPUs. With 5 s,
    these pairs fell back and flapped. One whose iroh connection is lost
    too returns sooner, when the connection times out (6 s). A reading of
    the device that fails, or that does not list the peer, decides nothing
    (the counters only grow, so the next reading that lists it shows
    whether anything came meanwhile); the latter is logged, and a peer the
    device has not listed for 15 s returns too;
  - when the last handshake is over 141 s old: a session's initiator starts
    a new one on its first send after `REKEY_AFTER_TIME` (120 s), which,
    while it only receives, is its keepalive `KEEPALIVE_TIMEOUT` (10 s)
    after data arrived (measured: 124.3 to 124.5 s, against 120.0 s for
    pairs whose initiator was sending), and this allows that wait, the
    attempt and one retransmission `REKEY_TIMEOUT` later, each up to a
    third of a second late;
  - when a newly added peer has not completed a handshake within 10 s (the
    first attempt and one retransmission).

  The last four hold the pair on the carriage for 30 s, or until a new
  connection, before it is tried again; a failure that repeats is logged
  once. Removing the peer stops this host's keepalives and drops what the
  peer sends it over WireGuard, so the host tells the peer, which leaves
  in the same moment; should that be lost, the peer finds it quiet, asks,
  and is told.
- **Signals.** Two hosts whose pair WireGuard carries tell each other of
  it over their iroh connection, in QUIC datagrams beside the carriage's
  packets: a byte 0, which no IPv4 packet starts with, a kind and a 32-bit
  value. Not on a stream: the directory takes the connection's next
  incoming stream after the hello, so a stream of the host's own would
  race it, and a host of an older version would read it as a directory,
  while datagrams take no part in the order of streams. A host sends them
  only to a peer whose hello says `wireguard-liveness`; one of an older
  version leaves the line out and ignores it, as it does any line it does
  not know, so it never gets a datagram it would count as a packet that is
  not IPv4, and its pairs fall back on the 15 s bound. Datagrams can be
  lost, and nothing depends on one arriving.
  - `left <hold>`: sent when the pair leaves WireGuard for any reason but
    the peer's own `left`, before the routes move, with how long the host
    holds off before trying again (30 s, or 0). Where WireGuard carries the
    pair or is being set up for it, the peer leaves at once and holds off
    as long, so that the two try again together. It never moves a pair
    into WireGuard, which only a completed handshake does, and it holds a
    pair off for at most 30 s, and for all 30 s when the peer took it out
    the same way within the last 30 s, so that a peer cannot make the
    host's routes churn. A host that leaves and holds the pair off sends
    it again at each look for a second, ten in all, which a peer that left
    already ignores: while iroh holds more than one path to the peer's
    one address, all of them available, noq drops the datagrams it has
    queued whenever it next sends on another, which in the netns harness
    lost 5 of 53 signals sent then (and none of 25 sent over one path),
    `left` among them, leaving the peer to find the pair quiet and ask.
  - `ask <nonce>`: sent once the peer has sent nothing over WireGuard for a
    while (below). The peer has WireGuard send a keepalive at once and
    answers `proven <nonce>`, or, with no WireGuard peer for the host,
    `left`. WireGuard sends a keepalive when a peer's persistent-keepalive
    interval goes from 0 to another value, and only then (`set_peer` in
    `drivers/net/wireguard/netlink.c`, Linux 6.12), so it sets 0 and then 1
    in one request, flagged to change only a peer that is still there. It
    says `proven` only once its device shows that WireGuard has sent the
    host something since the last look before the request, reading the
    device for that once, 20 ms later, and then at each look; it says
    nothing after 2 s, the longest a host waits. A kernel too busy to send
    the keepalive then leaves the request unanswered, which decides nothing,
    where `proven` would count against the path a keepalive not yet sent: in
    the netns harness, with other harnesses making and removing network
    namespaces and the machine swapping, a host's WireGuard sent nothing for
    1.4 s while its mesh answered within 4 ms. It answers each peer at most
    every 100 ms, between its looks at the pairs as well as at them, within
    20 ms of the request. A host whose hello names version 1 says `proven`
    as soon as it has asked the device, at most every 500 ms, at its next
    look.
  - The asking host waits a while after `proven` for anything to arrive over
    WireGuard, and after two answered requests in a row with nothing
    arriving takes the pair back to the carriage. A request without `proven`
    in time (lost, or a mesh that did not act) decides nothing, and the next
    goes then, so a lost datagram delays the decision and an iroh connection
    that cannot reach the peer leaves the pair to the 15 s bound. A host
    asks again only once the answer to its last request has come and the
    peer's interval between answers has passed since (100 ms, or 500 ms for
    version 1), or once the last request has had its time: a peer then never
    finds a request too soon after the last.
  - Two paces. A pair is busy when its data crossed WireGuard, either way,
    within 500 ms before the last that came from the peer, or since: more
    than 256 bytes between two looks at the device, which WireGuard's own
    messages (148 and 92 bytes for a handshake, 32 for a keepalive) do not
    reach in one look. A busy pair's peer is asked once 200 ms pass with
    nothing from it, and is allowed 300 ms after `proven`, and a request
    waits 1 s for `proven`; so a busy pair is asked at most every 300 ms,
    and leaves within about a second. Once a busy pair's request has gone
    without a keepalive, the next keeps that pace, however the traffic goes.
    A pair at rest is asked after 3 s, allowed 1 s, and a request waits 2 s;
    it is asked at most once a second.
  - The bounds at rest: after 3 s, so that peers held back by keepalives
    alone on idle hosts (2-3 s) are seldom asked, while those held back by
    one-way traffic (10-12 s) or by load (up to 6.1 s) are asked long
    before 15 s. 1 s for the keepalive: on 9000-byte veths it arrived 1 ms
    after the request in the median and at most 131 ms after, and at most
    235 ms after with 90 busy loops on 30 CPUs, while setting the interval
    to the value it had sent nothing. Two in a row, so that one keepalive
    lost on a busy path does not take the pair out for 30 s.
  - The bounds when busy: after 200 ms, two looks with nothing from a peer
    that was sending, two hundred datagrams at a thousand a second; a pause
    in the pair's own traffic costs only a request and a keepalive. 300 ms
    for the keepalive, to the first look after it, so 300 to 400 ms:
    `proven` goes once the keepalive has left the peer, and both travel the
    same way, so the path's round trip counts against neither, and the
    allowance need only cover how much later this host's kernel counts the
    one than its mesh reads the other. In the netns harness the keepalive
    came at most 120 ms after `proven` with 90 busy loops on 30 CPUs, and at
    most 361 ms with one-way bulk TCP while other work kept the machine's
    load average at 70 to 85. Leaving the peer was what took long: from the
    request to the device to WireGuard counting the keepalive sent took 20
    ms in the median at the peer's first look at it, but over 300 ms for 10
    of 516 requests with 90 busy loops (at most 983 ms) and 8 of 55 with the
    bulk TCP (one not within 2 s), each a likely miss had `proven` gone at
    once. Anything that comes over WireGuard ends the requests, so a pair
    leaves only once WireGuard has brought nothing at all for about a second
    through two answered requests: a keepalive late or lost once costs one
    more request. Answered within 20 ms, each request takes four looks, so a
    busy pair that is cut off leaves about a second after its traffic stops:
    in the netns harness, WireGuard blocked one way or both, with datagrams
    or requests and responses over TCP crossing, 1.0 to 1.2 s in 13 of 18
    runs and at most 2.6 s, with other work keeping the load average at 46
    to 88, against 5.3 to 7.7 s before; the requests and responses stalled
    for 1.5 s, at most 3.2 s, against 6.2 to 13 s, TCP's own retransmissions
    backing off past the switch. A request waits 1 s for `proven`, which
    came in 20 to 70 ms in the median, and up to about a second under load,
    when the peer's kernel was slow to send.
- **MTU.** `arswg0`'s MTU is the largest UDP payload the mesh's endpoint
  takes less WireGuard's 32 bytes: the uplink's MTU less 60, or less 80
  with IPv6 bound (8920 on a 9000-byte uplink). The routes to a peer's
  blocks through it carry the path's current UDP payload less 32, never
  more than the device: on a narrower path a member's larger packet gets
  fragmentation-needed from the host, or is fragmented, as on the
  carriage. Members' routes keep the network's MTU, the uplink's less 86,
  under both.
- **Firewall.** Every rule that names `arsmesh0` names `arswg0` with it, as
  one set: the isolation drops (only to and from members' taps, sources
  routed to either device and outside this host's blocks, destinations in
  them, the same network on both sides), the input drop, served ports'
  sources, links leaving the host, the MSS clamp, the IPv6 drops and the
  slot firewall's. The stack table's check that a packet for a unit's tap
  arrived where its source routes back to spares both devices, which the
  isolation drops check instead (see Routes). No peer can use the host as
  a router through either.
- **The kernel's reverse-path filter.** Neither device has an IPv4
  address, and on such a device the kernel's `rp_filter`, strict (1) or
  loose (2), drops a forwarded packet unless the best route back to its
  source leaves by that same device: every packet a peer sends between
  the two hosts' moves (see Routes). With 2 on an address-less device, 0
  of 3 datagrams arriving where their source was not routed were
  forwarded, against 3 of 3 with 0. The kernel applies the greater of the
  device's value and `all`'s, and a Debian 13 host sets 2 on both devices:
  systemd's `50-default.conf` sets `net.ipv4.conf.default.rp_filter = 2`
  and `net.ipv4.conf.*.rp_filter = 2`, leaving `all` at 0, and udev's
  `99-systemd.rules` runs `systemd-sysctl --prefix=/net/ipv4/conf/<device>`
  on each device as it appears. The isolation drop of a source routed to
  neither device takes the kernel's place, and each device takes from a
  peer only its blocks, so both run with `rp_filter` 0:
  - The mesh writes 0 as it brings each device up, and puts 0 back
    wherever it finds another value, logging it: at each status write, a
    second apart, and before it adds a peer to `arswg0`. udev's run comes
    some time after the device appears, so without the file below it
    lands after the mesh's write; and a pair can move into WireGuard
    within a second or two of the meshes starting (1 to 3 s in the netns
    harness), when the next status write may still be to come. Adding the
    peer comes before anything it sends over WireGuard arrives, since
    their handshake needs it, and before this host's routes move. In the
    netns harnesses, with udev emulated 0.2 s after each device appears,
    both devices were back at 0 by then; 2 written on `arswg0` at moments
    spread over a second, once the pair was in WireGuard, lasted 52 to
    996 ms (40 times in 4 runs, medians 278 to 692 ms).
  - `arsonist install` writes `/etc/sysctl.d/90-arsonist-mesh.conf`, with
    `net.ipv4.conf.arsmesh0.rp_filter = 0` and the same for `arswg0`, on a
    host with `[mesh]`, before it starts the mesh, and removes it from one
    without. A key named outright keeps its device out of every glob, in
    whichever file the glob is (sysctl.d(5)), so udev, and
    `systemd-sysctl` at boot, write 0 there. The host's own
    `systemd-sysctl` (systemd 257), run in a network namespace on devices
    of those names, did so whichever order the files came in, with udev's
    `--prefix` and without, and against a glob of 1 in a file that sorts
    later. Among files that set one key outright, the one whose name
    sorts last wins, wherever it is, and a file in /etc replaces one of
    the same name under /run or /usr/lib: 90 sorts after the vendors'
    files.
  - `all` is the host's, and the mesh leaves it alone. While it is not 0
    on a host whose mesh has `arswg0`, the mesh warns in its log and in
    `status.json`'s `warnings`, which `mesh status` shows, that the pair's
    packets are lost while it moves between the two. A mesh without
    WireGuard never moves a pair, and warns of nothing.
- **Status.** Each peer in `status.json` has `link`, `carriage` or
  `wireguard`, from the link the carriage holds for it, and the file's
  `wireguard` gives the device, port and MTU, or why there is none.
  `warnings` lists what the mesh finds wrong with the host, such as a
  non-zero `all.rp_filter`.
- **Without the module.** A host whose `/sys/module/wireguard` is absent
  (the module neither loaded nor built in) never asks the kernel for
  WireGuard, which would load it; it runs on the carriage alone, logs so
  once and says so in `status.json`, and `arsonist setup` reports it with
  how to load the module.
- **Teardown.** The mesh removes `arswg0` however it ends, error included;
  unlike its TUN device, the device outlives a killed process, so the next
  run removes it first, and the unit's `ExecStopPost=` does when systemd
  stops a mesh that did not. `stack network down` refuses while it exists.

### MTU

The MTU follows each path instead of being fixed at a floor:

- Datagram size follows iroh's path MTU discovery, upward from QUIC's
  1200-byte minimum to a ceiling set by the uplink's MTU (about 1400 bytes
  of inner packet on a 1500-byte internet path, more on jumbo-frame links).
- The guest's route for the network carries the uplink-derived ceiling,
  and where that exceeds 1500, so do the member's tap and `eth0` (see
  "What a unit sees").
  When the selected path carries less (before discovery has run, or on a
  relay), the host answers an oversize packet with ICMP fragmentation-needed
  giving the current size, and the guest kernel's path MTU cache adjusts per
  destination. TCP segment sizes follow without further help.
- The ceiling is the uplink's MTU less 86 bytes, 1414 on a 1500-byte
  uplink: what one QUIC datagram carries on a path as wide as the uplink
  (a UDP payload of the uplink's MTU less 48, where discovery stops),
  counted as iroh's QUIC stack counts it when it reports the largest
  datagram a path takes. The 86 bytes are an IPv6 header (40, the larger
  outer header) and UDP (8); a short header with iroh's 8-byte connection
  ID and up to 4 bytes of packet number (13); the AEAD tag (16); and the
  DATAGRAM frame's type and length, bounded at 9. Every member of a host
  sees the same value on every network, and an uplink too narrow for QUIC
  gives what QUIC's smallest datagram carries, 1162.
- A packet without DF that does not fit is fragmented; nothing is dropped
  for size without an answer.

### Failure

When a packet's owning host has no usable path (down, unreachable, or only
reachable through a relay on a `direct` network), the sending host answers
the unit at once: a TCP segment of a connection with a reset from the
remote member's address and port, and anything else with ICMP host
unreachable. Units see:

- New TCP connections fail fast with EHOSTUNREACH; FoundationDB and Garage
  clients then try their other coordinators or nodes.
- Established TCP connections end with ECONNRESET at their next send, or
  their next retransmission of what they sent before the host was found
  lost, so a client retries elsewhere at once. Linux would take ICMP host
  unreachable as a soft error there and keep retrying until its own
  timeout, minutes later: Garage, whose RPC connections sit idle between
  pings, stalled reads for 60-70 s on a silently lost node. The cost is
  that a connection outliving an outage longer than the mesh's idle
  timeout (6 s) ends, where it could have resumed had the host returned
  before TCP gave up.
- Connected UDP sockets get EHOSTUNREACH.
- Nothing is queued across an outage; datagrams in flight are lost, as on
  any IP network.

A member can also stop while its host stays up (network.failure.stopped).
Its guest closes the connections it has as it goes, but a peer that does not
give its end up at once, or that a VM cut short never told, goes on sending
to an address that no tap leads to. The member's own host answers for it: a
reset for every TCP segment to an address of its block with no VM behind it,
whether from its own members or from other hosts'. So a connection ends at
the peer's next send, and a new one is refused.

- Garage shows what silence costs. It keeps a connection until five pings,
  15 s apart, go unanswered, and took 80 s to call a stopped node down. In
  `scripts/mesh-balance-netns-test.py` a peer's next send was reset, and a
  new connection refused, within 2 ms.
- No connection is lost that could have lived: a member that starts again is
  a new VM, whose kernel knows none of them. A connection opened while it
  starts is refused, as by any restarting service, and the client retries.
- The host answers only for its own block. Other hosts' blocks have no route
  for a moment while the mesh restarts, and connections to their members
  outlive that.

The mesh reconnects in the background with backoff. `arsonist mesh status`
shows each peer host, its path (direct or relay), RTT, and packets dropped
by reason (see "Operating the mesh" below).

## Hosts without inbound reachability

Builder nodes are often outbound only, on unrelated private networks.
Every mesh connection is opened outward, so they need no inbound ports:

1. Each host keeps an outbound connection to the mesh's self-hosted iroh
   relay, which must run somewhere publicly reachable. The mesh relay is its
   own: it is not shared with any application's relay (cicada runs one for
   its own endpoints, on public certificates), and it runs outside every
   stack that joins a network, as a host service or a stack of its own that
   only publishes ports (443/tcp and the relay's UDP address-discovery
   port). Otherwise the mesh would depend on a stack that depends on the
   mesh. The relay tells each host its public address and passes the opening
   messages of each pair.
2. Both hosts of a pair then send UDP to each other's public address at
   once, so each NAT sees outbound traffic and admits the reply. This
   succeeds when at least one side's NAT keeps one public port whatever the
   destination (most home routers and cloud NAT, and any public IP). The
   pair then has a direct path at full speed.
3. When both sides are behind hard NAT (a new port per destination, as
   carrier-grade NAT and some cloud NAT gateways do), only the relay path
   exists. An `any` network still works at relay speed; a `direct` network
   treats the pair as unreachable and fails fast. Opening one inbound UDP
   port on either host, placing a relay near both, or keeping FoundationDB
   on hosts with direct paths to each other each fix it.

The kernel WireGuard fallback behaves the same way: iroh still performs
the rendezvous and coordinates the hole punch, WireGuard carries the
packets once a direct path exists, and pairs that cannot punch use the iroh
relay path.

`arsonist mesh check <network>` tries this host's pair with each of the
network's other member hosts and reports which get a direct path, which
only a relay path, and why neither, so placement can be checked before
FoundationDB moves onto builder nodes. A host can test only its own pairs;
run on each member host, the checks cover every pair. `arsonist mesh
status` shows each peer's current path.

## Operating the mesh

### The service

`arsonist install` writes `arsonist-mesh.service`, which runs `arsonist
mesh run`, when the configuration has `[mesh]`, with the stack firewall's
`arsonist-stack-network.service` that it requires, and
`/etc/sysctl.d/90-arsonist-mesh.conf`, which keeps the kernel's
reverse-path filter off the mesh's devices (see Kernel WireGuard), and
enables and starts both units. Without `[mesh]` it stops, disables and
removes the mesh's unit, and removes the sysctl.d file.

- It starts after `network-online.target`, host networking
  (`arsonist-network.service`) and the stack firewall, and requires the
  firewall: the mesh makes `arsmesh0` only while the firewall is loaded,
  and `stack network down` refuses while `arsmesh0` exists, so stopping the
  firewall stops the mesh first.
- `Restart=on-failure`, five seconds apart. A clean stop (SIGTERM) closes
  the endpoint, so peers answer their units at once, and removes
  `arswg0`; `ExecStopPost=` removes one a killed run left.
- It runs as root, sandboxed down to what opening `/dev/net/tun`, managing
  routes and the stack firewall (`ip`, `nft`), ending the connections of a
  lost member of a balanced name and writing its state take:
  `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW` (and
  `CAP_NET_BIND_SERVICE` for a port below 1024), `DevicePolicy=closed` with
  only `/dev/net/tun`, `ProtectSystem=strict` with `state_dir` writable, `ProtectHome=`,
  `PrivateTmp=`, the kernel's modules, logs, clock, hostname and control
  groups protected, no new privileges or namespaces, `AF_UNIX`,
  `AF_NETLINK`, `AF_INET` and `AF_INET6` only, `@system-service` system
  calls, and `UMask=0077`. Without `CAP_DAC_OVERRIDE` it reads and writes
  only what root owns, as the configuration, key and state are. It keeps
  `/proc/sys` writable (it turns IPv6 and the reverse-path filter off on
  its devices there), and has no `PrivateDevices=`, which would hide the
  TUN device. A mesh path under a home directory makes homes read-only
  instead of hidden, and one under `/tmp` turns `PrivateTmp=` off.

### `arsonist mesh status`

The mesh rewrites `state_dir/mesh/status.json` every second, readable only
by root, and removes it when it stops; `mesh status` reads it, with
`state_dir/mesh/directory.json`, rather than asking the mesh over a socket.
The file is there for any monitor that runs as root, reading it cannot
stall or slow the mesh, and a mesh that has stopped rewriting it is seen
for what it is: `mesh status` says how old the file is and warns past five
seconds. The cost is up to a second of staleness. Both files are root's
alone, since they name the peers' addresses, the networks and the members,
so only root runs `mesh status`.

For each peer host it shows the name and short EndpointId, the connection
state, the selected path (direct with the peer's address, or relay with the
relay's URL), its RTT and the largest packet it carries (and how often that
fell), the networks carried and those refused with the reason, how many
members the directory holds of it on each network, the packets sent,
received and re-segmented, and the packets dropped by reason: on receipt
(not IPv4, source outside the peer's block, destination outside this
host's block, network not carried), answered at once (no path, network not
carried, relay path on a direct network, no block holds the address,
fragmentation-needed), the device refusing a write, and those noq dropped
after the mesh queued them, from a full send buffer or when the path
switched. noq counts the latter itself; the former the mesh derives as
what it queued less what was sent or dropped on a switch, counted while
nothing waits in the buffer. Drops that belong to no peer (from the
device: not IPv4, in no network, to the host's own block, from outside its
block) are shown apart. Where the status names what carries a peer's
packets (the iroh carriage or kernel WireGuard), it is shown too, and
each warning about the host, such as a non-zero `all.rp_filter`, on a line
of its own under the first. After the peers it lists each balanced name with
its address on this host and each member it names, live or not and why:

```text
s3 on network s3: at 10.78.0.14 here
  garage.arson-1           not live: its ready check fails
  garage.arson-2           live
  garage.arson-3           not live: no path to arson-3
```

`--json` prints the file with `age_secs` and
each peer's `directory` counts added, and passes through fields it does
not know.

### `arsonist mesh check <network>`

The running mesh probes, not a second process: `mesh check` asks it on a
Unix socket, `state_dir/mesh/control.sock`, mode 0600 in a directory only
root enters, and the mesh answers only its own user. A second endpoint
with the host's key would put one EndpointId at two sockets, so that the
peer's iroh holds paths to both and the probe's die with it, and its hello
on the mesh's protocol, with a boot of its own, would replace the hosts'
connection. Probing from the running endpoint shares iroh's knowledge of
the peer's paths and leaves the hosts' connection alone.

- A probe is a connection under its own ALPN, `arsonist/mesh-check/1`. The
  peer exchanges hellos on it, so that the network's agreement is compared
  afresh, holds it until the checker closes it, and never installs it. The
  checker closes it only once the peer has acknowledged the whole of the
  checker's hello, waiting at most as long as for the peer's own: closed
  as soon as the checker has the peer's hello, a packet of its own not yet
  sent or lost leaves the peer's read failing at the close, which in the
  netns harness was a fifth of all probes. QUIC keeps what the peer has
  acknowledged readable after the close, and the acknowledgement is the
  transport's, so a peer of an older version is waited for no differently.
- For each other host the configuration's network lists, the mesh
  connects (10 s), exchanges hellos (5 s) and waits up to 5 s for a direct
  path when it first has a relay one, then reports a direct path with the
  peer's address and RTT, only a relay path with the relay's URL, or why
  neither: the running mesh's `[mesh.hosts]` does not list the host (the
  configuration changed since the mesh started); this host has no address
  and no relay for it and it has not connected; no answer in time; it
  refused this host, whose key its `[mesh.hosts]` does not list; the
  network's definitions differ, or one side lacks it; the TLS handshake
  failed (another key at its address, or a peer that takes no probes); or
  no listed relay is connected, with the relay's error where iroh reports
  one, such as a certificate that does not chain to `relay_ca`.
- A host with neither an address nor a relay for a peer still probes over
  the path the peer opened, if it did.
- From one host only its own pairs can be tested; running the check on
  each member host covers the network. It exits non-zero when a pair has no
  path the network may use, a relay path counting as none on a `direct`
  network. `--json` prints each pair's result, path and reason.

## Isolation

| From | To | Allowed |
|---|---|---|
| Unit | Network address:port | Only its `links` on that network |
| Member host (any unit) | Unit | Only the unit's `serve` ports, from that network's subnet |
| Builder slot, sandbox run | Any network | Never, on any host |
| Network | Builder slot, host, other networks | Never |
| Internet | Network | Never; networks are not published |

Two independent layers enforce each row: the nftables stack table on each
host, and the mesh's per-datagram checks. A compromised member host can
send only from its own block, only to served ports, and only on networks it
was granted.

## What this changes

- iroh enters arsonist, for traffic between hosts only. The `service-vms`
  decision rejected iroh for links on one host; that stays true, since
  same-host network traffic is routed locally.
- The Linux guest's init stops being the arsonist binary. Today every boot
  copies arsonist itself into its initramfs as `/init`; with iroh inside
  arsonist, that would put the mesh into every guest. Init becomes its own
  small static program, built and installed beside arsonist, sharing only
  the boot protocol with it (see "Guest init" below). This lands first.
- Published ports and stack links are unchanged. cicada can split one
  stack into `cicada`, `fdb` and `garage` on one host using a network
  instead of links, and move any of them to another host by changing
  addresses and host blocks, not the shape of the stack files.

## Alternatives considered

- **Per-port TCP proxies over iroh streams.** Carries no UDP, hides the
  client's address, and puts a proxy in every connection. Rejected.
- **IP over QUIC streams.** Reliable streams under TCP stall the inner
  connections on any loss. Rejected.
- **Terminating TCP at each host and carrying it on QUIC streams.** One
  congestion controller end to end, but connections to an unreachable peer
  would appear to succeed and then reset, and every connection gets a proxy.
  The offloaded packet carriage reaches the same throughput class without
  changing connection semantics. Rejected.
- **A fixed, conservative MTU (1140).** Never drops for size, but costs
  about 20% more packets on every path. Rejected for a path-following
  MTU.
- **WireGuard between hosts.** Sound, but needs its own key distribution,
  has no relay fallback or NAT traversal, and adds a second transport
  next to cicada's iroh. Rejected as the only data plane; used on
  jumbo-frame direct paths with iroh as its control plane.
- **Kernel WireGuard on every direct path.** One data plane for direct
  paths, but 25-30% slower than the carriage on 1500-byte paths at twice
  the CPU. Rejected.
- **A layer-2 bridge between hosts.** Rejected for the reasons in
  `service-vms`: units reach each other before any host rule applies.
- **A second NIC per network in each unit.** Cleaner separation inside the
  guest, but one more tap, MAC and Firecracker device per network.
  Deferred; a secondary address is enough for now.
- **Addresses written into stack files.** Every stack file would carry
  other hosts' addresses. Names under each host's identity, with addresses
  each host assigns in its own block, keep files portable without any
  agreement between hosts.

## Guest init

The Linux guest init moves to its own crate and binary, `arsonist-init`:
static, with no dependency on iroh, the registry client, TLS or anything
else only the host needs. It shares one small crate with arsonist for the
boot protocol (the guest configuration and stdio framing).

- The host boots the init at `firecracker.init`, which defaults to the
  installed `arsonist-init` beside the arsonist binary instead of
  `/proc/self/exe`. It still checks that the file is a static ELF.
- Host and init must speak the same protocol. Init carries a protocol
  version that the host reads before booting, and a mismatch refuses the
  boot rather than starting a guest that misreads its configuration.
- Releases and `arsonist setup` install both binaries. cicada's provisioner
  already passes an init path, so it ships `arsonist-init` with its own
  binary.
- The macOS and Windows guest agents are unchanged.

This changes rule `runtime.boot.static-init`, which today says the slot
uses its own executable as init.

## Rules

The contract is in [docs/spec/networks.md](../spec/networks.md), and the
guest init's in `runtime.boot.static-init` in
[docs/spec/runtime.md](../spec/runtime.md).

## Not covered

IPv6; updating a running unit's `/etc/hosts` when a peer's directory
changes (it takes effect at the unit's next boot); changing a running
unit's network membership without a restart; networks for builder slots.
