# Stacks: design

The [spec](../spec/stacks.md) defines the contract. This describes how the
Linux host implements it on Firecracker, reusing the slot boot path, the
sandbox's vsock stdio and the image store.

## Architecture

```text
stack file (shipped by the application)
  │  arsonist stack up -f stack.toml
  ▼
registration  state_dir/stacks/<stack>/stack.json   (resolved, absolute paths)
  ├─ address assignments   state_dir/stacks/addresses.json  (host-wide)
  ├─ images and kernel     state_dir/stacks/images.store/    (stacks' own store)
  ├─ nftables              ip arsonist_stacks table, stacks only
  └─ systemd               arsonist-stack-network.service
                           arsonist-stack@<stack>:<unit>.service + drop-in
                             └─ arsonist stack run <stack>:<unit>
                                  ├─ waits for the pinned generation
                                  │  and for the units in its `after` list
                                  ├─ locks the unit's volumes
                                  ├─ jail, scratch, initramfs, tap arsvc<block>
                                  ├─ Firecracker via the jailer, as the unit's UID
                                  ├─ vsock: guest stdout/stderr → journal,
                                  │         readiness, exit status, the time
                                  └─ on exit: tap, jail, locks removed;
                                       systemd restarts services
```

A unit is a slot-shaped boot with a different source of settings: the
registration instead of a pool, its own address space instead of
`network.subnet`, and one boot per supervisor process instead of a loop.
systemd does the restarting and the backoff, so a unit's journal shows
every boot and every exit.

## Host configuration

```toml
# /etc/arsonist/config.toml
[stacks]
kernel = "ghcr.io/necessary-nu/arsonist-kernel@sha256:…"
subnet = "172.31.0.0/24"   # 64 units; must not overlap network.subnet
uid_base = 800000          # 800000..800063 for this subnet

[stacks.grants.cicada]
publish = ["80/tcp", "443/tcp", "8433/tcp", "4433/udp", "4434/udp"]
paths = ["/etc/cicada", "/opt/cicada/bundle"]
egress = true
vcpus = 12
memory = "16G"
volumes = "400G"

[images]
auth_file = "/etc/arsonist/auth.json"   # the default; pools use it too
```

A stack file comes from the application, but `stack up` runs as root, so
the host grants each stack by name what it may claim: host ports to
publish, host directories its `files` and `env_files` may read from (checked
after resolving symbolic links, at `stack up` and again at every boot),
whether any unit may use `egress`, and totals for vCPUs, memory and volume
sizes. `stack up` refuses a stack without a grant or beyond it. The grant
also gives the server names a stack's services answer to on ports they
publish by server name ([Publishing by server name](#publishing-by-server-name)),
and the private networks its `egress` units may reach besides public ones
(`reach`, for example `["100.88.89.55"]` for a secrets store on a tailnet).
The host configuration refuses a `reach` without `egress = true`, and one
that overlaps a destination no guest may reach, `network.subnet`,
`stacks.subnet` or a network's subnet.

A host with a `[stacks]` table needs no pools. Stacks need the Firecracker
backend. The kernel is pinned like unit images, so a stack's kernel changes
only when its pin does, whatever kernel the host's slots boot.

Private images pull with the credentials in `images.auth_file`, a Docker
`config.json`. `arsonist auth login ghcr.io -u USER` adds an entry, reading
the token from standard input and writing the file with mode 0600.

## A stack file

cicada's control plane, as its bundle would ship it:

```toml
name = "cicada"

[services.fdb]
image = "docker.io/foundationdb/foundationdb:7.4.8@sha256:35659bf5…"
address = "172.31.0.2"           # fixed: cluster files name it
memory = "4G"
env = { FDB_NETWORKING_MODE = "container", FDB_PORT = "4500" }
volumes = [{ name = "fdb-data", guest = "/var/fdb/data", size = "50G" }]
ready = { tcp = 4500 }

[services.garage]
image = "docker.io/dxflrs/garage:v2.1.0@sha256:…"
command = ["/garage", "-c", "/etc/garage.toml", "server"]
files = [{ host = "garage.toml", guest = "/etc/garage.toml", mode = 0o400 }]
volumes = [
  { name = "garage-meta", guest = "/var/lib/garage/meta", size = "4G" },
  { name = "garage-data", guest = "/var/lib/garage/data", size = "100G" },
]
ready = { tcp = 3903 }

[services.server]
image = "ghcr.io/divvun/cicada-server@sha256:…"
network = "egress"
vcpus = 4
memory = "4G"
publish = ["80/tcp", "8433/tcp", "4433/udp", "4434/udp"]
links = { fdb = ["4500/tcp"], garage = ["3900/tcp", "3903/tcp"] }
after = ["fdb", "garage"]
files = [
  { host = "/etc/cicada/secrets/admin_token", guest = "/run/secrets/admin_token", owner = "10001:10001", mode = 0o400 },
]
volumes = [{ name = "server-state", guest = "/var/lib/cicada", owner = "10001:10001" }]
ready = { tcp = 8433 }
stop_timeout_secs = 60

[services.ui]
image = "ghcr.io/divvun/cicada-ui@sha256:…"
publish = ["443/tcp"]
links = { server = { ports = ["8433/tcp"], names = ["ci.example.org"] } }
after = ["server"]
```

Relative host paths (`garage.toml`) resolve against the stack file's
directory when `stack up` registers it. The registration records absolute
paths; the files themselves are read at every boot, so replacing a secret
and restarting the unit rotates it.

TOML's `0o400` is an integer literal, so modes are written in octal without
quoting.

## Addresses

Every unit, job or service, gets one /30 of `stacks.subnet`: the host on
`.1`, the guest on `.2` of the block, tap `arsvc<block>`, host UID
`uid_base + block`. Blocks are assigned on first registration and kept in
`state_dir/stacks/addresses.json` under the stacks lock, so editing a stack
or adding units never moves an existing unit. `address` pins a unit to a
block explicitly, for addresses that other configuration names, such as a
FoundationDB cluster file.

A guest's `/etc/hosts` maps its own unit name to its own address (Docker's
convention, which FoundationDB's image relies on through `hostname -i`) and
each linked service's name and extra `names` to that service's address.
Nothing else resolves: a unit cannot look up a service it has no link to.

## Firewall

Stack rules live in their own table, `ip arsonist_stacks`, which only
`stack network up`, `stack up` and `stack down` write, each replacing it
whole. Replacing the table keeps conntrack, so established connections
survive. The slot table, `ip arsonist`, belongs to whatever runs the slots,
and stack commands never touch it. Sketch, for the stack above with the
uplink `vmbr0`:

```text
table ip arsonist_stacks
chain sources {               # type filter hook prerouting priority raw
  iifname "arsvc*" fib saddr . iif oif missing drop
  iifname "arsvc*" ip saddr & 0.0.0.3 != 0.0.0.2 drop
  iifname "arsvc*" iifname . ip saddr != { "arsvc0" . 172.31.0.2, ... } drop
}
chain publish {               # type nat hook prerouting priority dstnat
  iifname { "vmbr0", "arsonist*", "arsvc*" } fib daddr type local
    tcp dport 80 dnat to 172.31.0.10:80             # server
  ... udp dport 4433 dnat to 172.31.0.10:4433
  ... tcp dport 443 dnat to 172.31.0.14:443         # ui
}
chain forward {               # type filter hook forward priority filter
  ip saddr 172.31.0.0/24 iifname != "arsvc*" drop
  ip daddr 172.31.0.0/24 oifname != "arsvc*" drop
  oifname "arsvc*" iifname != { "arsmesh0", "arswg0" } fib saddr . iif oif missing drop
  iifname "arsvc*" ct state established,related accept
  oifname "arsvc*" ct state established,related accept
  iifname "arsvc2" oifname "arsvc0" ip daddr 172.31.0.2 tcp dport 4500 ct state new accept
  iifname "arsvc2" oifname "arsvc1" ip daddr 172.31.0.6 tcp dport { 3900, 3903 } ct state new accept
  iifname "arsvc3" oifname "arsvc2" ip daddr 172.31.0.10 tcp dport 8433 ct state new accept
  iifname { "vmbr0", "arsonist*", "arsvc2" } oifname "arsvc2"   # egress units only
    ip daddr 172.31.0.10 tcp dport { 80, 8433 } ct status dnat accept
  ...
  iifname "arsvc*" ip daddr { <special>, 172.31.0.0/24 } drop
  iifname "arsvc2" ip daddr <reach> oifname != { "arsvc*", "arsonist*",
    "arsmesh0", "arswg0" } ct state new accept           # server: its reach
  iifname "arsvc*" ip daddr { <private>, <uplink networks> } drop
  iifname "arsvc2" oifname "vmbr0" ct state new accept   # server: egress
  iifname "arsvc*" drop
  oifname "arsvc*" drop
}
chain input {
  iifname "arsvc*" ct state established,related accept
  iifname "arsvc*" drop
}
chain postrouting {
  oifname "vmbr0" ip saddr 172.31.0.10 masquerade   # egress units only
  ip saddr 172.31.0.10 ip daddr <reach> masquerade   # out of any device
}
```

The source check runs before conntrack, as the slot table's does, and
also binds each registered unit's tap to its guest address, so a tap that
no registered unit owns sends nothing. The forward chain's first three
rules apply to every packet, established or not: a source in the stacks
subnet must come from a unit's tap, a destination in it must leave through
one, so that a connection translated to a unit whose tap is down is not
routed out of the uplink, and whatever a unit receives must arrive where
its source routes back to. Without the last, anyone who can put packets on
the uplink could send to a published port under a unit's or a slot's
address, and the service's answers would reach that unit or slot as
replies. What the mesh's devices bring is checked by the networks'
isolation instead ([stack-networks.md](stack-networks.md)), whose sources
may route back through the other mesh device while a pair of hosts
switches between them. `stack network down` refuses while any `arsvc` tap exists, since
without the table a unit would reach the host, other units and the uplink
unchecked.

Published ports match only the host's own addresses arriving on the uplink
or a tap, so a builder slot that dials the control plane's public name is
translated to the service like an outside client. The host routes both
sides, so no source translation is needed for that hairpin, and the
service sees the slot's own address. A builder that dials the service's
guest address directly, as iroh may try among an endpoint's local
addresses, is dropped and falls back to the public one.

Every base chain on a hook sees every packet, and a drop in any table is
final, while an accept only ends its own chain. So the slot table must not
drop traffic between slot taps and `arsvc*` taps, or the hairpin dies
there whatever the stack table says:

```text
table ip arsonist   # the slot table
  iifname "arsonist*" oifname "arsvc*" ct status dnat accept
  iifname "arsvc*" oifname "arsonist*" ct status dnat ct state established,related accept
  iifname "arsonist*" oifname != "vmbr0" drop
  oifname "arsonist*" iifname != "vmbr0" drop
```

Only connections the stack table translated pass the slot table, so a slot
that dials a unit's guest address is dropped there even if the stack table
is missing. The stack table then checks the translated connection against
the published ports a second time. A unit refuses to boot while the stack table is absent,
so an `arsvc` tap never exists without the rules that confine it.

Egress units reach public unicast IPv4 only: the stack table drops their
traffic to private, special-purpose and directly connected uplink networks,
as the slot rules do for builders, and unit taps have IPv6 disabled. The
one exception is their grant's `reach`, accepted between the special drop
and the private one. It may leave by any device but a tap or the mesh's,
since a tailnet's addresses route out of `tailscale0` (Tailscale's table
52), not the uplink, and the postrouting chain masquerades it there. The
host's own addresses on that device, its tailnet address included, reach
the input chain instead, which takes nothing new from a unit's tap.

Published ports are IPv4 only. The host itself reaches units at their guest
addresses; DNAT does not apply to traffic the host originates.

## Publishing by server name

A `PORT/tls` publish is a TCP port several services share, in one stack or
across stacks, each reached by the server name in the TLS ClientHello that
opens a connection. cicada's UI and its iroh relay both answer on 443, each
with its own certificate from Let's Encrypt, while the relay's QUIC stays a
plain `udp` publish and port 80 a plain `tcp` one to the server:

```toml
# stack.toml, as cicada ships it
[services.ui]
publish = ["443/tls"]

[services.relay]
publish = ["443:3340/tls", "7842/udp"]

[services.server]
publish = ["80/tcp", "8433/tcp"]
```

```toml
# /etc/arsonist/config.toml, as the operator fills it in
[stacks.grants.cicada]
publish = ["80/tcp", "443/tls", "7842/udp", "8433/tcp"]
server_names = { ui = ["ci.example.com"], relay = ["relay.ci.example.com"] }
tls_default = { 443 = "ui" }
```

Server names are the deployment's, so they live in the host configuration
beside the ports, not in the stack file, as network names do
([dec:ars:network-names]). A name is exact, or `*.` and a name of at least
two labels, standing for one label: `*.example.com` takes
`a.example.com` but neither `example.com` nor `a.b.example.com`. Names
match whatever their ASCII case, an exact name before a wildcard, and one
name belongs to one service on the whole host; loading the configuration
fails otherwise, so `stack up` never meets two units claiming one name. A
port's default, at most one on the host, takes a ClientHello naming no
server or a name nobody on that port answers to; without one, such
connections are closed. `stack up` refuses a service with a `tls` publish
that has no server names and is not its port's default, since nothing could
reach it. A host port is either `tcp` or `tls`, never both.

### The publish proxy

`arsonist-publish.service` runs `stack publish run`, the publish proxy,
while any registered stack publishes a tls port: `stack up` writes, enables
and starts it, and `stack down` stops and removes it with the last tls
publish. It reads a connection's first bytes, the TLS records holding its
ClientHello, takes the `host_name` from its `server_name` extension (under
Encrypted Client Hello, the outer, public name), opens a connection to the
unit the name picks, writes the bytes it read, and then moves everything
both ways with splice(2) until each side has closed its half. It never
terminates TLS: the unit gets the ClientHello as the client sent it, holds
its own keys and does its own ACME. TLS-ALPN-01's validation handshake is a
ClientHello naming the domain with ALPN `acme-tls/1`, so it reaches the
unit that answers to the domain like any other.

The proxy closes a connection without reaching a unit when:

- its first record is not a handshake record, or the handshake is not a
  well-formed ClientHello: a length running past its end, a second
  `server_name`, a second host name, an extension twice;
- the ClientHello is not whole within its first 16 KiB, record headers
  included, or within 10 seconds;
- its name picks no unit, on a port with no default;
- the unit does not accept within 10 seconds.

At most 1024 connections wait for their ClientHello or their unit at once,
64 of them from one client address; a connection beyond either limit is
closed as it is accepted. A minute's refusals are counted in one line of
the journal.

### Where the proxy runs

The proxy runs in a network namespace of its own, joined to the host by a
veth whose host side is named and addressed like a unit's tap, in a /30
block of `stacks.subnet` the proxy keeps from the first tls publish on
(`addresses.json`'s `publish`). To the firewall it is one more unit: the
publish chain translates a new connection to a tls host port on the host's
own addresses to the proxy's address, keeping the port, from the same
places a `tcp` publish takes, and the forward chain lets it through from
the uplink, slot and sandbox taps and `egress` units. So a builder slot
reaches `ci.example.com:443` through the slot table's existing exception
for translated connections to `arsvc` taps, nothing of the host but its
forwarding sees the connection, and the proxy, which parses what any
client sends, has no host network to reach.

```text
host (arsonist_stacks)                       proxy's namespace
  publish:  tcp dport { 443 } dnat to 172.31.0.14
  forward:  vmbr0, arsonist*, egress taps -> arsvc3, ct status dnat
            arsvc3 -> arsvc1 172.31.0.6 tcp dport 443        eth0 172.31.0.14/30
            arsvc3 -> arsvc2 172.31.0.10 tcp dport 3340      default via 172.31.0.13
  sources:  arsvc3 may send as anyone to those two           rule iif eth0 lookup 1443
  steer:    new from arsvc3: ct mark |= 0x20000000           table 1443:
            replies on arsvc*: mark |= 0x20000000              local 0.0.0.0/0 dev lo
  rule 1442: iif arsvc3 fwmark 0x20000000/0x20000000 lookup main
  rule 1443: fwmark 0x20000000/0x20000000 lookup 1443
  table 1443: default via 172.31.0.14 dev arsvc3
```

The proxy opens its connection to the unit with IP_TRANSPARENT, bound to
the client's address and port, so the unit sees the client exactly as a
`tcp` publish's translation shows it; should that port be taken, as when
one client reaches two of the host's addresses from one port, the kernel
picks another. The unit's answers are addressed to the client, and the
host's routes would send them towards it. So the stack table marks every
connection the proxy opens, in conntrack, and every answer to one, and the
rule at preference 1443 routes marked packets to the proxy's veth. In the
proxy's namespace every packet arriving on its veth is delivered locally,
where the kernel finds the proxy's socket by its four addresses and ports.
The sources chain lets the proxy's veth send under any address, but only to
the tls units' guest addresses and ports; the forward chain's reverse-path
check passes it for the same reason; and nothing else from it is accepted,
so a proxy that went wrong could at most open connections to those ports.

The kernel's own reverse-path filter (`rp_filter`) would drop the proxy's
connections if strict on the host's side of the veth: they arrive there
from clients' addresses, which route back out of the uplink, a slot's tap
or an `egress` unit's tap. `stack publish wire` writes 0 there, as the mesh
does on its devices, and nothing else on the path needs it off: strict on
the uplink, the slot taps or inside the proxy's namespace drops nothing of
it, and loose (systemd's default, 2) passes all of it. The kernel applies
the greater of a device's value and `net.ipv4.conf.all.rp_filter`, the
host's, which arsonist leaves alone; while that is 1, strict, the proxy's
connections are dropped whatever the veth's value, and `stack publish
wire` and `stack up` say so.

The units' own taps may be strict. On a host that sets
`net.ipv4.conf.all.src_valid_mark`, as Tailscale does, the filter looks up
the way back to a unit with the mark its answer carries. Table 1443 would name the proxy's veth, which is not where
the answer came in, and the filter would drop it. The rule at preference
1442 sends that lookup to the main table instead, which names the unit's
tap. It matches `iif` the proxy's veth because the kernel makes the lookup
for a forwarded packet as if from the device the packet leaves by; `iif lo`,
which stands for the host's own lookups, does not match it. No packet from
the veth carries the mark, so the rule routes no traffic. A unit that sends
from an address not its own is still dropped, by the filter and by the
stack table.

The routing table lives in `state_dir/stacks/publish/routes.json`, which
`stack up`, `stack down` and `stack network up` rewrite under the stacks
lock whenever they load the firewall, from the registrations and the
grants as the configuration has them then. A unit whose grant has since
lost its names is left out, and the journal says so. The proxy looks at the
file's inode, size and modification time every second and rereads it on a
change, or every 30 seconds in any case; it swaps the table, opens
listeners for new ports and closes those for ports gone. A connection it
has passed on is two sockets and two pipes in a task of its own, which
nothing in a reload touches.

```ini
# arsonist-publish.service
[Service]
Type=notify
NotifyAccess=exec
ExecStart=/usr/local/bin/arsonist --config /etc/arsonist/config.toml stack publish run --routes /run/arsonist-publish
ExecStartPost=+/usr/local/bin/arsonist --config /etc/arsonist/config.toml stack publish wire $MAINPID
ExecReload=/usr/local/bin/arsonist --config /etc/arsonist/config.toml stack publish reload $MAINPID
Restart=always
PrivateNetwork=yes
DynamicUser=yes
BindReadOnlyPaths=/var/lib/arsonist/stacks/publish:/run/arsonist-publish
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_INET AF_UNIX
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
...
```

systemd makes the namespace (`PrivateNetwork=`), and `stack publish wire`,
which the `+` runs as root outside the sandbox, makes the veth into it and
the routes, under the stacks lock and only while the stack table is loaded,
as a unit's tap is made. The `+` lifts the service's user, capabilities and
file system sandbox but not its network namespace, so `wire` starts in the
proxy's namespace and first moves to the host's: PID 1's, unless
`ARSONIST_HOST_NETNS` names another, as the root acceptance harness does.
It refuses when that is the proxy's own. The proxy runs as a user of
its own with two capabilities, both of which act only in its namespace:
CAP_NET_RAW for IP_TRANSPARENT and CAP_NET_BIND_SERVICE for ports below
1024. It reads nothing but its routes, bound read-only into its namespace,
and writes nothing. When it exits, its namespace goes, and the veth and the
route with it; the rule stays until the next `wire` or `stack network down`.
While the veth exists, `stack network down` refuses, as it does for a
unit's tap.

### Reloading the proxy

An upgrade replaces the proxy without cutting a connection or refusing
one. `systemctl reload arsonist-publish.service` runs `stack publish
reload $MAINPID`, which tells systemd the service is reloading
(`RELOADING=1`), waits until systemd has taken that in, and sends the
proxy SIGUSR2. The proxy:

1. starts its successor: the binary at the path it was itself started
   from, which is ExecStart's, with its own arguments. On an upgrade its
   own binary is the deleted file `/proc/self/exe` still names, and the
   path holds the new one. The successor is forked twice, so that its
   parent is systemd, and inherits the proxy's network namespace, its
   dynamic user, its two ambient capabilities, `no_new_privs` and its
   seccomp filter;
2. hands it its listening sockets themselves, named in
   `ARSONIST_PUBLISH_LISTENERS`, and a pipe, named in
   `ARSONIST_PUBLISH_READY`. The successor reads its routes, takes the
   sockets for the ports they route, binds any others, starts accepting,
   and writes its process ID and `ready` to the pipe. Until then both
   accept from the same sockets;
3. sends `MAINPID=` the successor's and `READY=1`, which ends the reload,
   and waits until systemd has taken that in;
4. closes its own copies of the sockets and carries the connections it
   holds, pending or passed on, until both sides of each have closed, then
   exits. SIGTERM, as a stop sends every process of the service, ends it
   at once.

A successor that exits before it listens, or does not listen within 30
seconds and is killed, leaves the proxy serving as before; it says why in
the journal and ends the reload with `READY=1`. A SIGUSR2 during a reload,
or to a process already replaced, is ignored.

`NotifyAccess=exec` admits the reload command's notification and the main
process's, and no other: the successor reports to the proxy, not to
systemd, until it is the main process itself. A stop during a reload kills
the reload command if it still runs, and the command exits 0 at SIGTERM so
that the unit stops clean rather than failed. A stop that arrives before
the command has set up its handler, while systemd still starts it, leaves
the unit failed; `systemctl reset-failed` or the next start clears that.
`Type=notify-reload` with
`ReloadSignal=SIGUSR2` would leave no command to kill, but it needs systemd
253; Debian 12 has 252 and Ubuntu 22.04 249, which would ignore that
`Type=` and run the proxy with no reload at all.

The successor gets the sockets rather than binding its own beside them
with SO_REUSEPORT. Closing one socket of a SO_REUSEPORT group resets the
connections still waiting in its accept queue: in an experiment, 32
clients connecting in a loop across twenty handoffs saw 603 resets in
50180 connections. `net.ipv4.tcp_migrate_req` (Linux 5.14 on) moves them
to another socket of the group instead, and lost none, but a socket handed
on has no queue of its own to lose and needs no setting in the proxy's
namespace. The netns test reloads and upgrades the proxy while clients
connect in a loop and loses none; twenty reloads in a row under 32 such
clients lost none of 6352 connections.

A reload changes the process, not the unit: settings of the unit other
than the binary take effect at its next start. `stack up` and `arsonist
install` rewrite the unit, enable it, and then compare the running proxy
with their own binary. A proxy that runs another file at the same path is
reloaded. One that runs another path, or that does not catch SIGUSR2,
because it predates reloading and would die of it, is restarted, and the
connections it carries are cut; they say which and why.

## Sharing a host with another Arsonist

On ci-vmhost, cicada's provisioner runs its builders as sandbox runs
through Arsonist built in as a library, from its own configuration and at
whatever revision cicada pins, while the host's `arsonist` binary runs the
control plane's stack. The two share a kernel, a state directory and
nftables, so each keeps to its own:

| Resource | Slots and sandbox runs | Stacks |
|---|---|---|
| nftables | `ip arsonist`, `arsonist_slot_*` | `ip arsonist_stacks`, and `ip arsonist_balance`, which the mesh writes |
| taps | `arsonist<n>` | `arsvc<n>` |
| subnet (default) | 172.30.0.0/16 | 172.31.0.0/24 |
| host UIDs (default) | 900000 up | 800000 up |
| images and kernel | `state_dir/images`, `state_dir/kernel`, `images.lock` | `state_dir/stacks/images.store`, its own lock |
| jails | `state_dir/jail/` | `state_dir/stacks/<stack>/jail/` |
| volumes | `state_dir/volumes/` | `state_dir/stacks/<stack>/volumes/` |

Neither side's conversion, `current` links or retention can reach the
other's images, so a revision that knows nothing of stacks cannot prune
one. The slot side needs one change, the tap exception above, before
builders can reach a stack on the same host through its published ports;
from that revision on, the two can be upgraded independently.

The host binary cannot read the provisioner's configuration, so it cannot
check the other side's ranges when it loads its own. Instead `stack up`
refuses a stack subnet that overlaps any address or route the host already
has outside stack taps, and a unit refuses to boot while any process runs
under its UID.

## Systemd units

`stack up` writes one template, the network unit and a drop-in per unit,
and enables every instance and the network unit in
`multi-user.target.wants`, so that units come back after a reboot:

```ini
# arsonist-stack@.service
[Unit]
Description=arsonist: stack unit %i
Requires=arsonist-stack-network.service
After=arsonist-stack-network.service

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/bin/arsonist --config /etc/arsonist/config.toml stack run %i
Restart=always
RestartSec=5
RestartSteps=6
RestartMaxDelaySec=300
KillMode=mixed
TimeoutStartSec=infinity
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target

# arsonist-stack@cicada:server.service.d/stack.conf
[Unit]
Wants=arsonist-stack@cicada:fdb.service arsonist-stack@cicada:garage.service
After=arsonist-stack@cicada:fdb.service arsonist-stack@cicada:garage.service

[Service]
TimeoutStopSec=90
```

Stack and unit names are lowercase letters, digits and hyphens, all valid
in a unit name, so instance names need no escaping. The template passes
the instance on as `%i`, as written; `%I` would unescape each hyphen into
a slash. (`systemd-analyze verify` reads a colon in a file argument as an
alias, so verify an instance with `--instance=cicada:server` and the
template's path.) `RestartSteps=` and `RestartMaxDelaySec=` need systemd
254 or later; older versions ignore them and restart every five seconds.
`SuccessExitStatus=143` makes a graceful stop a success, while a forced
stop (137) and a service stopped for not being ready in time (69) stay
failures.

A job's drop-in sets `Type=oneshot`, `RemainAfterExit=yes` and
`Restart=no`; units that list it in `after` get `Requires=` as well as
`After=`, so they start only once it has succeeded, and systemd stops and
restarts them with it. A service in `after` gets `Wants=` and `After=`:
because services are `Type=notify` and the supervisor sends `READY=1`
only when the service is ready, `After=` waits for readiness, and a
dependent keeps running while its dependency restarts. A job runs again
at every boot of the host, before the units that require it, so jobs must
be idempotent, as `garage layout apply --version 1` is.

`After=` orders start jobs and no more: when a wanted service's start
fails, as one stopped for not being ready in time does, systemd runs the
dependent's start job anyway, and a start with
`--job-mode=ignore-dependencies` skips the ordering altogether. So the
supervisor gates the boot itself (step 1 below): it asks systemd for the
state of every unit in the `after` list and boots only once each service
is `active/running`, which a notify service is only after `READY=1`, and
each job is `active/exited` with result `success`. Until then the
dependent stays `activating`, asks again every second, and logs what it
waits for when the wait begins and whenever that changes. A stop request
ends the wait. The ordering still does the work on the usual path, where
the supervisor finds its dependencies ready at the first look.

systemd orders the stops of one transaction in reverse `After=` order,
but `systemctl stop a b` queues one transaction per unit, and the first
may begin before the next is queued. So `stack down`, `stack stop` and
every restart stop units in waves, each wave only once the one before has
stopped: first the units no other unit starts after, so that the server
stops before the database. Stopping or restarting a job stops or restarts
the units that require it too, as systemd would.

`TimeoutStopSec` is `stop_timeout_secs` plus 30 seconds: the supervisor
forces the VM off at the unit's timeout and still has time to dispose of
it before systemd's own SIGKILL.

`arsonist install` reconciles only `arsonist@<slot>.service`, so it never
disables or removes stack units.

## Commands

`stack up` takes the stacks lock to validate the file against its grant,
the host's addresses and routes and other stacks' published ports, assign
addresses, save the registration and reload the firewall; if the firewall
does not load, it puts the previous registration and addresses back. It
then stops and removes units the file no longer lists, converts the
stack's images, prunes the store to what registered units pin, writes and
enables the units, and reads each unit's running record under the lock
and its state from systemd. It starts every unit that is not running,
and restarts a service whose running record holds another definition
hash, or that waits out its restart delay, since a start would wait for
the delay. Units named on the command line limit what starts and
restarts; the whole file is still registered. Starts are queued without
blocking, so systemd orders them; `--wait` then polls systemd until every
named service is active, which a notify service is only once ready, and
every named job is active, which a oneshot that stays active is only
after a successful exit. It fails as soon as a unit fails, exits and
waits to restart, or lies inactive with nothing queued, as a unit whose
required job failed does.

`stack down` stops the units in waves, refuses to go on while any
supervisor still holds a unit's run lock, disables the units and removes
their drop-ins, then under the lock releases the addresses, removes the
registration, running records and jails, reloads the firewall and prunes
the store. Volumes stay unless `--volumes`.

`stack ps` reads systemd's view of each unit, its address assignment and
its running record: readiness is systemd's active state, and the image a
unit runs shows when its record names another than the registration
pins. `stack logs` reads the journal of one instance, or of
`arsonist-stack@<stack>:*.service` with each line marked by its unit.
`stack config` prints the resolved definition as TOML, host paths made
absolute and defaults filled in; `stack pull` converts its images without
registering it, though the next prune removes what no registered unit
pins.

## Boot and lifecycle

`stack run <stack>:<unit>` reads the registration, never the stack file:

1. Wait, interruptibly, for the generations the unit's image digest and
   the kernel pin name in the stacks' own store, then until every service
   in its `after` list is ready and every job in it has completed
   successfully, as systemd reports them.
2. Lock each volume, creating a missing one at its size, and wait while
   the VM of an earlier boot may still write one (see
   [Volumes and backup](#volumes-and-backup)). Check that the stack table
   exists and no process runs under the unit's UID.
3. Build a jail under `state_dir/stacks/<stack>/jail/` with the kernel,
   rootfs and volumes hard-linked in and a fresh scratch disk; write the
   initramfs, owned by the unit's UID, mode 0400.
4. Bring up `arsvc<block>`, start the jailer as the unit's UID with the
   unit's run lock as its standard input, and once the Firecracker API
   reports the instance running, unlink the initramfs.
5. Accept the guest's stdio connection on vsock and copy stdout and stderr
   to the supervisor's own, which is the unit's journal. Write
   `state_dir/stacks/<stack>/units/<unit>/running.json` with the pinned
   image, kernel and definition hash.
6. Probe readiness, then `READY=1` to systemd.
7. On SIGTERM: Ctrl-Alt-Del through the API, which init turns into one
   SIGTERM to the main process. At `stop_timeout_secs`, kill Firecracker.
8. On VM exit: remove the tap, jail, running record and locks, and exit
   with the guest process's status.

Steps 1 to 4 run under the stacks lock, from reading the registration
until the tap is up, so that `stack network down` cannot remove the table
and no prune can remove the pinned generations in between. A second
SIGTERM forces the VM off at once; a unit without `stop_timeout_secs`,
every job among them, is forced off after 30 seconds.

Each unit has one supervisor: `stack run` holds
`state_dir/stacks/<stack>/units/<unit>/run.lock` throughout, taking it
under the stacks lock without waiting, and writes a fresh id for the boot
to `boot.id` beside it. The jailer closes every inherited descriptor but
standard input, output and error, and passes them on to Firecracker, so
the supervisor hands the jailer another descriptor of the run lock as its
standard input. A `flock` belongs to the open file description, so the
lock stays held until the supervisor and its Firecracker have both
exited, however the supervisor ended. The file stays empty, since
Firecracker reads its standard input as the serial console's: like
`/dev/null`, an empty regular file is neither polled nor gives the guest
anything but end of file. `running.json` counts only while the run lock is
held, so a record a killed supervisor left behind is never read as a
running VM once its Firecracker is gone too:

```json
{
  "image": "ghcr.io/divvun/cicada-server@sha256:…",
  "kernel": "ghcr.io/necessary-nu/arsonist-kernel@sha256:…",
  "definition": "sha256:…",
  "booted_at_unix": 1765360000
}
```

`definition` hashes the unit's kind and its resolved definition as the
registration holds it, so `stack up` restarts a service when the hash of
its new registration differs. `stack run` exits with the status the guest
reported. Without one it exits 143 after a stop request, 137 after forcing
the VM off, and 1 otherwise; a service stopped because it was not ready in
time exits 69, whatever its process reported.

Every line of guest output, the process's through vsock and the console's
through Firecracker, reaches the journal whole and after the supervisor's
own `<6>` priority prefix, so that a guest cannot log at a priority of its
choosing, such as an emergency journald would broadcast to every
terminal.

Guest init runs the unit's process without dockerd or a cache disk, binds
the files read-only from `/run/arsonist/files` (tmpfs), sets each
volume's root to its owner and mode, and resets the VM as soon as the
process exits: systemd's backoff, not a guest delay, paces restarts.
Children the process leaves behind may hold its output open, so init
waits at most two seconds for the output to end, then reports the exit
status, stops whatever is left and resets.

## The clock

A guest's kernel reads the host's clock at boot and counts for itself from
then on. NTP corrects the host's clock and not the guest's, so a unit left
alone falls behind: between 0.8 and 2 seconds a day on the three hosts
where it was measured. A unit runs for weeks, and Garage, for one, decides
by timestamp which of two writes wins.

So init follows the host's clock. It connects to vsock port 1019, writes a
byte for each question, and the supervisor answers each with its own time.
Init takes the host to have read its clock halfway between question and
answer, which is wrong by at most half the time the answer took, and of
five answers believes the fastest. It leaves alone a difference smaller
than that error. It does this once before the unit's process starts, when
it just sets the clock, and every minute from then on. It then makes up a
difference of less than 128 ms, ntpd's limit too, with `adjtime`: the
kernel runs the clock up to 0.5 ms a second faster or slower, and never
backwards. A larger one means that the host's clock was set, or that a Mac
slept, and is corrected at once.

The kernel can read a KVM host's clock itself, as `/dev/ptp0`, but only on
a host that keeps time from the TSC. A host that is a VM itself often keeps
it from kvm-clock, and Virtualization.framework offers nothing like it. An
NTP client would need a way out of the unit's network, and room in an image
that is not ours.

The VMs of builders and sandboxes do not follow the host's clock, since
they end with their job.

## Readiness

`ready = { tcp = PORT }` is probed by the supervisor connecting to the
guest address every `interval_secs`. `ready = { command = [...] }` is run
by init inside the guest as the unit's user, one attempt at a time, every
`interval_secs`; init reports success on vsock port 1021, so the command
needs no network path to the host. Each attempt leads its own process
group, and one still running after `attempt_secs` (10 seconds unless set;
only the command form takes it) is killed with its whole group and counts
as failed, so a hung check cannot hold back the attempts after it. A
service without `ready` is ready once Firecracker reports the instance
running. A service that is not ready within `timeout_secs`, 300 seconds
without `ready`, is stopped as a failed start, and systemd restarts it.
The check of a service that a [balanced name](stack-networks.md#balanced-names)
lists goes on for as long as the service runs.
Jobs send no readiness: a oneshot is done when its process exits.

## Images

Stack images and the stack kernel name digests and live in the stacks'
own store, `state_dir/stacks/images.store/<ref>/<hex>/`, converted under the
stacks' own lock by the same conversion code pools use. There is no
`current` link: a unit boots the generation its digest names and nothing
else, so an image changes only when `stack up` registers a new digest.
The store keeps exactly the generations registered units and the kernel
pin name; a running boot's hard links keep its files alive after its
generation is removed.

## Volumes and backup

Stack volumes live in `state_dir/stacks/<stack>/volumes/<name>.img`, with a
lock file beside each, both mode 0600, under directories only root can
traverse. The sandbox daemon's volume API cannot name them.

A boot holds each volume's lock until it has disposed of its VM. A
supervisor killed outright, by SIGKILL or the OOM killer, cannot: its
locks go with it at once, while its Firecracker runs on until systemd
stops what is left of the unit, which acceptance measured at up to 60
milliseconds. Two units that share a volume would then have the next one
attach it while the earlier VM can still write it. So each boot, once it
holds every one of its volumes' locks, writes its unit and boot id into
each lock file, and a boot or volume command that takes a volume's lock
also asks whether the boot the file names may still run its VM: whether
that unit's run lock is held, under that boot's id. A boot waits,
checking every 200 milliseconds, and logs once what it waits for;
`stack volume export`, `import` and `rm` refuse; `stack volume ls` shows
the volume in use. A record left behind with no process, after a crash or
a reboot, holds nothing, since no one holds the run lock; nor does one
whose unit has booted again since, since the run lock then carries
another id. No VM can attach the volume while its lock is held, so a VM
found gone stays gone until the boot that found it is done.

A cold backup:

```sh
arsonist stack stop cicada
arsonist stack volume export cicada fdb-data | age -r "$RECIPIENT" > fdb-data.img.age
arsonist stack volume export cicada garage-meta | age -r "$RECIPIENT" > garage-meta.img.age
...
arsonist stack start cicada
```

Export writes the raw ext4 image: sparse when written to a file, every
byte when written to a pipe. Import reads one back into a temporary file
and renames it into place, leaving blocks of zeros as holes:

```sh
age -d -i "$KEY" fdb-data.img.age | arsonist stack volume import cicada fdb-data
```

Neither mounts or checks the filesystem, so the host kernel and host tools
never parse what a guest wrote; only the next guest kernel does. Import
refuses only input that cannot be a disk image at all, empty or not whole
512-byte sectors. Init finds a volume by the ext4 label its name gives it,
which an image keeps through export and import, so an image restores into
a volume of the same name.

## Overlap deploys

Stateless services that need zero-downtime updates opt in with
`deploy = "overlap"` alongside a `ready` check and no `volumes` or pinned
addresses. Rather than stopping the live VM before booting the new one,
the service holds two `/30` blocks (and two systemd instances,
`arsonist-stack@<stack>:<unit>:a.service` and `:b.service`) and swaps
between them:

1. **Stage.** While the active slot (`a` or `b`) keeps serving, `stack up`
   boots the alternate slot on its own `/30` block, tap and UID with
   outbound rules (links, egress, joined networks) so it can warm up and
   run its `ready` check. If it fails or times out, `stack up` stops and
   cleans up the alternate slot and leaves the active slot untouched.
2. **Cutover.** Once the alternate slot is ready, `stack up` replaces
   `ip arsonist_stacks` and `tls_routes` atomically so new connections
   reach the new slot:
   - `publish` TCP/UDP DNAT rules target the new slot's guest IP.
   - `tls` server-name routes in `arsonist-publish.service` target the new
     slot's guest IP; open proxy streams stay attached to the old slot.
   - Same-stack `links` keep resolving the service's stable primary
     address in callers' `/etc/hosts`; when slot `b` is active, a
     prerouting DNAT rule on the linked callers' taps translates new
     connections for the primary address to slot `b`'s guest IP while
     existing conntrack entries drain on slot `a`.
   - Network directory announcements and balanced liveness flip to the
     new slot.
3. **Drain.** `stack up` stops the old slot with `SIGTERM` (honoring
   `stop_timeout_secs`), disables its systemd instance, removes its
   firewall rules, and records the new slot as active.

Host grants check steady-state `vcpus` and `memory` totals, allowing the
brief overlap peak during cutover.

## Compared with docker compose

| Compose | Stack file |
|---|---|
| `image: name:tag@sha256:…` | `image`, digest required |
| `build:` | none; images come from a registry |
| `environment`, `env_file` | `env`, `env_files` (one variable per file) |
| `secrets`, read-only bind mounts | `files`, with `owner` and `mode` |
| named volumes | `volumes`, private to the stack, one VM at a time |
| `ports` | `publish` |
| networks, service DNS | `links`, `/etc/hosts` for linked services only |
| `depends_on` with conditions | `after`: services ready, jobs completed |
| `healthcheck`, `up --wait` | `ready`, `stack up --wait` |
| `restart: unless-stopped` | services always restart; jobs never |
| one-shot containers | `[jobs.<name>]` |
| `${VAR:-default}` | none |
| `exec` | none |
| a volume two running containers share | none |

## Not covered

IPv6, server names for UDP or QUIC publishes, growing a volume in place, restarting a service that stops answering
its readiness check, links between hosts, running a command in a running
unit, and stacks on macOS ([dec:ars:macos-linux-guests]).
