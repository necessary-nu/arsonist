# Stacks

A stack is a set of long-lived service VMs and one-shot jobs that an
application ships in one file, such as a control plane with its database
and object store. Arsonist runs each unit of a stack as its own
Firecracker VM, supervised by systemd, reachable only through the ports it
publishes and the links other units declare. The
[design](../design/stacks.md) describes the mechanics, and the
[service VM](../../plan/decisions/service-vms.md) and
[stack](../../plan/decisions/stacks.md) decisions record why.

## Stack files

> [spec:ars:def:stack.file]
> A stack is a named set of units that an application ships in one TOML
> file. A unit is either a service, which runs until stopped and restarts
> whenever it exits, or a job, which runs once to completion. Stack names
> and unit names follow the pool name syntax, and services and jobs share
> one namespace within their stack.

> [spec:ars:syn:stack.file.syntax+1]
> A stack file has a top-level `name` and at least one `[services.<name>]`
> or `[jobs.<name>]` table. Every unit sets `image` and may set `address`,
> `command`, `args`, `env`, `env_files`, `files`, `volumes`, `network`,
> `links`, `networks`, `after`, `vcpus`, `memory` and `scratch`. A service may also set
> `publish`, `ready` and `stop_timeout_secs`. `vcpus`, `memory` and
> `scratch` default to 2, 1 GiB and 4 GiB and are validated as a Linux
> pool's are. Unknown fields are errors. Relative host paths in `files` and
> `env_files` resolve against the stack file's directory. Values are
> literal: a stack file has no variable interpolation.

> [spec:ars:req:stack.file.command]
> A unit's argument list MUST be its `command` when set, and otherwise the
> image's OCI entrypoint followed by `args` when set or the image's OCI
> `cmd` when not. Its environment MUST be the image's entries, then `env`,
> then `env_files`, each file read fresh at every boot and trimmed of
> surrounding whitespace. Preparation MUST fail when the argument list is
> empty or an environment file is unreadable or empty.

> [spec:ars:req:stack.host+1]
> A host runs stacks with a Linux-capable backend (`firecracker` on Linux
> or `crabapple` on Apple silicon macOS) and a `[stacks]` table in its
> configuration. The table's `kernel` names the stack kernel image by
> `sha256` digest. Its `subnet`, `172.31.0.0/24` by default, MUST be
> aligned to a prefix length from 8 through 30 and MUST NOT overlap
> `network.subnet`. Its `uid_base`, 800000 by default, MUST leave one UID
> for each /30 block of the subnet without overlapping the UIDs of slots
> and sandbox runs. Loading the configuration MUST fail otherwise. On Linux
> hosts, because another program may run slots or sandbox runs on the same
> host from its own configuration, `stack up` MUST also refuse a subnet
> that overlaps an IPv4 address or route the host has outside stack taps.

> [spec:ars:req:stack.grants]
> A stack file is the application's request; the host configuration bounds
> it. `stack up` MUST refuse a stack that has no `[stacks.grants.<name>]`
> table, and MUST refuse one whose units publish a host port and protocol
> missing from the grant's `publish`, use `egress` when the grant's
> `egress` is not true, together exceed the grant's `vcpus`, `memory` or
> `volumes` totals, or name a host path in `files` or `env_files` that does
> not resolve, after following symbolic links, inside one of the grant's
> `paths`. Preparation MUST repeat the path check when it reads each file
> at boot.

> [spec:ars:req:stack.address]
> Each unit occupies one /30 block of `stacks.subnet`, with the host on the
> first usable address and the guest on the second, the tap
> `arsvc<block>` and the host UID `stacks.uid_base + block`. A unit that
> sets `address` MUST receive the block whose guest address it names; any
> other unit MUST receive the lowest free block when first registered.
> Arsonist MUST record each assignment in its state directory and keep it
> for as long as the unit stays registered, across restarts, image changes
> and edits to the stack. Registration MUST fail when an explicit address
> is not a guest address in the subnet or belongs to another unit.

## Network

> [spec:ars:req:stack.network.isolation+1]
> Arsonist MUST drop forwarded traffic between a unit's tap and any other
> tap or the mesh, and traffic from a unit's tap to the host, unless a
> published port, a link, a network's links and served ports, or the
> unit's network mode allows it, or it belongs to an established or related
> connection. It MUST drop traffic from a unit's tap whose IPv4 source is
> neither the unit's guest address nor one of its network addresses. Slots
> and sandbox runs MUST NOT reach a unit's guest or network addresses
> directly.

> [spec:ars:req:stack.network.modes+2]
> A unit's `network` is `none` by default, which lets it open connections
> only along its links and its networks' links. With `egress` it may also
> open connections to public unicast IPv4 destinations out of the uplink,
> masqueraded, and to published ports through the host's own addresses.
> Private, special-purpose and directly connected uplink networks MUST stay
> unreachable in both modes, other than the networks the unit joins along
> their links, and a unit's tap MUST carry no IPv6.

> [spec:ars:req:stack.network.reach]
> As an exception to stack.network.modes, a grant's `reach` lists IPv4
> networks that its stack's `egress` units may also open connections to
> though they are private or special-purpose, such as tailnet addresses.
> Arsonist MUST forward such a connection out of whichever device the host
> routes its destination by, masqueraded there, and MUST NOT let it reach
> the host's own addresses, a unit or a slot. The host configuration MUST
> be refused when a grant sets `reach` without `egress`, or names a `reach`
> network that overlaps a destination no guest may reach in any mode, such
> as loopback, link-local, multicast and broadcast addresses, or overlaps
> `network.subnet`, `stacks.subnet` or a network's subnet.

> [spec:ars:req:stack.network.publish+1]
> A service's `publish` entries have the form `[HOSTPORT:]PORT/PROTO`, with
> protocol `tcp`, `udp` or `tls`; an omitted host port equals the guest
> port. Arsonist MUST forward a new connection addressed to a local address
> of the host on a host port published as `tcp` or `udp` to the service's
> guest address and port, keeping the client's source address, when it
> arrives on the uplink, from a slot or sandbox run's tap, or from a unit in
> `egress` mode. A host port published as `tls` is a TCP port that several
> services may share, each reached by TLS server name. Registration MUST
> fail when two units on the host publish the same host port and protocol
> other than `tls`, when one unit publishes a host port twice, or when a
> host port is published as both `tcp` and `tls`.

> [spec:ars:req:stack.network.tls]
> Arsonist MUST accept a new connection to a host port published as `tls`
> on the same addresses and from the same sources as a `tcp` publish, read
> the TLS ClientHello it opens with, and pass the whole stream, the
> ClientHello included and unaltered, to the guest address and port of the
> service its server name picks, without terminating TLS. It MUST open that
> connection from the client's source address and port, so that the
> service sees the client as a `tcp` publish would show it, and carry both
> directions until each side closes its own. Under Encrypted Client Hello
> the server name is the outer, public one. It MUST close a connection
> without reaching any unit when the connection does not open with TLS
> handshake records holding a well-formed ClientHello, when the ClientHello
> is not whole within its first 16 KiB or within 10 seconds, or when its
> server name picks no service. It MUST bound the connections waiting for
> their ClientHello or their unit, in all and per client address. The
> process that reads ClientHellos MUST run in a network namespace of its
> own, as a user other than root with no capabilities but CAP_NET_RAW and
> CAP_NET_BIND_SERVICE, and the host MUST let it open connections to
> nothing but the guest ports of `tls` publishes. When `stack up`,
> `stack down` or `stack network up` change where server names lead, the
> change MUST take effect within five seconds and leave the connections
> already passed on in place.

> [spec:ars:req:stack.network.tls.reload]
> `systemctl reload arsonist-publish.service` MUST start the binary at the
> path the publish proxy was started from, with the proxy's arguments, in
> its network namespace, as its user and with its capabilities, and hand it
> the proxy's listening sockets. Once the new process listens, it MUST
> become the service's main process, and only then MUST the reload
> complete. The old process MUST then stop accepting, carry every
> connection it holds until each side has closed its own, and exit once the
> last has closed, or when the service stops. A reload MUST NOT close,
> reset or stall a connection open when it starts, and MUST NOT refuse,
> reset or close one that arrives while it runs. When the new process
> cannot start, or does not listen within 30 seconds, the old one MUST go
> on serving as before and the reload MUST complete. `arsonist install` and
> `stack up` MUST reload a running proxy whose binary has been replaced at
> that path, and restart it instead only when it cannot reload or was
> started from another path.

> [spec:ars:req:stack.network.tls.reverse-path]
> The publish proxy opens its connections to units from its clients'
> addresses, which do not route back through its veth. `stack publish wire`
> MUST turn the kernel's reverse-path filter off (`rp_filter` 0) on the
> host's side of the proxy's veth. Since the kernel applies the greater of
> a device's `rp_filter` and `net.ipv4.conf.all.rp_filter`, `stack publish
> wire` and `stack up` MUST warn while the latter is 1, strict, that tls
> publishes cannot reach their units.

> [spec:ars:req:stack.network.tls.strict-taps]
> A unit's answers to the publish proxy are routed to the proxy's veth by
> their mark, and a host that sets `src_valid_mark` has the kernel's
> reverse-path filter look their source up by that mark too. `stack publish
> wire` MUST have that lookup find the unit's own tap, so that a strict
> filter (`rp_filter` 1) on units' taps drops none of those answers. It MUST
> leave the taps' `rp_filter` and the host's `src_valid_mark` as they are,
> and what a unit sends from an address that is not its own MUST still be
> dropped. `stack network down` MUST remove what `wire` added.

> [spec:ars:req:stack.network.tls.names]
> Server names are the host's to give. A stack's grant MAY list, in
> `server_names`, the names each of its services answers to on its `tls`
> publishes, and MAY name, in `tls_default`, a service for each host port
> that takes a ClientHello naming no server or a name no service on that
> port answers to; without one such connections are closed. A name is a DNS
> name, or `*.` followed by a DNS name of at least two labels, which stands
> for any one label. Matching MUST ignore ASCII case and a trailing dot,
> and MUST prefer an exact name to a wildcard. Loading the configuration
> MUST fail when the host gives one name twice, when two grants name a
> default for one port, or when a grant names a default for a port its
> `publish` does not list as `tls`. `stack up` MUST refuse a service with a
> `tls` publish that its grant gives no server names and does not make that
> port's default.

> [spec:ars:req:stack.network.links]
> A unit's `links` table is keyed by services of the same stack. Each
> entry lists ports as `PORT/PROTO`, either directly or as `ports` beside
> optional host `names`. Arsonist MUST allow new connections from the
> unit's tap to the linked service's guest address on exactly the listed
> ports and protocols. Registration MUST fail when a link names a job or a
> unit outside the stack.

> [spec:ars:req:stack.network.rules]
> `stack network up` MUST enable IPv4 forwarding and generate the address
> translation, forwarding and source checks for every registered unit in
> the `ip arsonist_stacks` table, which only stack commands write. It MUST
> NOT read or write the slot table. `stack up` and `stack down` MUST
> replace the stack table whenever they change the registered units,
> published ports or links, leaving established connections in place. A
> unit MUST NOT boot while the stack table is absent.

## Guest

> [spec:ars:def:stack.identity]
> A unit's guest hostname is its unit name. Its `/etc/hosts` maps that name
> to the unit's own guest address, and maps each linked service's name and
> each of that link's `names` to the linked service's guest address. Its
> `/run/arsonist/vm.json` records the stack, unit, host, pinned image and
> kernel references and the Arsonist version. A unit in `egress` mode uses
> the host's resolvers; a unit in `none` mode has no nameserver.

> [spec:ars:req:stack.guest]
> Init in a unit MUST NOT start `dockerd` and MUST NOT expect a cache disk.
> It MUST run the unit's argument list as the image's OCI user in the
> image's working directory, deliver one SIGTERM to it on the first stop
> request, and reset the VM without the failure delay once it exits. A
> unit MUST NOT receive the host configuration's `[runner]` settings,
> shared `files`, cache paths or SSH agent.

> [spec:ars:req:stack.clock]
> Init MUST set a unit's clock from its host's before the unit's process
> starts, and compare the two every minute for as long as the unit runs,
> without needing a network. It MUST correct any difference it can tell
> from the comparison's own error: one of less than 128 ms gradually, so
> that the clock never runs backwards, and a larger one at once. A unit
> whose host does not answer MUST run all the same, on its own clock.

## Files and volumes

> [spec:ars:req:stack.files]
> Each `files` entry copies a host file or directory, read fresh at every
> boot, into the unit's guest memory and binds it read-only at its guest
> path. Every copied entry MUST belong to the entry's `owner`, written
> `UID:GID` and `0:0` by default. A file MUST have the entry's `mode` when
> set and the host file's permission bits otherwise; entries copied from a
> directory keep their host permission bits. Preparation MUST fail when a
> host path is missing.

> [spec:ars:req:stack.files.at-rest]
> The host copy of a unit's initramfs, which carries its files and
> environment, MUST belong to the unit's UID with mode 0400, and the
> supervisor MUST remove it once Firecracker reports the instance running.

> [spec:ars:req:stack.volumes]
> A unit's `volumes` entries name volumes of its own stack, stored as ext4
> images under the stack's state directory, apart from sandbox volumes and
> other stacks' volumes. Arsonist MUST create a missing volume at the
> entry's `size`, 1 GiB by default, and MUST hold an exclusive lock on each
> volume for the whole of a boot, so that no two VMs attach it at once.
> Init MUST give the volume's root directory the entry's `owner`, by
> default the image's OCI user, and `mode`, 0700 by default. A volume's
> contents MUST persist across restarts, image changes and `stack down`
> without `--volumes`.

> [spec:ars:req:stack.volumes.lock-lifetime]
> A boot MUST NOT attach a volume while a VM from an earlier boot that
> attached it can still write to it, even when that boot's supervisor
> ended without disposing of it.

> [spec:ars:req:stack.volumes.transfer]
> `stack volume export` MUST write a volume's raw image to a file or
> standard output. `stack volume import` MUST replace a volume from a raw
> image through a sibling temporary file with mode 0600 renamed into
> place. `stack volume rm` deletes a volume. All three MUST refuse while a
> boot holds the volume's lock. After creating a volume, the host MUST NOT
> mount, check or otherwise parse its filesystem.

## Images

> [spec:ars:req:stack.images]
> Every unit's `image` MUST name a `sha256` digest. Stacks MUST keep their
> converted images and kernels in their own store under the stacks state
> directory, under their own lock, apart from the images that pools and
> sandbox runs use. They MUST pull with the registry credentials in the
> host configuration's `images.auth_file`. Registration and `stack pull`
> MUST convert each pinned digest, and the `stacks.kernel` digest, that has
> no completed generation. A unit MUST boot the generations its image
> digest and the kernel digest name, and the store MUST keep exactly the
> generations that registered units and the kernel pin name.

> [spec:ars:req:stack.images.local]
> A unit's `image` MAY also name a locally loaded image published on the
> host by `arsonist build --load`, as `local/<name>[:<tag>]` or pinned to
> a built manifest digest as `local/<name>[:<tag>]@sha256:<64 hex>`.
> Registry images and `stacks.kernel` MUST still name a `sha256` digest.
> `stack up` and `stack pull` MUST resolve an unpinned `local/` reference
> to the host's current locally loaded generation for the stack's Linux
> platform, pin the registered unit to its `sha256` digest so subsequent
> `arsonist build --load` generations trigger restarts and overlap
> cutovers, and stage its verified Linux rootfs into the stacks store
> without contacting any registry. A local image missing for the stack's
> platform or lacking a Linux root filesystem MUST be refused.

## Lifecycle

> [spec:ars:def:stack.units]
> Each unit runs as the systemd instance
> `arsonist-stack@<stack>:<unit>.service`, whose start command runs
> `stack run <stack>:<unit>` and which requires and starts after
> `arsonist-stack-network.service`, the unit that runs `stack network up`. A
> service's instance always restarts, five seconds after its first exit and
> backing off to five minutes. A job's instance is a oneshot that stays
> active after a successful exit and never restarts. A unit's `after` list
> names units of its stack that it starts after: a service once it is
> ready, a job once it has completed successfully.

> [spec:ars:req:stack.after-gate]
> `stack run` MUST NOT boot a unit until every service in its `after` list
> is running and ready and every job in it has completed successfully. It
> waits while any is not, whatever systemd's ordering allowed, and a stop
> request ends the wait.

> [spec:ars:req:stack.lifecycle]
> `stack run` MUST boot one VM for the unit from fresh scratch over its
> pinned image, supervise it, and exit when the VM exits, reporting the
> guest process's exit status. On SIGTERM or SIGINT it MUST ask the guest
> to stop and, if the VM still runs after the service's
> `stop_timeout_secs` (30 by default), stop it by force. It MUST then
> remove the VM's tap, jail and volume locks before exiting. Unit jails
> MUST live under their own jailer base directory, and a unit MUST NOT boot
> while any process runs under its UID. While a VM runs, the
> supervisor MUST record its pinned image, kernel and unit definition, and
> it MUST remove the record on exit.

> [spec:ars:req:stack.ready]
> A service with `ready = { tcp = PORT }` is ready once the host can open a
> TCP connection to its guest address on that port. With
> `ready = { command = [...] }`, init runs the command as the unit's user
> every `interval_secs` (2 by default) until it exits zero, and the
> service is ready once it has. A service without `ready` is ready once
> its VM has started. A service that is not ready within `timeout_secs`
> (300 by default) MUST be stopped as a failed start.

The check of a service that a balanced name lists goes on after that
([spec:ars:req:network.balanced.live]).

> [spec:ars:req:stack.ready.attempt]
> Init MUST kill an attempt of a service's ready command that is still
> running after the ready table's `attempt_secs`, 10 by default, and count
> it as an attempt that failed, so that one hung attempt cannot hold back
> the attempts after it.

> [spec:ars:req:stack.logs]
> The guest process's standard output and standard error MUST reach the
> unit's journal through the boot-private vsock stdio channel, each stream
> in order. Its standard input is empty.

## Commands

> [spec:ars:req:stack.cli.up]
> `stack up` MUST read a stack file, `stack.toml` in the working directory
> unless `-f` names another, validate it against the host, record its
> resolved definition as the stack's registration, convert its pinned
> images, assign addresses, replace the firewall table and write the
> units. It MUST start every unit that is not running, restart every
> service whose resolved definition changed, and leave other running units
> alone. Units read only the registration, so edits to the file take
> effect at the next `stack up`. With `--wait` it MUST return only once
> every service is ready and every job has completed, and fail if a job
> fails or a service does not become ready.

> [spec:ars:req:stack.cli.down]
> `stack down` MUST stop a stack's units, each before the units in its
> `after` list, then remove their systemd units, firewall rules, address
> assignments and the stack's registration. It MUST keep the stack's
> volumes unless given `--volumes`.

> [spec:ars:req:stack.cli.ops]
> `stack ls` MUST list registered stacks. `stack ps` MUST show each unit's
> kind, systemd state, readiness, guest address, published ports and
> pinned image, and the image it runs when that differs. `stack logs`,
> `stack start`, `stack stop` and `stack restart` act on a stack's units
> through systemd. `stack pull` converts a stack file's images and
> `stack config` prints its resolved definition. `stack volume ls` MUST
> list a stack's volumes with their size and whether a boot holds them.

## Overlap deploys

> [spec:ars:syn:stack.deploy]
> A service MAY set `deploy` to `"replace"` (the default) or `"overlap"`.
> Jobs MUST NOT set `deploy`. A service with `deploy = "overlap"` MUST set
> `ready`, MUST NOT set `volumes`, MUST NOT set `address`, and MUST NOT
> pin a member `address` in `networks`. Host grants (`[stacks.grants]`)
> MUST validate steady-state `vcpus` and `memory` totals rather than
> doubling them for overlap windows.

> [spec:ars:req:stack.deploy.slots]
> An `overlap` service keeps its primary `/30` block (its stable guest
> address for same-stack links) and MUST reserve a second alternate `/30`
> block, tap and host UID in `addresses.json`, plus a standby member
> address in each joined network. Its two slots run as the systemd
> instances `arsonist-stack@<stack>:<unit>:a.service` and
> `arsonist-stack@<stack>:<unit>:b.service`, with only the active slot
> enabled for boot. `stack ps`, `stack logs`, `stack start`, `stack stop`,
> `stack restart` and `stack down` MUST act on the service transparently
> across its slots: `stack logs` reads both slots' journals, `stack ps`
> reports the active slot (and any staging slot), and `stack stop` and
> `stack down` stop every running slot.

> [spec:ars:req:stack.deploy.cutover]
> When `stack up` updates a running `overlap` service whose resolved
> definition changed, it MUST keep the active slot serving while starting
> the alternate slot with its outbound links, egress and network rules,
> and waiting for its `ready` check. If the alternate slot fails to start
> or become ready, `stack up` MUST stop and clean up the alternate slot,
> leave the active slot running and registered, and fail. Once the
> alternate slot is ready, `stack up` MUST atomically cut over inbound
> routing — `publish` TCP and UDP translations, `tls` server-name routes,
> same-stack `links` translations from the service's stable primary
> address to the active slot's guest address, and network directory and
> balanced liveness — so new connections reach the new slot while open
> connections drain on the old slot through conntrack and open proxy
> streams. After cutover, `stack up` MUST stop the old slot (respecting
> `stop_timeout_secs`), disable it, and record the new slot as active. Any
> leftover inactive or staging slot from an interrupted `stack up` MUST be
> stopped and cleaned up on the next `stack up` or `stack down`.

## Releases and rollback

> [spec:ars:def:stack.release]
> A stack release is an immutable monotonically numbered record stored under
> the stack's state directory on every successful `stack up`, capturing the
> timestamp, resolved stack definition (excluding plaintext secret contents),
> pinned image digests, and deploy strategy.

> [spec:ars:req:stack.release.history]
> Every successful `stack up` MUST persist a new release record before
> advancing the stack's active release pointer, retain at least the configured
> history limit (default 10), and allow listing retained releases and diffing
> any two releases via `arsonist stack releases`, `arsonist stack diff`, and
> the remote control API.

> [spec:ars:req:stack.release.rollback]
> `arsonist stack rollback <stack> [release]` (and `POST
> /v1/stacks/<name>/rollback`) MUST re-register the target retained release's
> resolved definition and pinned image digests and apply it through the
> stack's normal deploy path (including `deploy = "overlap"` when configured),
> refusing rollback if the target release exceeds current host grants or
> references an unavailable image digest.

## Interactive guest exec

> [spec:ars:req:stack.exec.grant+1]
> Interactive command execution inside a running stack unit MUST be denied by
> default and permitted ONLY when the host's `[stacks.grants.<name>]` grant
> sets `allow_exec = true`. Every exec session MUST emit start and end audit
> records to the host journal carrying caller identity, stack, unit, and
> command.

> [spec:ars:req:stack.exec.pty]
> `arsonist stack exec` (and the remote streaming exec endpoint) MUST allocate
> a PTY inside the running unit's microVM via `arsonist-init` over the
> boot-private transport (`AF_VSOCK` on Linux, Link on macOS), forwarding
> bidirectional terminal bytes, window-size updates (`SIGWINCH`), and exit
> status without interfering with the unit's serial log stream.

> [spec:ars:req:stack.exec.lifecycle]
> Closing the caller's exec stream MUST deliver `SIGHUP` followed by `SIGTERM`
> to the exec session's process group without stopping the unit's primary
> service process. When the unit stops or its old slot drains during an
> overlap cutover, active exec sessions on that slot MUST be closed cleanly.

## Tailscale exposure

> [spec:ars:syn:stack.tailscale+1]
> A host's `[stacks.grants.<name>]` grant MAY declare `tailscale` exposure
> entries mapping a unit's published local port to a tailnet HTTPS path or TCP
> port, with an optional `funnel = true` flag (default `false`).

> [spec:ars:req:stack.tailscale.serve]
> Registering, updating, or tearing down a stack with declared `tailscale`
> grants MUST reconcile the corresponding `tailscale serve` (or `tailscale
> funnel` when `funnel = true`) routes on the host and remove them on `stack
> down`, refusing registration when a declared route conflicts with another
> stack's route.

> [spec:ars:req:stack.tailscale.isolation]
> Exposing a unit via `tailscale serve` or Funnel MUST NOT relax the unit's
> outbound network isolation: the unit's guest tap MUST remain blocked from
> `100.64.0.0/10` and host tailnet addresses unless explicitly granted by
> `[spec:ars:req:stack.network.reach]` or `egress-reach`.
