# On-demand sandboxes

Alongside looping CI slots, Arsonist runs single-use ephemeral microVMs on
demand — one VM per caller request, destroyed on exit — for multi-tenant
workloads such as hosted ACP agent runs. The [design](../design/sandbox.md)
describes the wire protocols and backend mechanics.

## Execution lifecycle

> [spec:ars:req:sandbox.run]
> An on-demand run MUST boot a fresh microVM on the configured backend
> (Firecracker on Linux or Crabapple on macOS) using a dynamically leased
> slot index, UID and /30 subnet block that do not overlap any configured
> static slot or concurrent run. The run MUST accept per-run `image`,
> `command`, `env`, `files`, `volumes`, `bridges`, `network` and `timeout`
> settings, propagate the guest process's exit code to the caller, deliver
> one graceful SIGTERM on cancellation or timeout before forcing power-off,
> and dispose of the VM, network, bridges, volume locks and boot directory
> before releasing the slot lease.

> [spec:ars:req:sandbox.jails]
> A sandbox run's jail MUST NOT share a path with any slot's jail,
> whatever names the configured pools have.

> [spec:ars:req:sandbox.run.unreported-exit]
> A run whose guest process never reports an exit status, because init
> failed before starting it or the VM ended first, MUST fail rather than
> report success, and init MUST report a failure to start the process
> over the stdio channel without waiting out the failure delay.

## Streaming stdio

> [spec:ars:req:sandbox.stdio+1]
> When an on-demand run enables streaming stdio, the host and guest MUST
> carry stdin, stdout and stderr between the caller and the guest process
> over the boot-private channel (`AF_VSOCK` for Linux guests on Firecracker
> or Crabapple; the guest Link for macOS guests). The transport MUST
> preserve byte order, propagate stdin EOF as half-close without aborting
> stdout/stderr, bound in-flight memory with backpressure, and flush
> remaining output before reporting the guest process's exit status.

## Named per-tenant volumes

> [spec:ars:req:sandbox.volumes+1]
> Arsonist MUST manage named persistent volumes under `state_dir/volumes`,
> accepting only path-safe names (lowercase ASCII letters, digits, hyphens
> and underscores, up to 64 bytes). Each volume MUST be an isolated ext4
> image for Linux guests, APFS image for macOS guests, or NTFS image for
> Windows guests—dispatched by guest platform rather than host OS—held
> under an exclusive advisory lock for the duration of a run so concurrent
> runs MUST NOT mount the same volume simultaneously. Mounting a volume at
> a configured guest path MUST preserve writes across runs for that volume
> only. Arsonist MUST support listing and deleting volumes, refusing to
> delete a volume held by an active run.

## Scoped host-service bridges

> [spec:ars:req:sandbox.bridges+1]
> An on-demand run MAY declare host-service bridges that expose a named
> host Unix socket or loopback TCP endpoint inside the guest at a guest
> Unix socket or loopback TCP port, carried over `AF_VSOCK` for Linux
> guests on Firecracker or Crabapple or the guest Link for macOS guests.
> Each bridge MUST target only an endpoint permitted by the host's
> configured bridge allowlist, MUST remain unreachable from other runs, and
> MUST be revoked and closed when the run ends.

## Per-run network policy

> [spec:ars:req:sandbox.network]
> An on-demand run MUST enforce one of three network modes on both Linux
> and macOS: `none` (no outbound network connectivity; all egress dropped),
> `egress` (uplink internet only, with the host, other slots, loopback and
> broadcast denied), or `allowlist` (default-deny egress except explicitly
> permitted IPv4 CIDRs and resolved allowlisted hostnames, still denying
> the host, other slots, loopback and broadcast).

## Local daemon and CLI

> [spec:ars:req:sandbox.daemon]
> `arsonist serve` MUST expose a local Unix-socket HTTP/NDJSON API for
> creating and streaming on-demand runs, cancelling active runs, and
> listing or deleting named volumes, enforcing configured socket
> permissions and peer-UID access control so unprivileged services can
> launch hardware-isolated VMs without root. `arsonist run` and
> `arsonist volume` MUST provide a CLI covering the same operations,
> connecting to the daemon socket when configured or running directly when
> invoked with sufficient privileges.

> [spec:ars:req:sandbox.daemon.trust-domain]
> Daemon authorization MUST use an explicit trust model. A shared-administrator
> mode MAY expose all runs and volumes to every permitted peer only when the
> configuration declares those peers mutually trusted. Otherwise each run,
> volume and mutating operation MUST be bound to the authenticated peer UID or
> SID and inaccessible to other non-system principals. Merely listing multiple
> allowed UIDs, SIDs or groups MUST NOT silently establish a shared tenant
> boundary.

> [spec:ars:req:sandbox.daemon.admission]
> The Unix-socket and Windows named-pipe servers MUST bound concurrent request
> and streaming handlers, apply a finite deadline while reading the request
> line, headers and body, and refuse excess connections before allocating an
> unbounded operating-system thread. A completed, rejected or disconnected
> request and every closed framed stream MUST release its admission capacity.

> [spec:ars:req:sandbox.daemon.pipe-identity]
> On Windows the daemon MUST create its named pipe as the pipe's first
> instance, refusing to start when the name already exists, MUST keep a
> listening instance at all times so that no other process can create
> one, and MUST reject remote clients. The CLI MUST connect at
> identification level, so that a server cannot act as the caller, and
> MUST give up on a response that does not arrive within a bounded time.

> [spec:ars:req:sandbox.daemon.server-identity]
> Before it sends any part of a request, the CLI MUST verify that the
> daemon end of the connection belongs to the daemon's account, and MUST
> refuse to send otherwise. On Windows the pipe's server process MUST run
> as LocalSystem or as an elevated administrator; on Unix the socket's
> peer MUST be root or the user the daemon is configured to run as.

> [spec:ars:req:sandbox.daemon.socket-group]
> On Linux and macOS, `[sandbox] socket_group`, a group name or numeric
> gid, MAY name the group that owns the daemon's socket, which keeps mode
> 0660. The daemon MUST refuse to start when that group does not exist or
> cannot reach the socket through its directory. Peer-UID admission MUST
> apply unchanged.

## Daemon API for unprivileged clients

> [spec:ars:req:sandbox.daemon.api-version]
> `GET /v1/health` MUST report the daemon's API version, an integer raised
> on every incompatible change, and the oldest client API version it still
> serves. The client library MUST refuse a daemon whose API version it does
> not support, before sending anything else.

> [spec:ars:req:sandbox.daemon.readiness]
> `GET /v1/health` MUST report whether the backend can boot a run now, and
> name each problem that prevents it: the backend's host check, the kernel
> and guest init it would use with their generation and protocol version,
> the run limit and the runs active, and the per-run vCPU, memory and
> scratch limits.

> [spec:ars:req:sandbox.daemon.images]
> `POST /v1/images/pull` MUST pull and convert an image reference with the
> host's registry credentials and return the pinned reference it converted,
> and `GET /v1/images` MUST list installed images. When `[sandbox] images`
> lists reference patterns, pulls and runs of any other reference MUST be
> refused. A run's `started` event MUST carry the pinned image and kernel
> references the run booted.

> [spec:ars:req:sandbox.run.labels]
> A run request MAY carry `labels`, a bounded map of short strings that the
> daemon returns unchanged in the `started` event and in run listings, so
> that a client can match runs to its own records.

> [spec:ars:req:sandbox.run.scratch]
> A run request MAY set `scratch_mib`, which MUST NOT exceed the sandbox
> configuration's scratch size.

> [spec:ars:req:sandbox.run.secrets-at-rest+1]
> No daemon call or log line MAY reveal a run's environment or inline files.
> The host copy of a Linux run's initramfs MUST be readable only by root and
> the run's UID, and MUST be removed once the VM reports running
> (Firecracker enters `Running`, or Crabapple finishes starting the VM).

> [spec:ars:req:sandbox.run.ssh-agent-grant]
> A run MUST receive the host's SSH signing agent only when its peer is
> listed in `[sandbox] ssh_agent_peers` or is a system principal, so that
> other peers of a shared daemon cannot sign with the host's key.

> [spec:ars:req:sandbox.run.detach]
> A run request MAY set `detach`. A detached run MUST survive its client
> disconnecting, keep its events in a bounded buffer, and let its owner
> re-attach with `GET /v1/runs/<id>/events?from=<n>` from event number `n`.
> A run without `detach` is cancelled when its client disconnects.

> [spec:ars:def:sandbox.client]
> The `arsonist-client` crate holds the daemon's wire types and a client
> for its Unix socket and Windows named pipe that checks the server's
> identity and API version before sending a request. It does not depend on
> the arsonist crate.
