# On-demand sandboxes: design

The [spec](../spec/sandbox.md) defines the contract. This describes how
Firecracker (Linux), Crabapple (macOS), and Arrowslit (Windows) implement it
while sharing the same slot isolation model as CI pools.

## Architecture

```text
caller (Doop server / CLI `arsonist run`)
  │  Unix socket / Windows overlapped named pipe (HTTP + NDJSON / stdio frames)
  ▼
arsonist serve                                  (root / host service / SYSTEM)
  ├─ leases ephemeral slot index (above static pools)
  ├─ acquires exclusive lock on requested tenant volume(s)
  ├─ enforces network mode (none / egress / allowlist)
  ├─ opens scoped host-service bridges (e.g. Doop /acp/mcp/:id)
  └─ boots Firecracker (Linux), Crabapple (macOS), or Arrowslit (Windows)
       ├─ vsock (Linux) / Link TCP (macOS) / HCS pipes or AF_HYPERV (Windows):
       │    • stdio stream (stdin/stdout/stderr + exit code)
       │    • scoped host-service bridge connections
       └─ guest runs OCI USER/WORKDIR command, then VM is destroyed
```

A multi-tenant service such as Doop's hosted ACP workers runs unprivileged,
speaks to `arsonist serve` over a permission-restricted Unix socket, and
gets one hardware-isolated VM per agent run:

- **Streaming ACP over stdio**: the caller pipes JSON-RPC messages over
  stdin/stdout directly into `agy acp` / `claude-agent-acp` / `codex-acp` /
  `vibe-acp` inside the guest.
- **Per-user credential isolation**: each tenant has a named volume
  (`instance` or `user_<sha256>`), exclusively locked per run and mounted
  at the tenant's profile home; deleting a user account calls the volume
  delete endpoint.
- **Scoped MCP callback**: a host-service bridge exposes only Doop's
  loopback HTTP endpoint at a guest loopback port (for example
  `127.0.0.1:4400`), so the guest reaches `/acp/mcp/:id` without any
  general host or LAN network access.

## Slot lease allocation

Configured `[pools.*]` occupy slot indices `0 .. static_count`. An
optional `[sandbox]` config table reserves `max_concurrent` dynamic slot
indices starting at `static_count` (validated against `network.subnet` and
`uid_base` at config load, using the same `/30` subnet and `uid_base + idx`
scheme as static slots). Each active on-demand run leases one free dynamic
index and releases it only after disposal completes.

A lease is named `sandbox-<n>`, which is also the name of a slot in a pool
called `sandbox`, so the name alone cannot keep a run's files off a slot's.
Every path a lease name picks lives under `<state_dir>/sandbox/`, which no
slot path enters: the Firecracker jailer base directory `sandbox/jail`, the
Windows and windows-kvm boot directories `sandbox/boots/<lease>`, and the
macOS ssh-agent sockets `sandbox/run/<lease>.ssh-agent.sock`. Slots keep
theirs under `jail`, `boots`, `jails` and `run`.

## Wire framing for stdio and bridges

- **Linux (Firecracker vsock)**:
  - Port `1022`: SSH agent bridge (existing).
  - Port `1023`: Stdio stream (length-prefixed frames: `Stdin(bytes)`,
    `StdinEof`, `Stdout(bytes)`, `Stderr(bytes)`, `Exit(i32)`).
  - Port `1024 + i`: Scoped host-service bridge `i` (raw byte relay,
    identical to `ssh_agent`).
- **macOS (Crabapple Link)**:
  - Port `27222`: Control connection (existing, extended with optional
    stdio/bridge descriptors in `Job` and bridge-open requests in `ToHost`).
  - Port `27223`: SSH agent bridge (existing).
  - Port `27224`: Stdio stream (same length-prefixed frames as Linux).
  - Port `27225`: Scoped host-service bridges (guest requests bridge `i`
    over control, host dials `27225` and carries the connection to host
    bridge `i`, matching the existing local-network-privacy direction).

- **Windows (Arrowslit)**:
  - `windows-container`: `arrowslit` executes the workload via HCS
    `HcsCreateProcess`, streams stdout/stderr/stdin concurrently over the HCS
    process pipes, sends `HcsModifyProcess` `CloseHandle` `StdIn` on host stdin
    EOF, and returns the exact guest process exit code.
  - `windows-hyperv` (`AF_HYPERV`, `HV_GUID_VSOCK_TEMPLATE`):
    - Port `1021`: Control connection (`ToGuest` / `ToHost`).
    - Port `1022`: OpenBao SSH agent bridge (`\\.\pipe\openssh-ssh-agent`).
    - Port `1023`: Stdio stream (same length-prefixed frames as Linux/macOS).
    - Port `1024 + i`: Scoped host-service bridge `i`.

All backends share the framing codec in a single portable module.

On Linux, init opens the stdio stream as soon as it has read the boot's
config, so a failure before the process starts reaches the caller as the
process's own: the reason on `Stderr`, then `Exit(127)` for a command not
found, `Exit(126)` for one that could not be started (not executable, or
no such working directory), and `Exit(1)` for any other failure in init.
The VM then resets without the 60 s delay a slot waits. A run that ends
with no `Exit` frame fails with an error unless it was cancelled or timed
out (143, or 137 once forced off), whatever Firecracker's own exit status.

On Windows the same statuses hold. The `windows-hyperv` and `windows-kvm`
guest reports a job it could not start with the reason on `Stderr` and
`Exit` over the stdio stream, then `Exited` over control: 127 for a
command not found, 126 for one that could not be started, 1 for any other
failure before the start. `arrowslit` exits 127 or 126 the same way when
`HcsCreateProcess` cannot start a `windows-container` process, with the
reason on its standard error. A `windows-hyperv` or `windows-kvm` run
whose guest never reported fails as on Linux, whatever `arrowslit`'s or
QEMU's own exit status, once the host has waited a moment for a report
still on its way.

## Named per-tenant volumes

Volumes live under `<state_dir>/volumes/`:

- `<name>.img` (ext4 on Linux, raw APFS on macOS) or `<name>.vhdx` (NTFS VHDX on Windows)
- `<name>.lock` (advisory `flock(LOCK_EX | LOCK_NB)` on Unix, or `CreateFileW` with `dwShareMode = 0` on Windows, held for the run)

Those are the shared volumes, which system principals, trusted peers and
in-process callers mount. A daemon peer in its own trust domain keeps its
volumes in `<state_dir>/volumes/peers/<tenant>/` (`uid-<n>`, or the user
SID on Windows), the same layout one level down, so two peers can use the
same volume name without either reaching the other's.

On Linux, each requested volume is hard-linked into the Firecracker jail
with label `arsonist-vol-<i:02>` and bind-mounted at the requested guest
path. On macOS, Crabapple's `Config` accepts additional disk paths attached
as virtio block devices, and `arsonist macos-guest` links each mounted
volume's writable `data` directory to the requested guest path. On Windows,
per-tenant NTFS VHDX volumes are ACL-scoped to `NT VIRTUAL MACHINE\<VM-GUID>`
and hot-attached over virtual SCSI (`windows-hyperv`) or mapped into the
container (`windows-container`).

## Network modes

- **`none`**:
  - Linux: omit the Firecracker NIC / TAP entirely.
  - macOS: keep the Link for control/stdio/bridges only, with `uplink = None`
    so every non-gateway frame is dropped.
  - Windows: omit the HNS endpoint and synthetic NIC entirely.
- **`egress`** (default): identical to each platform's slot isolation
  (nftables on Linux, `smoltcp` uplink on macOS, HNS NAT + VFP ACLs on Windows).
- **`allowlist`**:
  - Allowed destinations are IPv4 CIDRs and/or hostnames resolved on the
    host at boot (or refreshed through the Link's DNS responder on macOS).
  - Linux: per-slot nftables forward chain permitting only the resolved
    IPv4 set on that slot's TAP, dropping everything else (still excluding
    host, subnet, loopback, broadcast).
  - macOS: `Uplink` checks `allows()` AND membership in the run's allowed
    CIDR/IP set before opening any host TCP/UDP socket.
  - Windows: per-endpoint HNS VFP ACLs with a low-priority outbound deny-all
    (`0.0.0.0/0`) and higher-priority outbound allow rules only for the
    resolved IPv4 CIDRs/IPs (still denying host, sibling slots, loopback,
    link-local, and broadcast).

## Local daemon API (`arsonist serve`)

Listens on a configured Unix domain socket on Linux/macOS (default
`/run/arsonist/daemon.sock`, mode `0660`, optional allowed peer UIDs checked
via `SO_PEERCRED` / `LOCAL_PEERCRED`) or an SDDL-protected `FILE_FLAG_OVERLAPPED`
full-duplex named pipe on Windows (default `\\.\pipe\arsonist`, allowing
`SYSTEM`, `Administrators`, and configured `allowed_sids`).

On Linux and macOS `[sandbox] socket_group`, a group name or gid, gives the
socket to that group, still mode `0660`, so that an unprivileged client in it
connects without a setgid socket directory. The daemon binds the socket in a
fresh `0700` directory beside its path, sets its group and mode there and
renames it into place, so no client finds it with the umask's mode or the
daemon's own group; missing directories on the way are created `0755`. The
daemon refuses to start when the group does not exist, when it may not give
the socket to it (it is neither root nor a member), or when a directory above
the socket, as written or with its links resolved, lets neither that group
nor others search it: only the directory's group and other bits count.
Peer-UID admission is unchanged, so a member of the group whose UID
`allowed_uids` does not list is still refused. Windows configurations may not
set `socket_group`: the pipe's DACL comes from `allowed_sids`.

Its routes:

- `GET /v1/health` — the daemon's API version, readiness and capacity
  (below).
- `GET /v1/runs` — the active runs the caller may see.
- `POST /v1/runs` — request JSON (`image`, `command`, `env`, `files`,
  `volumes`, `bridges`, `network`, `timeout_secs`, `vcpus`, `memory_mib`,
  `scratch_mib`, `labels`); streams NDJSON events (`started` with the run's
  `id`, `labels` and the pinned `image` and `kernel` it boots, `stdout`,
  `stderr`, `exited`, `error`) or upgrades to
  bidirectional framed stdio for interactive runs (like ACP), whose `101`
  carries the `started` event as JSON in `X-Arsonist-Started` beside
  `X-Arsonist-Run-Id`.
  Either answer begins only once the run has started: the `200` head goes
  with the `started` event, the `101` names the run, and a run refused
  before it starts is answered `503` (no slot or stream free), `409` (a
  volume in use) or `400`.
- `GET /v1/runs/{id}/events?from=n` — re-attaches to a detached run the
  caller started, streaming its NDJSON events from number `n` (below).
- `POST /v1/runs/{id}/cancel` — drains (SIGTERM) or forces (`?force=1`).
- `POST /v1/images/pull` — `{"reference": "…"}`; pulls and converts it with
  the host's registry credentials and answers `{"reference", "pinned",
  "changed", "kernel"}` (below).
- `GET /v1/images` — the installed images: `reference`, `pinned`, `local`.
- `GET /v1/volumes` — lists named volumes and sizes.
- `DELETE /v1/volumes/{name}` — removes an unlocked volume (`409 Conflict`
  if held by an active run).

The socket and the pipe serve the same routes (`daemon/routes.rs`); only
accepting a connection and identifying its peer differ. A request's head
may not exceed 64 KiB however its lines end, nor its body 16 MiB.

### Versions, readiness and capacity

`GET /v1/health` answers:

```json
{"ok": true, "version": "0.1.0", "api_version": 2, "min_client_api_version": 1,
 "active_runs": 0, "ready": false,
 "problems": [{"check": "kernel", "message": "... is not converted yet: run `arsonist images pull`"}],
 "backend": {"name": "firecracker",
             "kernel": {"image": "ghcr.io/necessary-nu/arsonist-kernel:latest", "pinned": null},
             "init": {"path": "/usr/local/bin/arsonist-init", "sha256": "…",
                      "boot_protocol": 2, "expected_boot_protocol": 2}},
 "capacity": {"max_concurrent": 4, "active_runs": 0, "active_runs_total": 0,
              "max_vcpus": 8, "max_memory_mib": 2048, "max_scratch_mib": 16384}}
```

`api_version` is raised on every incompatible change; version 1 is the API
before it was reported, whose health sends only `ok`, `version` and
`active_runs`. `min_client_api_version` is the oldest client the daemon
serves. Every client request names its version in `X-Arsonist-Api-Version`
(none means 1), and the daemon answers an older one than it serves `426
Upgrade Required`, except for health, so that it can learn why. Version 2
only adds to what version 1 sends and accepts, so a version 2 daemon serves
version 1 clients. `arsonist-client` asks for the daemon's health before its
first other request, once per `Client` and its clones, and refuses a daemon
older than version 2 or one that no longer serves version 2 clients, with
an `UnsupportedDaemon` error holding the daemon's health; it sends that
daemon nothing more.

`ready` is true when no problem stands in the way of booting a run as the
daemon answers. Each problem names its check: `host` (the backend's
platform, and for Firecracker `/dev/kvm`, `firecracker` and `jailer`; for
windows-kvm its prerequisites), `kernel` (the kernel generation a Linux run
would boot, `pinned` once converted), `init` (the `arsonist-init` it would
boot, its SHA-256 and the boot protocol it speaks against the one the
daemon writes), and `capacity` (every sandbox slot leased). A backend that
cannot tell reports a `backend` problem rather than readiness.

`capacity` gives `max_concurrent`, the runs the caller may see, and every
peer's runs only to a caller that reaches them all (a system principal or a
trusted peer); a per-peer caller learns only that no slot is free. A run may
ask for at most `max_vcpus` and `max_memory_mib`, `[sandbox] max_vcpus` and
`max_memory`, which default to the sandbox's `vcpus` and `memory`: a run
asking for more is refused, so a peer cannot take more of the host than the
operator chose. `max_scratch_mib` is `[sandbox] scratch`.

### Images

A pull takes the host's images lock, as `arsonist images pull` does, so
pulls from every peer and the updater convert one at a time; it holds one
of the daemon's stream places rather than a request place while it runs,
and the client gives it an hour to answer. It answers with the reference
spelled out (`registry/repository:tag`), the generation now current for it
(`registry/repository@sha256:…`), whether that moved, and on Linux the
kernel generation, which a pull converts first when there is none. Since
the generation current for a tag is the host's, one peer's pull that moves
`ghcr.io/x/ci:main` moves it for every peer whose next run names that tag;
a run that must boot exactly what a pull returned names the pinned
reference.

`[sandbox] images` lists the references runs and pulls are limited to, as
canonical references in which `*` stands for any run of characters
(`ghcr.io/necessary-nu/*`, `docker.io/library/alpine:*`); end a repository
prefix with `/` so that `ghcr.io/org-evil/…` does not match `ghcr.io/org*`.
Any other reference is refused (`403`) for pulls and runs alike, and a peer
in its own trust domain lists only the images it admits. The registry
credentials are the host's, so with no patterns only system principals and
trusted peers may pull: a peer in its own trust domain needs the operator to
list what it may pull, and runs whatever is installed.

A run's generations are resolved once, before it starts: the image's
current generation and on Linux the kernel's, which the `started` event
names and the backend then boots, so a pull that moves `current` between
the two cannot make the event name another generation than the one booted.
The event goes out before the guest runs anything, so a client can record
what a run booted even when it fails at once. A run of an image not
installed, or not admitted, is refused before it starts.

### Detached runs

Every NDJSON event carries its number beside it, `{"n": 4, "type":
"stdout", …}`, from 0 for `started`; a client that ignores `n` reads the
events as before. A run without `detach` is drained once its client has
gone, as the admission section describes. A run with `detach: true` goes on
when its client disconnects: its events go to the client while it reads
them, and to a log the daemon keeps by run ID. Its owner (the peer that
started it, or any system principal or trusted peer) re-attaches with `GET
/v1/runs/<id>/events?from=<n>`, which streams the kept events numbered `n`
and on and then those still to come, up to the run's last; anyone else is
told `404`, as for a run that never was. Re-attaching gives the run no new
caller to wait on: a stream may end, or several follow one run, and the run
goes on. A detached run streams events only (`?stream=framed` is refused,
`400`), since nothing could feed its stdin once its client has gone.

The log keeps at most 8 MiB of a run's output. Past it the oldest output
events go first, and a client re-attaching for them gets `{"type":
"dropped", "from": a, "to": b}`, unnumbered, before the events it can still
have; the `started` event and the run's last (`exited` or `error`) are
never dropped. The log stays for 10 minutes after the run ends; past 64
MiB of output kept for ended runs, or 1024 ended runs, the logs of those
that ended earliest go first, so runs started and ended in a burst cannot
grow the daemon without bound, while a small run's exit stays to be read.
A running run's log stays as long as the run. A detached run's client, and a re-attached
stream, have `request_timeout_secs` to take each write: one that stops
reading loses its stream, never the run. A re-attached stream that waits
for events sends a blank line every 15 seconds, which tells it whether its
client is still there, so that a stream place is not held for one that has
gone. The detached run itself holds its stream place until it ends, as any
run does, and the pipe serves all of this alike, since the routes are the
socket's.

### Labels, scratch, secrets and the SSH agent

A run's `labels` are the client's own names for it, such as the job it
runs for: at most 32, each named in 1 to 63 bytes of ASCII letters, digits,
`-`, `_`, `.` and `/`, each value at most 255 bytes without control
characters. The daemon returns them unchanged in the `started` event and in
`GET /v1/runs`, and never acts on them; the bounds keep a listing small and
the framed `X-Arsonist-Started` header inside the 64 KiB head.

`scratch_mib` sizes the run's scratch disk, from 64 MiB up to `[sandbox]
scratch`, which is also what a run gets without it.

An image that ships `dockerd` keeps Docker's data on that disk too, unless a
volume is mounted at `/var/lib/docker`. Init binds a directory of the disk's
ext4 there before it starts `dockerd`. Left on the root filesystem, an
overlay whose upper is on the same disk, Docker could not use its overlay2
driver, and would copy every image layer whole.

A run's environment and inline files are secrets the daemon only passes to
the guest. Requests, validated runs and decoded files print without them
(`Debug` lists environment names and file paths only); a request whose JSON
does not parse is told where and of what kind the fault is, not the value
serde would quote; a file whose base64 does not decode is named by its
path, not the byte it stopped at; and listings and events carry no
environment or files. No log line formats any of them. A test runs requests
full of a marked secret through the daemon, its errors, listings, health
and log lines, and finds it nowhere.

A Linux run's initramfs carries its environment and files to the guest. The
daemon creates it exclusively (`O_EXCL`, so nothing planted in its place is
written through) with mode `0400`, gives it to the run's UID before writing
a byte, and deletes it as soon as Firecracker's API reports the instance
`Running`, by which time Firecracker has loaded it into guest memory; the
jail's removal takes it with the rest if the VM never gets that far. macOS
hands the job to the guest over the Link's control connection, and
`windows-hyperv` and `windows-kvm` over their control channels, all from
memory. A `windows-container` run's environment is in the HCS process
parameters of its `arrowslit` config, so the daemon starts `arrowslit -`
and writes that config to its stdin as one JSON line ahead of the run's
files and own stdin: `arrowslit` reads the line and the files before it
creates the compute system, unpacks the files inside the container before
the process starts, and relays what follows to the process, and the boot
directory (`<state_dir>\sandbox\boots\<lease>`) holds only the
container's sandbox layer, the one disk the files are written to, which
goes with the directory. A slot's container boots the same way; a `windows-hyperv` config,
which names only disks and IDs, stays a file there.

One copy is still on disk: a `windows-kvm` run of a Windows container
image sends its Utility VM the inner `arrowslit` config, environment
included, among the job's files, and the guest writes it to
`C:\ProgramData\arsonist\uvm-sandbox\vm.json` on the run's sandbox disk,
`sandbox.ntfs.img` in the boot directory, given to the UID QEMU runs as,
until the boot directory goes.

A run gets the host's SSH signing agent (`[ssh_agent]`) only when its peer
may sign with it: root, the daemon's own UID, or a UID in `[sandbox]
ssh_agent_peers`, which is empty unless the operator lists, say, a
provisioner's account. `trust = "shared"` lets a peer reach every run but
does not lend it the host's key, and a run asked for in the daemon's own
process (`arsonist run --direct`) gets the agent as before. Windows
sandbox runs never get one.

### Identity, trust and admission

Whoever creates a pipe name first serves it, and a server can act as any
client that lets it. So the daemon creates its pipe as the first instance
(`FILE_FLAG_FIRST_PIPE_INSTANCE`) and refuses to start when the name is
already taken. It creates each next instance before handing out a connected
one, so the name always has a listening instance of the daemon's own. It
grants allowed SIDs `0x12019b`, read and write without
`FILE_CREATE_PIPE_INSTANCE`, so that they cannot add instances of their own,
and it rejects remote clients (`PIPE_REJECT_REMOTE_CLIENTS`). The CLI opens
the pipe at identification level (`SECURITY_SQOS_PRESENT |
SECURITY_IDENTIFICATION`): that is enough for the daemon to read its token's
SID, but no server can act as it.

Clients, the CLI among them, link `arsonist-client`
(`crates/arsonist-client`): the daemon's wire types and one client for the
socket and the pipe. It links no part of arsonist, only the boot protocol's
stdio frames and guest endpoints (`arsonist-boot`), serde, base64 and the
operating system's interfaces (`libc`, `windows-sys`), and a test over
`Cargo.lock` keeps it so. The named-pipe code (`OverlappedPipe`,
`PipeListener` and both identity checks) lives there rather than in
`arrowslit`, the HCS executor, so a client never builds the executor; the
daemon serves the same pipe type. Before it sends anything the client checks
who serves the endpoint: root or the daemon's account on Unix, LocalSystem
or an elevated administrator on Windows. It gives the daemon 60 seconds
(`Client::answer_within`) to take a request and answer it, which for a
framed run means until the run has started, and reports an error status as
`DaemonError { status, message }`, so that a caller can tell a busy
daemon's `503` from a refusal. It refuses run IDs and volume names that
could reshape a request's path.

Authorization follows `[sandbox] trust`. With `per-peer` (the default),
every run, volume and mutating operation is bound to the authenticated peer:
the UID from `SO_PEERCRED` / `getpeereid`, or the user SID of the pipe
client's token, read by impersonating it once its request has arrived. A
peer lists, cancels and streams only runs it started (anyone else's is
`404`), its health count covers only those, and its volume names resolve in
its own directory. Root, the daemon's own UID, LocalSystem and elevated
Administrators are system principals: they reach every run and the shared
volumes. Allowing several UIDs, SIDs or groups only admits more peers, each
in its own domain. `trust = "shared"` declares every allowed peer a mutually
trusted administrator: all of them reach every run and the shared volumes.
A peer's volumes already in the shared directory stay there; move them into
`volumes/peers/<tenant>/`, or declare `shared`, for the peer to reach them.

Admission is bounded by two gates. A connection takes a place among
`max_requests` (32 by default) on the accepting thread, before any thread is
started for it; with none free, the peer gets `503`. The place covers reading
the request, which must arrive within `request_timeout_secs` (10 by default;
`408` otherwise) however slowly its bytes trickle in, and answering it. An
answer is left for the peer to read: the daemon closes a pipe without flushing
it, which would wait for the client to read, and gives up on a pipe answer
too large for the pipe's buffer that the client has not taken within
`request_timeout_secs`. A run exchanges it for one of
`max_streams` places (twice `max_concurrent` by default), or gets `503`, so
streams never crowd out cancellation and listing requests. Each place is held
by its handler thread and given back however the thread ends. A streaming run
whose caller has gone (a failed write, or the connection ending before its
`StdinEof` frame) is cancelled with the usual drain, so a closed stream gives
its place back within the drain grace rather than at the run's timeout.
