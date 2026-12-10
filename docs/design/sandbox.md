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
`SYSTEM`, `Administrators`, and configured `allowed_sids`):

- `POST /v1/runs` — request JSON (`image`, `command`, `env`, `files`,
  `volumes`, `bridges`, `network`, `timeout_secs`, `vcpus`, `memory`);
  streams NDJSON events (`started`, `stdout`, `stderr`, `exited`, `error`)
  or upgrades to bidirectional framed stdio for interactive runs (like ACP).
- `POST /v1/runs/{id}/cancel` — drains (SIGTERM) or forces (`?force=1`).
- `GET /v1/volumes` — lists named volumes and sizes.
- `DELETE /v1/volumes/{name}` — removes an unlocked volume (`409 Conflict`
  if held by an active run).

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
