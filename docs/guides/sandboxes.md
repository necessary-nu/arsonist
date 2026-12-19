# On-Demand Sandboxes

On-demand sandboxes let unprivileged services or CLI users launch one hardware-isolated microVM per request without root privileges.

## Capabilities

- **Streaming stdio**: Full-duplex stdin/stdout/stderr with bounded 64 KiB frames, backpressure, stdin EOF half-close, and exact guest exit-code propagation (over vsock on Linux/`windows-kvm`/macOS-Linux, the guest Link on macOS-Darwin, or HCS pipes/`AF_HYPERV` on Windows).
- **Named per-tenant volumes**: Isolated disk images under `<state_dir>/volumes/` (ext4 on Linux and macOS-Linux, APFS on macOS-Darwin, NTFS on `windows-kvm`/Windows), protected by exclusive `flock` (Unix) or exclusive `CreateFileW` share locks (Windows).
- **Scoped host-service bridges**: Expose allowlisted host Unix sockets or loopback TCP ports (such as a local MCP server on `127.0.0.1:4400`) inside a single guest, revoked immediately when the run ends.
- **Per-run network policies**:
  - `none` — No guest NIC (or no uplink on macOS); all egress dropped while stdio and bridges continue working.
  - `egress` — Internet uplink only; host, other slots, loopback, RFC1918/CGNAT, and broadcast are denied.
  - `allowlist` — Default-deny egress except explicitly listed IPv4 CIDRs and host-resolved hostnames.
- **Peer isolation & trust**: On Unix, the daemon listens on a mode `0660` socket using `SO_PEERCRED`/`getpeereid` peer-UID checks; on Windows, an SDDL-protected named pipe (`\\.\pipe\arsonist`) enforces `allowed_sids`. By default (`trust = "per-peer"`), each peer only sees its own runs and volumes; `trust = "shared"` grants all allowed peers shared access.
- **SSH signing**: Runs receive `[ssh_agent]` only when requested by root, the daemon's own account, or a peer listed in `ssh_agent_peers` (empty by default). Setting `trust = "shared"` does not grant SSH signing.
- **Secrets at rest**: Run environment variables and inline files never appear in responses, errors, listings, or logs. Linux initramfs images are readable only by the run's UID and unlinked as soon as the VM starts.
- **Admission control**: Caps concurrent connections (`max_requests`), streaming runs (`max_streams`), and request read time (`request_timeout_secs`). Disconnected callers trigger a graceful drain unless the run was started with `detach = true`.

## Configuration

Add a `[sandbox]` table to `/etc/arsonist/config.toml`:

```toml
[sandbox]
socket = "/run/arsonist/daemon.sock"   # or \\.\pipe\arsonist with allowed_sids on Windows
max_concurrent = 4
allowed_uids = [1000]
ssh_agent_peers = [1000]               # peers whose runs may use [ssh_agent]
images = ["ghcr.io/example/*"]         # allowed refs; peers may pull only once set
memory = "2G"                          # default per-run memory
max_memory = "8G"                      # upper bound a request may ask for
max_vcpus = 8
timeout_secs = 1800

[sandbox.bridges.mcp]
kind = "tcp"
port = 4400
```

## Quick start

Pull an image, start the daemon (or let `arsonist install` manage it), and launch a run as an unprivileged user:

```sh
sudo arsonist images pull ghcr.io/example/agent:latest
sudo arsonist serve

# First Ctrl-C drains cleanly; second Ctrl-C forces power-off
arsonist run \
  --image ghcr.io/example/agent:latest \
  --volume tenant_a:/home/agent/profile:512 \
  --bridge mcp:tcp:4400 \
  --network none \
  -- /usr/local/bin/agent-acp

arsonist sandbox list
arsonist sandbox cancel <run-id>
arsonist volume list
arsonist volume delete tenant_a
```

On Apple silicon macOS, pass `--platform linux/arm64` to run a Linux container image (or omit it for `darwin/arm64`).

## Daemon HTTP API

Services integrating with `arsonist serve` should link the [`arsonist-client`](../../crates/arsonist-client) crate, which provides typed wire models and verifies the daemon's identity before sending requests.

| Endpoint | Behaviour |
| --- | --- |
| `GET /v1/health` | Reports API version (`api_version`, `min_client_api_version`), readiness (`ready`, `problems`: host/kernel/init/capacity), active kernel/init info, and capacity limits (`max_concurrent`, active runs, `max_vcpus`, `max_memory_mib`, `max_scratch_mib`). |
| `GET /v1/runs` | Lists active runs (`id`, `image`, `slot`, `started_at_unix`, `owner`, `labels`). |
| `POST /v1/runs` | Starts a run and streams NDJSON events (`started`, `stdout`, `stderr`, `exited`, `error`). Accepts `labels` (up to 32), `scratch_mib` (up to `[sandbox] scratch`), `platform`, and `detach` (outlives client disconnect). |
| `POST /v1/runs?stream=framed` | Upgrades (`101`) with `X-Arsonist-Run-Id` and `X-Arsonist-Started` headers to full-duplex framed stdio. |
| `GET /v1/runs/{id}/events?from=n` | Re-attaches to a detached run from event `n`. Retains up to 8 MiB of output (dropping oldest with a `dropped` marker) for 10 minutes after exit. |
| `POST /v1/runs/{id}/cancel` | Sends graceful `SIGTERM` drain (`?force=1` powers off immediately). |
| `POST /v1/images/pull` | Pulls and converts `{"reference": "…"}` using host registry credentials; returns the `pinned` generation. |
| `GET /v1/images` | Lists installed images (`reference`, `pinned`, `local`). |
| `GET /v1/volumes` | Lists named volumes, sizes, and lock status. |
| `DELETE /v1/volumes/{name}` | Removes an unlocked volume (`409` if in use, `404` if absent). |

See [`docs/design/sandbox.md`](../design/sandbox.md) and [`docs/spec/sandbox.md`](../spec/sandbox.md) for the full design and specification.
