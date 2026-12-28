# Service Stacks

Service stacks let you deploy multi-unit applications (long-lived services and one-shot jobs) from a `stack.toml` file—similar to Docker Compose, except every unit runs inside its own microVM.

Stacks are supported on:

- **Linux (`firecracker`)**: Each unit runs as a `systemd` template instance (`arsonist-stack@<stack>:<unit>.service`) with per-unit drop-ins, `nftables` link rules, and `arsonist-publish.service` for host port publishing.
- **Apple silicon macOS (`crabapple`)**: A single-process macOS stack supervisor embeds a userspace `StackRouter` and runs each unit as a `linux/arm64` Crabapple VM. Runs unprivileged under the current user for local development, or drops children to `stacks.uid_base + block` when run as root.

## Core properties

- **Least-privilege networking**: Units have no internet access by default and reach each other only along explicitly declared `links`.
- **Host grants**: A stack file cannot claim host ports, volumes, egress, or host files unless permitted by `[stacks.grants.<stack>]` in `/etc/arsonist/config.toml`.
- **Dependency ordering (`after`)**: Units start after declared dependencies—after a service becomes ready (`tcp` or guest `command` probe), or after a job exits zero.
- **Persistent volumes**: Named volumes survive restarts and image upgrades (retained across `stack down` unless `--volumes` is passed).
- **Restart backoff**: Services restart automatically with exponential backoff (resetting once healthy).

## Usage

```sh
sudo arsonist stack up -f /opt/cicada/stack.toml --wait   # register, pull, start; restart changed services
sudo arsonist stack ps cicada                              # kind, state, readiness, address, ports, image
arsonist stack logs cicada server -f
sudo arsonist stack restart cicada server
sudo arsonist stack down cicada                            # keeps volumes unless --volumes
```

Additional commands:

```sh
arsonist stack ls
arsonist stack pull -f stack.toml
arsonist stack config -f stack.toml
arsonist stack start|stop|restart <stack> [unit...]
arsonist stack volume ls|export|import|rm <stack> ...
```

## Sharing a port with TLS SNI passthrough

Multiple services (within one stack or across stacks) can share a host TCP port by TLS Server Name Indication (SNI). Each service publishes `443/tls` and the host grant maps server names to units, with an optional per-port default:

```toml
# stack.toml
[services.ui]
publish = ["443/tls"]

[services.relay]
publish = ["443:3340/tls", "7842/udp"]
```

```toml
# /etc/arsonist/config.toml
[stacks.grants.cicada]
publish = ["443/tls", "7842/udp"]
server_names = { ui = ["ci.example.com"], relay = ["relay.ci.example.com"] }
tls_default = { 443 = "ui" }
```

Arsonist inspects only the TLS `ClientHello` and forwards the raw stream unterminated to the target unit. Each unit keeps its own TLS keys and handles its own ACME challenges (including TLS-ALPN-01).

On Linux, `arsonist-publish.service` reloads seamlessly during `arsonist install` or `stack up`: the new binary inherits listening sockets while the old process drains in-flight connections. On macOS, the embedded `StackRouter` handles TCP, UDP, and TLS SNI passthrough directly inside the stack supervisor.

## Reaching a tailnet or LAN from egress units

An `egress` unit reaches public addresses only. To let a stack's egress units also reach private or special-purpose networks, such as a secrets store on a tailnet, the host grant names them in `reach`, as CIDRs or single addresses:

```toml
# /etc/arsonist/config.toml
[stacks.grants.cicada]
egress = true
reach = ["100.88.89.55", "192.168.1.0/24"]
```

Connections to them leave by whichever interface the host routes them by, such as `tailscale0`, and are masqueraded there; on macOS the stack router opens them from the host. The host's own addresses, other units and slots stay unreachable, and so do loopback, link-local, multicast and broadcast addresses, which `reach` may not name. `reach` takes addresses, not host names: a name that resolves to a tailnet address works once its address is granted.

## Zero-downtime overlap deploys (`deploy = "overlap"`)

By default (`deploy = "replace"`), `stack up` stops a changed service before starting its replacement. Stateless services can opt into blue-green cutover instead:

```toml
[services.web]
image = "ghcr.io/example/web@sha256:…"
deploy = "overlap"
publish = ["443:8443/tls"]
ready = { tcp = 8443 }
stop_timeout_secs = 30
```

Requirements (validated at `stack up`):
- Services only (jobs cannot set `deploy`).
- Must declare `ready` (`tcp` or `command`).
- Must not attach `volumes`, pin `address`, or pin a member `address` in `networks`.
- `[stacks.grants.<stack>]` checks steady-state `vcpus` and `memory` totals (brief overlap peaks are allowed).

Each `overlap` service reserves two `/30` blocks and runs as alternating systemd instances (`arsonist-stack@<stack>:<unit>:a.service` and `:b.service`), with only the active slot enabled for boot. On `stack up`, arsonist:

1. Boots the inactive slot with its outbound links/egress/network rules while the active slot keeps serving.
2. Waits for the new slot's `ready` check; if it fails, stops the new slot, rolls back the registration, leaves the active slot serving, and fails `stack up`.
3. Atomically switches `publish` TCP/UDP DNAT, `tls` SNI routes, same-stack `links` DNAT (from the service's stable primary IP, so linked callers like a reverse proxy cut over with zero reload), and network/balanced liveness to the new slot while in-flight connections drain on the old slot via conntrack.
4. Stops and disables the old slot (respecting `stop_timeout_secs`).

`stack ps`, `stack logs` (merging `:a` and `:b`), `stack start`, `stack stop`, `stack restart`, and `stack down` operate on the service transparently across its slots.

See [`docs/design/stacks.md`](../design/stacks.md), [`docs/design/stack-networks.md`](../design/stack-networks.md), and [`docs/spec/stacks.md`](../spec/stacks.md) for full details.
