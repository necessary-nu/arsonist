# Remote host control

Alongside the local sandbox Unix socket and Windows named pipe, `arsonist serve`
exposes an authenticated remote control API so external control planes (such as
`ndeploy`) can manage stacks, builds, mesh inspection, and host status across
heterogeneous Arsonist hosts without shelling out over SSH and without embedding
UI or Proxmox logic in Arsonist. See `[dec:ars:remote-control]`.

## API contract and client crate

> [spec:ars:def:remote.api]
> The remote control API extends the daemon's versioned `/v1` HTTP and NDJSON
> protocol with endpoints for host summary, stacks, releases, builds, mesh
> state, and interactive exec. All request, response, and streaming event wire
> types MUST live in `arsonist-client` alongside transport-neutral client
> interfaces, and `arsonist-client` MUST NOT depend on the `arsonist` crate or
> on `ring` or OpenSSL.

## Remote transports

> [spec:ars:req:remote.transport.https]
> When `[remote.https]` is configured, `arsonist serve` MUST bind an HTTPS
> listener backed by `rustls` with `aws-lc-rs` (never `ring`), enforcing
> bounded concurrent request and stream admission and finite header/body
> deadlines identical to `[spec:ars:req:sandbox.daemon.admission]`.

> [spec:ars:req:remote.transport.iroh]
> On Linux hosts with a configured mesh key and `[remote.iroh]` enabled,
> `arsonist serve` MUST accept remote control sessions on the `iroh` ALPN
> `arsonist/control/v1`, carrying the same `/v1` HTTP/NDJSON requests and
> framed streams over authenticated `iroh` bidirectional streams with bounded
> admission.

## Authentication and authorization

> [spec:ars:req:remote.auth]
> Every remote control request MUST authenticate before dispatch. An HTTPS
> listener MUST require either a valid client TLS certificate against a
> configured CA, a configured bearer token verified in constant time, or a
> `Tailscale-User-Login` identity header accepted ONLY when `[remote.https]`
> explicitly binds loopback or a Unix socket behind a declared trusted reverse
> proxy and matches `[remote] allowed_users`. An `iroh` control stream MUST
> verify the peer's authenticated `EndpointId` against `[remote]
> allowed_endpoints`. Unauthenticated or unauthorized callers MUST receive
> `401` or `403` without revealing host, stack, or mesh state.

## Host summary

> [spec:ars:req:remote.host]
> `GET /v1/host` MUST return the host's backend kind (`firecracker`,
> `crabapple`, or `arrowslit`), daemon API version, kernel and guest-init
> readiness, active slot/sandbox/stack VM counts and configured resource
> limits, and a read-only view of Arsonist's managed firewall ruleset without
> exposing any secret material.

## Stack management and overlap events

> [spec:ars:req:remote.stacks]
> The remote API MUST expose `GET /v1/stacks`, `GET /v1/stacks/<name>`
> (returning unit state, readiness, addresses, publishes, and resolved
> definition), lifecycle mutations (`POST /v1/stacks/<name>/up`, `down`,
> `start`, `stop`, `restart`), and streaming NDJSON unit logs
> (`GET /v1/stacks/<name>/logs`). A `stack up` stream for a unit configured
> with `deploy = "overlap"` MUST emit structured progress events covering
> `booting`, `ready`, `cutover`, `draining`, `complete`, and `failed`.

> [spec:ars:req:remote.stacks.secrets-redaction]
> No remote stack inspection, diff, release listing, or environment endpoint
> MAY return plaintext secret values or the contents of host secret/env files.
> Responses MUST represent secret inputs only by variable name, source
> reference (host file path or OpenBao key path), and content digest.

## Builds

> [spec:ars:req:remote.builds]
> The remote API MUST expose `POST /v1/builds` to start a recipe build,
> `GET /v1/builds` to list recent and active builds, `GET /v1/builds/<id>` for
> per-step timings, status, and resulting OCI image digest/lockfile, and
> `GET /v1/builds/<id>/events` to stream NDJSON build step output.

## Mesh and publish inspection

> [spec:ars:req:remote.mesh]
> `GET /v1/mesh` MUST return a structured JSON snapshot of the host's mesh
> `EndpointId`, configured networks, per-peer carriage state (`iroh` vs
> `wireguard`, direct vs relay, liveness and RTT), balanced-name member
> health, and active `arsonist-publish` TLS server-name routes.
