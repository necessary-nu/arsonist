---
id [dec:ars:remote-control]
epitome "`arsonist serve` exposes stacks, builds, mesh inspection, and host status over an authenticated remote control API over HTTPS and an `iroh` control ALPN, without putting UI or Proxmox logic into Arsonist."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-30T22:18:00Z"
scope {
    elements ([arch:ars:remote-control] [arch:ars:client])
    rules (
        [spec:ars:def:remote.api]
        [spec:ars:req:remote.transport.https]
        [spec:ars:req:remote.transport.iroh]
        [spec:ars:req:remote.auth]
        [spec:ars:req:remote.host]
        [spec:ars:req:remote.stacks]
        [spec:ars:req:remote.stacks.secrets-redaction]
        [spec:ars:req:remote.builds]
        [spec:ars:req:remote.mesh]
    )
}
establishes ([arch:ars:remote-control])
edges {
    requires ([dec:ars:stacks] [dec:ars:mesh-data-plane] [dec:ars:image-builds])
}
alternatives (
    {option "Drive Arsonist hosts remotely by shelling out to the CLI over SSH.", rejected_because "Parsing CLI text across versions is brittle, streaming overlap cutovers and build step logs lacks structured framing and backpressure, and operators would have to distribute root SSH access to desktop clients."}
    {option "Embed a web UI or Proxmox VE/PBS client directly inside Arsonist.", rejected_because "Arsonist stays a focused EUPL-1.2 host daemon with no GUI or AGPL-3 Proxmox crate dependencies; multi-host UIs such as ndeploy consume the remote API via `arsonist-client`."}
    {option "Expose the local sandbox Unix socket directly over unauthenticated TCP.", rejected_because "TCP carries no peer UID; remote control requires explicit authentication via mTLS, constant-time bearer tokens, trusted loopback Tailscale proxy identity, or allowlisted `iroh` `EndpointId`s."}
)
consequences {
    accepted (
        "The versioned `/v1` HTTP/NDJSON surface expands from local sandbox runs to cover host status, stacks, releases, builds, mesh inspection, and interactive exec, with shared wire types in `arsonist-client`."
        "HTTPS uses `rustls` with `aws-lc-rs` (preserving the `ring` ban) and enforces the same bounded concurrency and deadlines as the local daemon."
        "Linux hosts with a mesh key can also accept remote control sessions on an `iroh` ALPN (`arsonist/control/v1`), authenticated by peer `EndpointId` allowlist."
        "No remote endpoint returns plaintext secret values or env-file contents."
    )
    deferred (
        "Multi-host scheduling or fleet-wide placement inside Arsonist itself; external control planes such as ndeploy coordinate across hosts."
        "Fine-grained per-stack RBAC beyond host-level and per-caller grant allowlists."
    )
}
---

## Rationale

`arsonist serve` and `arsonist-client` already give unprivileged local callers
a typed HTTP/NDJSON protocol with version negotiation, admission bounds, and
detached event streams. Extending that same protocol to stacks, builds, mesh
state, and authenticated remote transports lets external control planes (such
as `ndeploy`, both native desktop and web proxy) manage heterogeneous Arsonist
hosts over Tailscale or directly over the `iroh` mesh without embedding UI or
Proxmox concerns inside `arsonist`.

See the [requirements](../../docs/spec/remote-control.md).
