---
id [dec:ars:tailscale-exposure]
epitome "Stack units may be exposed onto the host's tailnet through declarative host grants driving `tailscale serve` (and opt-in Funnel), keeping tailnet exposure separate from public `arsonist-publish` ports and keeping outbound tailnet access denied by default."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-30T22:18:00Z"
scope {
    elements ([arch:ars:stacks] [arch:ars:network])
    rules (
        [spec:ars:syn:stack.tailscale]
        [spec:ars:req:stack.tailscale.serve]
        [spec:ars:req:stack.tailscale.isolation]
    )
}
edges {
    requires ([dec:ars:stacks] [dec:ars:tls-publish])
}
alternatives (
    {option "Run a Tailscale daemon inside each microVM.", rejected_because "Per-microVM tailnet nodes slow cold boots, require distributing auth keys into guests, and expose tailnet topology inside untrusted workloads."}
    {option "Allow stack units to reach `100.64.0.0/10` automatically whenever Tailscale is installed on the host.", rejected_because "It violates `host.network.destination-isolation`; outbound tailnet access must stay opt-in via explicit reach grants."}
)
consequences {
    accepted (
        "Host grants under `[stacks.allow.<name>]` declare tailnet routes (`tailscale` entries with optional `funnel = true`, default `false`), keeping deployment hostnames and exposure policy owned by the host rather than the shipped stack file."
        "Stack registration and teardown reconcile `tailscale serve` / Funnel routes and reject route collisions across stacks."
        "Inbound tailnet exposure never opens outbound `100.64.0.0/10` reach from the microVM."
    )
    deferred (
        "Managing Tailscale ACL policies or tailnet auth keys from Arsonist."
    )
}
---

## Rationale

Consistent with `[dec:ars:tls-publish]` and `[dec:ars:stacks]`, deployment
names and exposure policies belong in the host's grants rather than the
application's shipped `stack.styx`. Reconciling `tailscale serve` on the host
gives private tailnet HTTPS (and opt-in Funnel) to any published stack service
with zero guest changes and without relaxing microVM network isolation.

See the [requirements](../../docs/spec/stacks.md#tailscale-exposure).
