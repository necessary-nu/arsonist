---
id [dec:ars:guest-init]
epitome "The Linux guest init is its own small static program, sharing only the boot protocol with arsonist."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-10T16:44:07Z"
scope {
    elements ([arch:ars:guest-init] [arch:ars:linux-runtime])
    rules ([spec:ars:req:runtime.boot.static-init] [spec:ars:req:runtime.boot.init-scope])
}
establishes ([arch:ars:guest-init])
edges {
    enables ([dec:ars:stack-networks])
}
alternatives (
    {option "Keep copying the arsonist executable into every boot as /init.", rejected_because "Everything arsonist links (iroh, TLS, the registry client) would run inside every guest, and grows with every host feature."}
)
consequences {
    accepted (
        "Releases and setup install arsonist-init beside arsonist; the host checks the init's boot protocol version before booting it."
        "cicada's provisioner ships arsonist-init with its own binary and passes its path, as it already can."
    )
}
---

## Rationale

The guest's init only needs to mount, configure and run one process. Keeping
it separate keeps host-side dependencies out of every guest, and lets the
mesh live in arsonist.
