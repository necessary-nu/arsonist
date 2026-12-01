---
id [dec:ars:macos-backend]
epitome "Crabapple executes macOS VMs under Arsonist's existing policy ownership."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-01T16:59:48Z"
scope {
    elements ([arch:ars:control] [arch:ars:images] [arch:ars:signing] [arch:ars:crabapple] [arch:ars:apple-adapter] [arch:ars:macos-guest])
    rules ([spec:ars:req:crabapple.boundary] [spec:ars:req:crabapple.host.platform])
}
establishes ([arch:ars:control] [arch:ars:crabapple] [arch:ars:apple-adapter] [arch:ars:macos-guest])
alternatives (
    {option "Use Tart as the VM execution product.", rejected_because "The selected direction is an owned, minimal Apple executor integrated with Arsonist."}
    {option "Build a separate macOS orchestration platform.", rejected_because "Arsonist already owns provisioning, compatibility policy, network isolation and job supervision."}
)
consequences {
    accepted ("Platform-specific adapters are needed for existing Linux mechanisms." "Crabapple has one VM per process and consumes prepared boot resources.")
    deferred ("The guest transport, language bindings and supported OS matrix require platform validation.")
}
---

## Rationale

Arsonist owns the CI lifecycle and policies. Crabapple is the Apple execution
backend for macOS guests on Apple silicon, using Virtualization.framework.
The framework configures the VM; Arsonist prepares its image, identity,
network, guest bootstrap and credential grants. The boundary reuses existing
policy and portable code without treating Linux mechanisms as portable APIs.

See the [requirements](../../docs/spec/crabapple.md) and
[component design](../../docs/design/crabapple.md). Firecracker API parity,
Linux guests on this backend and a separate image-management product are
outside this decision.
