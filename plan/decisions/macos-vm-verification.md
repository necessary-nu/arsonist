---
id [dec:ars:macos-vm-verification]
epitome "Confinement, cross-job isolation and teardown need real macOS VM tests."
state @decided
category @executive
establishes ([arch:ars:crabapple] [arch:ars:apple-adapter] [arch:ars:macos-guest])
author "brendan@necessary.nu"
decided_at "2026-12-01T16:59:48Z"
scope {
    elements ([arch:ars:crabapple] [arch:ars:apple-adapter] [arch:ars:macos-guest])
    rules (
        [spec:ars:req:crabapple.confinement.identity]
        [spec:ars:req:crabapple.confinement.resources]
        [spec:ars:req:crabapple.isolation.network]
        [spec:ars:req:crabapple.isolation.freshness]
        [spec:ars:req:crabapple.isolation.signing]
        [spec:ars:req:crabapple.isolation.cache]
        [spec:ars:req:crabapple.lifecycle.drain]
        [spec:ars:req:crabapple.lifecycle.recovery]
        [spec:ars:req:crabapple.lifecycle.dispose]
    )
}
edges { requires ([dec:ars:macos-backend]) }
consequences {
    accepted ("The relevant requirements cannot be delivered using unit tests or mocked framework callbacks alone." "Unavailable hardware leaves the criteria unverified.")
}
---

## Rationale

Tests run without elevated privileges. They must not request administrator
authentication, execute as root, create system accounts or install system
services. Validation uses the current unprivileged identity. Properties
requiring unavailable privileges remain explicitly unverified.

The operator requires actual macOS guest evidence for confinement, cross-job
isolation and teardown. Tests must exercise the installed headless executable,
its real identity and grants, sibling VMs, sequential jobs and failure paths.
The nspec configuration requires the `/test/e2e` facet for these rule families;
review and recorded execution evidence must also establish that the tests
ran on the intended hardware and OS combinations.

The existing Linux baseline retains its documented verification gaps. Its
approved adoption exception does not authorize an exception for Crabapple.
