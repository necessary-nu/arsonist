---
id [dec:ars:macos-confinement]
epitome "Evaluate separate slot identities and App Sandbox for the headless executor."
state @tentative
category @property
establishes ([arch:ars:crabapple] [arch:ars:apple-adapter])
author "brendan@necessary.nu"
scope {
    elements ([arch:ars:crabapple] [arch:ars:apple-adapter])
    rules ([spec:ars:req:crabapple.confinement.identity] [spec:ars:req:crabapple.confinement.resources])
}
edges { requires ([dec:ars:macos-backend]) }
consequences {
    accepted ("Virtualization permission alone is insufficient confinement." "Unsupported grants or uncertain ownership must fail closed.")
    deferred ("The exact supported headless grants and containment of framework helpers remain unproven.")
}
---

## Rationale

An executor compromise must not expose host credentials, sibling slots or
an independent network path. Separate unprivileged slot users and App Sandbox
are the initial candidate, not an accepted jailer equivalent. Validate the
installed, signed service with real macOS guests and explicit forbidden-access
probes before selecting its grants or building dependent production paths.

Record the result and resource boundary in this decision. A failure to boot
under the candidate restrictions requires revisiting the mechanism, not
silently granting broad access. Apple's
[virtualization entitlement guide](https://developer.apple.com/documentation/virtualization/adding-the-virtualization-entitlement-to-your-project)
and [App Sandbox documentation](https://developer.apple.com/documentation/security/app-sandbox)
describe separate capabilities; neither supplies evidence for our complete
launch and teardown boundary.
