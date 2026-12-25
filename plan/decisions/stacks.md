---
id [dec:ars:stacks]
epitome "Applications ship stack files that Arsonist runs as service VMs and jobs, in place of docker compose."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-10T07:43:57Z"
scope {
    elements ([arch:ars:stacks] [arch:ars:configuration] [arch:ars:control])
    rules (
        [spec:ars:def:stack.file]
        [spec:ars:syn:stack.file.syntax]
        [spec:ars:req:stack.file.command]
        [spec:ars:req:stack.host]
        [spec:ars:req:stack.grants]
        [spec:ars:def:stack.units]
        [spec:ars:req:stack.ready]
        [spec:ars:req:stack.cli.up]
        [spec:ars:req:stack.cli.down]
        [spec:ars:req:stack.cli.ops]
        [spec:ars:syn:host.config.pool-table]
    )
}
establishes ([arch:ars:stacks])
edges {
    requires ([dec:ars:service-vms])
    enables ([dec:ars:macos-linux-guests])
}
alternatives (
    {option "Declare services in the host's config.toml.", rejected_because "It mixes what the host owns with what an application owns, and an application could not ship its services as one file."}
    {option "Read docker compose files.", rejected_because "Compose semantics rest on Docker networks, image builds, variable interpolation and shared volumes, none of which carry over to isolated VMs."}
    {option "Interpolate variables into stack files.", rejected_because "It moves secrets into environment variables and makes the file a host runs differ from the file the application ships. Secrets come from files; a better mechanism will be designed when one is needed."}
    {option "Build images from a Dockerfile during stack up.", rejected_because "`stack up` runs released images, pinned by digest, on hosts that need no source. `arsonist build` makes images ([dec:ars:image-builds])."}
    {option "Trust the stack file for host ports, host paths and resources.", rejected_because "The file comes from the application, while stack up runs as root: it could publish over the host's SSH port, copy any host file into a VM it controls, or exhaust the host's disk and memory."}
)
consequences {
    accepted (
        "A stack file names a stack and its services and jobs; relative host paths resolve against the file's directory."
        "The host grants stacks an address range, a UID range and a kernel, and grants each stack by name the host ports it may publish, the host paths its files may come from, whether it may reach the internet, and its vCPU, memory and volume totals. A stack file cannot exceed its grant. The host may run stacks with no pools."
        "Addresses are assigned on first registration and kept, so a stack file stays portable between hosts; an explicit address overrides the assignment."
        "stack up restarts only services whose resolved definition changed; units read the registered definition, never the file."
        "Jobs and readiness checks replace compose's one-shot containers, health checks and depends_on conditions."
        "The same stack file runs on production hosts and on any Linux machine with /dev/kvm."
    )
    deferred (
        "Importing a local OCI image layout on Linux, so a stack can run images built locally without a registry. `arsonist build --load` will do so for the images arsonist builds ([dec:ars:image-builds])."
        "Running stacks on developer Macs, recorded in [dec:ars:macos-linux-guests]."
        "Running a command inside a running service VM, as docker compose exec does."
    )
}
---

## Rationale

docker compose does more for cicada than start four processes: one-shot
initialization jobs, ordering on health and completion, waiting until the
whole set is up, and backup scripts that find volumes through the compose
project. Removing Docker from every host needs an answer to all of that,
shipped by the application itself.

A stack file is that answer. It keeps compose's shape where the shape is
sound (services, jobs, ordering, readiness, named volumes, published
ports) and drops what assumes containers sharing a kernel: build contexts,
networks where every service sees every other, shared live volumes and
interpolation. Links are explicit, so a stack grants each service exactly
the reach it declares.

See the [requirements](../../docs/spec/stacks.md) and the
[design](../../docs/design/stacks.md).
