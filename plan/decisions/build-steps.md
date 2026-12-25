---
id [dec:ars:build-steps]
epitome "Each step of an image build runs in a virtual machine of its own, or in place where the machine that builds is itself thrown away."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-25T14:00:00Z"
scope {
    elements ([arch:ars:build] [arch:ars:guest-init] [arch:ars:control])
    rules (
        [spec:ars:def:build.step]
        [spec:ars:req:build.step.isolation]
        [spec:ars:req:build.step.in-place]
        [spec:ars:req:build.step.environment]
        [spec:ars:req:build.step.network]
        [spec:ars:req:build.step.secrets]
        [spec:ars:req:build.step.cache]
    )
}
edges {
    requires ([dec:ars:image-builds] [dec:ars:guest-init])
}
alternatives (
    {option "Containers on the building machine, as Docker runs steps.", rejected_because "A step is root and runs code from the internet. In a container it shares the machine's kernel, and needs extra rights to mount a disk or start Docker. In a virtual machine it has all of that and can harm nothing."}
    {option "One virtual machine for a whole build.", rejected_because "Steps could leave things for each other that their parts do not name, and could not run at the same time on systems of their own."}
    {option "Read a step's changes from its disk on the host.", rejected_because "The host's kernel would mount a filesystem that a step wrote as root. The guest sends its changes as an archive instead, which the host only parses."}
    {option "Only virtual machines, with none in a CI job.", rejected_because "Images are built in CI, and a job there is in a virtual machine that cannot start another. That machine ends with the job, so a step can use it."}
    {option "Let a job's guest ask the host's daemon for virtual machines.", rejected_because "Every CI job would get a way to start machines on its host. It can be added where a host trusts its jobs."}
)
consequences {
    accepted (
        "A step can be root, mount disks and run Docker, with no flag for it."
        "A step has no network unless its part asks for one, so what a part depends on is in the recipe."
        "A step costs the start of a virtual machine, about 0.7 seconds for a run of `true` with Firecracker in December's acceptance runs. Recipes gain little from cutting a step in two."
        "A step in place is not isolated from its machine. It takes `--in-place` anywhere but in a guest of arsonist's."
        "Parts that only download need no virtual machine, no root and no daemon, so refreshing a tool works anywhere, a laptop or a CI job included."
    )
    deferred (
        "Running steps for a processor the machine does not have. Until then such a step runs on a machine that has it, or compiles for it with `runs_on @builder`."
        "Letting two steps use one cache at the same time. Until then they take turns."
    )
}
---

## Rationale

Guest init already puts a machine's root on an overlay whose upper folder is on
a disk made for that boot. What a step changed is what that folder holds when
the step ends, so the guest can send it as the part's tree, and the host needs
no more than to turn overlayfs's marks for deleted files into OCI's.
