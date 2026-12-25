---
id [dec:ars:image-builds]
epitome "Arsonist builds Linux OCI images itself, from recipes written in Styx, in place of Dockerfiles."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-25T11:53:03Z"
scope {
    elements ([arch:ars:build] [arch:ars:images])
    rules (
        [spec:ars:def:build.recipe]
        [spec:ars:syn:build.recipe.syntax]
        [spec:ars:req:build.recipe.schema]
        [spec:ars:req:build.image.docker]
        [spec:ars:req:build.import]
        [spec:ars:req:build.import.equivalent]
        [spec:ars:syn:build.command]
    )
}
establishes ([arch:ars:build])
edges {
    related_to ([dec:ars:stacks])
    enables ([dec:ars:build-parts] [dec:ars:build-steps])
}
alternatives (
    {option "Keep Dockerfiles, and give each tool a stage of its own that the last stage takes with `COPY --link`.", rejected_because "It makes tools independent of each other, but every machine needs a build cache shared through a registry to profit, nothing says when two tools write one file, and Docker stays on every machine that builds. Brendan chose a radical departure over it."}
    {option "A program of divvun-actions that puts images together.", rejected_because "Arsonist has the registry client, the layer code and the virtual machines such a program needs, and other projects need it too. Brendan asked for `arsonist build`."}
    {option "Recipes in TOML, as stack files and the host configuration are.", rejected_because "A recipe holds different kinds of thing in one place, scripts among them. Styx tags each value with its kind and embeds scripts as they are. Brendan chose it as the more expressive."}
    {option "Nix, Bazel or apko.", rejected_because "Nix and Bazel bring a world of their own to every project that wants an image. apko installs Alpine's packages alone, and the images here start from Ubuntu and Debian."}
    {option "A frontend of BuildKit's, whose own graph can merge independent layers.", rejected_because "It needs BuildKit's daemon wherever images are built, and runs steps in containers on that machine's kernel."}
)
consequences {
    accepted (
        "A recipe has to do whatever a Dockerfile can, as well or better. The converter proves it: a converted Dockerfile's image has the files Docker's has."
        "The images are ordinary ones. Nothing that runs them has to know of arsonist."
        "Arsonist reads two formats: Styx for recipes, TOML for stacks and the host. Neither moves to the other because of this."
        "`ONBUILD` and BuildKit's other frontends are left out: a base image does not add steps to the images built from it, and there is one recipe format."
        "Schemas come with the format, so an editor completes and explains it."
        "`stack up` still builds nothing. It runs released images by digest."
    )
    deferred (
        "Windows images, which Brendan put off on 2026-12-25. Arsonist can run Windows layers but not make them. Windows Dockerfiles stay until then."
        "macOS images, which `images import` makes from a virtual machine."
        "Keeping the layers of pulled images on the hosts that run them, and putting the changed ones on a small disk of their own. Until then a host downloads and converts an image whole, however little of it changed."
        "Lists of an image's contents and signed statements of how it was built."
    )
}
---

## Rationale

An image for CI is mostly tools that have nothing to do with each other, and
one of them changes many times a day. On 2026-12-24 divvun's Linux image
changed eight times. Its host downloaded about 42 GiB and spent 53 minutes on
it, while most of the changes were new builds of a few tools of 6 to 14 MB each. In a Dockerfile that tool is a
step in the middle of a list, so Docker makes everything after it again.

Most of those steps only download a file and unpack it. They need no order, no
daemon and no container. What does need a running system, such as `apt`, needs
isolation, and arsonist's virtual machines isolate better than containers do.

See the [requirements](../../docs/spec/build.md) and the
[design](../../docs/design/build.md), which compares a recipe with a Dockerfile
feature by feature.
