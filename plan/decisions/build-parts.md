---
id [dec:ars:build-parts]
epitome "An image is a base with a set of parts whose order does not matter, each made only from what it names, and once for every machine."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-25T14:00:00Z"
scope {
    elements ([arch:ars:build])
    rules (
        [spec:ars:req:build.run]
        [spec:ars:req:build.system]
        [spec:ars:req:build.layer]
        [spec:ars:req:build.image.conflicts]
        [spec:ars:req:build.image.order]
        [spec:ars:def:build.key]
        [spec:ars:req:build.reuse]
        [spec:ars:req:build.store]
        [spec:ars:req:build.lock]
    )
}
edges {
    requires ([dec:ars:image-builds])
}
alternatives (
    {option "A list of steps, from which arsonist works out which are independent.", rejected_because "It can only tell once each has run, and a step that happens to touch a shared file loses its independence without anyone noticing. A part says what it is, and a build that finds otherwise fails."}
    {option "Let the later of two parts that write one path win, as Docker does.", rejected_because "Then their order matters, and a tool that starts to ship a file another has breaks that one in silence. `replaces` says so where a file of the base is meant to go."}
    {option "Keep the digests of finished layers in the lock file.", rejected_because "Every build would change the file after the commit it was made from, and a CI job would have to commit to the repository it builds. The lock file holds what goes in, which people review; the registry holds what came out."}
    {option "Order an image's layers by when each last changed.", rejected_because "The same recipe would give different images depending on its history. The recipe's own order is plain, and only Docker's hosts gain from it."}
    {option "Look moving names up at every build.", rejected_because "Two builds of one commit would differ, and nobody would have asked for the change."}
)
consequences {
    accepted (
        "Updating a tool changes one entry of the lock file, makes one layer, and uploads that layer and a manifest."
        "Any machine that can read the registry goes on from what any other made. A shared build cache is not a thing to set up."
        "Two parts cannot both write a file, even with the same content. What several tools add to, such as a list of what is installed, becomes a folder with a file from each."
        "A `@system` part, such as packages from `apt`, does depend on what is under it. It is made again only when its own definition changes or on request, so it does not follow its package archive by itself."
        "Layers say that they can change places, for arsonist's hosts to use later."
        "Each finished part is a small manifest and a tag in the image's repository, or in one the recipe names."
    )
    deferred (
        "Removing records that no recipe uses any more from the store."
    )
}
---

## Rationale

Layers are archives laid over each other, and two that share no path give the
same files in either order. A Dockerfile cannot say that of two steps, and
Docker names an unpacked layer by itself and all that is under it, so it treats
every step as if it depended on all before.

A recipe says what each part depends on, and the build holds it to that: a step
sees only what its part lists, and parts that overlap are refused. What a part
is made from can then name the result, and a result once made serves every
image and machine.
