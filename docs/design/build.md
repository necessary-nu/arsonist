# Image builds: design

The [spec](../spec/build.md) defines the contract. This describes how
`arsonist build` meets it, and holds a recipe against a Dockerfile, feature by
feature. Nothing here is implemented yet.

## Parts and images

```text
   ci.styx + ci.lock.styx + the files of `root`
        │
        ▼
   parts ─────────────────────────────────────────────┐
     @files    from the recipe's folder               │  each: one tree of files
     @fetch    download, unpack, pick                 │  per platform, found by
     @run      a step on a system, keeps /out         │  its key, made once
     @system   a step on a system, keeps every change ┘
        │
        ▼
   images = a base (a @system part, an image or nothing)
          + any set of the other parts, one layer each
          + configuration
          → check → push, load or write
```

The first three kinds do not know what they are put on, so they fit anywhere.
A `@system` part is a change to one particular system and stays on top of it.
Most of a Dockerfile's steps are of the first kinds and do not say so.

[`docs/examples/build`](../examples/build) has three recipes that validate
against the [schema](../../crates/arsonist-build/src/recipe.schema.styx): a CI image with tools
that change often (`ci.styx`, with its lock file), a compiled server on a small
runtime (`server.styx`) and arsonist's own kernel, cross-compiled for two
processors, as `kernel/Dockerfile` builds it (`kernel.styx`).

## Updating one tool

`arsonist build ci.styx --update hfst --push`:

1. The recipe is read and checked whole.
2. The release's file that matches `asset` is looked up. Its address, length
   and checksum go into `ci.lock.styx`.
3. Keys are worked out for every part. Only `hfst` has a new one. The others
   have records in the store, which name their layers.
4. The file is downloaded, checked and unpacked, and its layer made.
5. The image is put together from descriptors. Its conflicts are checked
   against each part's list of paths, which its record has too.
6. The check runs in the finished image. This is the one thing here that needs
   the other layers, and a step.
7. The new layer, its record, the image's configuration and its manifest are
   uploaded, and the name is set last.

A recipe without a `check`, or a machine that has the layers from before, needs
nothing but the one download. That is why a check is worth keeping short but is
not required.

## Steps

### In a virtual machine

A step is a sandbox run with a root filesystem that is put together for it. The
builder is an ordinary program with no rights of its own. It asks the daemon,
as sandbox clients do.

```text
builder                       daemon (root)                guest
  layers, script, args   ──►  merges the layers into
                              an EROFS image, which it
                              keeps by its layers' digests
                              boots it with an empty
                              scratch disk            ──►  root = overlay on scratch
                                                           with parts, /src, caches
                                                           and secrets mounted
                              ◄── output ───────────────   runs the script
  tree of the part       ◄──  ◄── archive of changes ───   sends /out, or for a
                                                           @system part the
                                                           overlay's upper folder
```

`arsonist-init` already builds such an overlay for every boot, with the upper
folder on a disk made for that boot. For a `@system` part that folder is the
answer: it has every path the step added or changed, a character device 0/0 for
each it deleted, and the attribute `trusted.overlay.opaque` on each folder it
replaced. The guest writes it as a tar and the builder turns those two marks
into OCI's `.wh.NAME` and `.wh..wh..opq`. The host never mounts the disk a step
could write to; it only parses an archive, with the reader that already treats
image layers as hostile.

`/out`, `/src`, `/tmp` and the caches are folders of the scratch disk's own
filesystem, bound into place, not part of the overlay. So they are not in the
upper folder, and a build that starts Docker gets a fast storage driver for
free.

The parts in `with` are further lower layers of the overlay, above the system.
A `@system` step that changed one of their files would leave a copy in the
upper folder, which is how the build notices.

### In place

A CI job is in a guest that cannot start another. There the builder does what
init does: it mounts the overlay itself and runs the step in it with
namespaces of its own, a chroot and, unless the part asks for a network, no
interface but loopback. The upper folder cannot be on the guest's root, which
is an overlay already and which overlayfs refuses as an upper; it was the same
with Docker's storage ([spec:ars:req:runtime.guest.docker-storage]). So init
gives every guest a folder on the scratch disk's filesystem for this.

A step in place can reach what root of its machine can. In a job's guest that
is the job.

### Processors

The kernel recipe shows the way to build for another processor: its step runs
on the builder's own (`runs_on @builder`) and compiles for `TARGETARCH`. A step
that has to run on the target's processor needs a machine that has it. Records
make that bearable: the machine with that processor makes the part once, and
every other machine uses it.

## Layers

A layer has to come out the same on every machine, or two builders would never
agree on a digest. So a layer is written from a sorted list of paths, with
numbers for owners, with times no later than 2000-01-01, and without anything
that describes the machine. 2000-01-01 is safely past the 1980 DOS floor of zip
files (even across timezones) and avoids tools that treat epoch 0 as unset.

Times before that are kept, but few archives have any, so in practice every
file is dated 2000-01-01. That is what BuildKit does with `SOURCE_DATE_EPOCH`
and `rewrite-timestamp`, which its users have to turn on.

The compressed bytes depend on the compressor as well. The digest that must not
change is the uncompressed one, and a record says which compressed blob goes
with it, so a new version of arsonist does not upload every layer again.

A folder that a part's files need but the part did not make is not in its
layer. Docker and arsonist both make missing folders as 0755 and 0:0. If a part
listed `/usr` with a mode of its own, its place among the layers would decide
the mode of `/usr`.

### Conflicts

`divvun-actions` has a case of what this finds. Seven tools add a line to
`/etc/divvun-actions/installed-tools`. In a Dockerfile it works, and ties every
one of them to the ones before. As parts, the second would be refused, and the
answer is a folder with a file from each.

Another is a tool unpacked to `/lib/...` on Ubuntu, where `/lib` is a link to
`/usr/lib`. Its layer would put a folder where the link is, and whatever is
looked up through `/lib/...` would be gone. Docker's `COPY --link` does that in
silence. Here the path runs below a link of the base, which is refused with the
path to use.

## Keys and records

A key is what a part is made from, not what came out. For a part whose step has
a network it does not promise the same result twice: `apt-get update` gives
other packages tomorrow. That is as in Docker, and as there a part stays as it
is until something it names changes. `--rebuild ubuntu` says "again, please",
and leaves a line in the lock file, so the new packages are a change someone
made, in a commit, and not what happened to be there when a cache was empty.

A record is an OCI manifest in the store:

```text
tag           part-<key>
artifactType  application/vnd.necessary.arsonist.part.v1+json
config        the part's name, platform, key format, uncompressed digest and
              list of paths with their kinds, modes and owners
layers        the part's one layer
```

The path list is there so that an image can be checked for conflicts without
its layers. The layer is an ordinary one that the images point to as well.

Whoever can write to the store decides what images are made of, as whoever can
push the image does. So a build that may not push, such as one for a pull
request from outside, only reads it.

## The lock file

The lock file holds what goes in, and is for people to read in a review: one
address, length and checksum for each download, one digest for each image. It
replaces the markers `divvun-actions` changes by hand to get a newer build of
a tool, such as `REFRESH = "2026-12-24 (4)"`.

A rolling release such as `dev-latest` deletes the file a lock entry names once
there is a newer one. That does not break anyone who has the recipe, since the
finished part is in the store. Only a part that was never made, or whose record
is gone, needs the file, and its failure says to run `--update`.

## Against a Dockerfile

Everything Docker's reference has, as of BuildKit's `docker/dockerfile:1`:

| Dockerfile | Recipe | |
|---|---|---|
| `FROM image` | `base @image"…"`, or `on` of a step | same |
| `FROM scratch` | `base @none` | same |
| `FROM … AS name`, several stages | parts, which need no stage | better |
| `FROM --platform=$BUILDPLATFORM` | `runs_on @builder` | same |
| `RUN script`, heredocs | `@system` or `@run` with a script | better: stops at the first failure |
| `RUN ["a", "b"]` | `run @exec(a b)` | same |
| `RUN --mount=type=cache` | `cache`; one step at a time | same, but for `sharing=shared` and `private` |
| `RUN --mount=type=secret`, `--mount=type=ssh` | `secrets`, `ssh`; a secret found in the result fails the build | better |
| `RUN --mount=type=bind,from=…` | `with` for parts, `source` for files | better |
| `RUN --mount=type=tmpfs` | `/tmp` and `/run` always are the step's own | same |
| `RUN --network=none` | the default; `@egress`, `@allow(hosts…)` | better |
| `RUN --network=host` | not possible, on purpose | dropped |
| `RUN --security=insecure`, `--device` | a machine of its own needs no such right; no devices of the host | better, no devices |
| `COPY`, `--chown`, `--chmod` | `files` with `@file{mode, owner}` | same |
| `COPY --from=stage` | `add`, `with` | better |
| `COPY --from=image` | `@fetch{from @image"…"}` | same |
| `COPY --link` | how every part works | better: conflicts are found |
| `COPY --parents`, `--exclude` | `**` keeps folders; `@paths{include, exclude}` for `source` | same |
| `COPY <<EOF` | `@text` | same |
| `ADD url`, `--checksum`, `--unpack` | `@fetch`; the lock file always has the checksum | better |
| `ADD git-url`, `--keep-git-dir` | `@fetch{from @git{…}}`; `.git` is never kept | same, but for that |
| `ENV` | `env` of the step, or of the image | same |
| `ARG`, before or after `FROM` | `args`; only what lists one is made again | better |
| `TARGETARCH` and the like | the same names, for what lists them | same |
| `WORKDIR`, `USER`, `SHELL` | `workdir`, `user`, `shell` of a step or image | same |
| `ENTRYPOINT`, `CMD` | `entrypoint`, `command`, as lists only | same |
| `EXPOSE`, `VOLUME`, `LABEL`, `STOPSIGNAL` | `expose`, `volumes`, `labels`, `stop_signal` | same |
| `HEALTHCHECK` | `healthcheck` | same |
| `MAINTAINER` | a label | same |
| `ONBUILD` | none, on purpose | dropped |
| `# syntax=`, `# escape=`, `# check=` | none needed | dropped |
| `.dockerignore` | what git ignores, and `source` for each part | better |
| `docker build --target` | `--image` | same |
| `--platform a,b` | `platforms`; `--platform` for some of them | same |
| `--cache-from`, `--cache-to` | the store, always on | better |
| `--output`, `--load`, `--push` | `--files`, `--oci`, `--load`, `--push` | same |
| `--build-context name=…` | `root`, `include` | same |
| `--sbom`, `--provenance` | none yet; the lock file has the inputs | later |
| `docker bake` | several `images` in one recipe | better |
| `docker build --check` | `arsonist build check` | same |
| none | `check`: the image is tried before it is pushed | new |
| none | `--plan`: what would be made, and why | new |
| none | `--update` and the lock file | new |
| Windows images | none yet | later |

A Dockerfile's `USER` and `ENV` hold from their line on, for the steps after
them and for the image. In a recipe a step has its own and the image has its
own. The converter writes both.

### Converting

Docker's own parser rules are the hard part of a conversion, not its meaning: a
stage is a chain of `@system` parts, one for each `RUN` with the `COPY`s before
it as its `files`. That gives the same image and gains nothing yet. From there
a person, or a later version of the converter, turns steps that only download
into `@fetch` parts, one at a time, with the same image to compare with.

## Schemas

The schemas are what editors complete and explain recipes from. Styx's own
validator, at the revision cicada uses (`cd8a20d`), leaves out three things its
documentation has:

- It does not follow `@flatten` in an object, so shared fields are written out
  in each kind of part.
- It does not check a string's `pattern`.
- It takes a tagged value for a plain string, so `@exec"x"` passes where a
  script is meant.

So an editor will miss a mode of `0799`, and arsonist's parser must not. A test
holds the parser and the schemas to the same fields and tags, and runs the
examples through both.

## Code

| Where | What |
|---|---|
| `crates/arsonist-build/src/parse.rs`, `lock.rs` | reading, checking and writing the two files |
| `crates/arsonist-build/src/files.rs`, `fetch.rs` | patterns, the recipe's folder, downloads and archives |
| `crates/arsonist-build/src/layer.rs` | writing layers, path lists, conflicts |
| `crates/arsonist-build/src/key.rs`, `store.rs` | keys, records here and in the registry |
| `crates/arsonist-build/src/step.rs` | what a step sees, and steps in place |
| `crates/arsonist-build/src/image.rs` | configuration, manifests and output |
| `crates/arsonist-build/src/import.rs` | converting Dockerfiles |
| `crates/arsonist-build/src/host.rs` | what a build asks of the machine it runs on |
| `src/build/` | the command, steps in microVMs and the local image store |
| `crates/arsonist-oci/src/registry/` | gains uploads, which it has none of, and credentials for them |
| `crates/arsonist-oci/src/layers.rs` | reads layers and knows their marks for deleted files already |
| `crates/arsonist-init` | sends a step's changes, and gives guests a folder for steps in place |
| `src/sandbox/` | a request for a step, for peers that may build |

## What was tried

On 2026-12-25, with Docker 29 and its containerd image store:

- Two images were put together by hand from `alpine:3.20` and three small
  layers, in different orders, with both annotations on each layer. `docker
  load` took both, their files were the same to the byte, their programs and an
  added variable worked, and `docker build` went on `FROM` one of them.
- `maxLayerDepth` in Docker's source is 125.
- A health check and a stop signal in the configuration of such an image work,
  though the OCI format does not name the first.
- `COPY --link` of a file to `/lib/tool/` on `ubuntu:24.04` replaced the link
  `/lib`: `/lib/x86_64-linux-gnu` was gone, while `bash` and `perl` still ran.
- The three examples, and the lock file, validate against the schemas, and so do
  nine variations. 19 of 30 broken variants were refused, and the other eleven
  are of the kinds listed under [Schemas](#schemas). The patterns were tried by
  themselves against 104 good and bad values.

Not tried: Docker's older image store, pushing to a registry, anything with
zstd, and every step. The overlay's upper folder as a layer is how BuildKit's
own overlay snapshots work, but arsonist's init has not sent one yet.
