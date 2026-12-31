# Image builds

`arsonist build` makes OCI images from a recipe, in place of a Dockerfile. A
Dockerfile is a list of steps, each on top of all before it. A recipe is a set
of parts, each of which says what it needs, and images made of them. The
[design](../design/build.md) describes the mechanics and compares the two.
The decisions record [why arsonist builds images](../../plan/decisions/image-builds.md),
[why from parts](../../plan/decisions/build-parts.md) and
[how steps run](../../plan/decisions/build-steps.md).

It builds Linux images, for `linux/amd64` and `linux/arm64`. Windows images
come later.

## Recipes

> [spec:ars:def:build.recipe]
> A recipe is a Styx file that says what images are made of. A part is a named
> piece of a recipe that yields one tree of files for each platform. An image
> is a base with any number of parts added to it, and the configuration a
> container starts with.

> [spec:ars:syn:build.recipe.syntax]
> A recipe has the top-level fields `root`, `include`, `args`, `store`,
> `parts` and `images`. Part and image names are lowercase ASCII letters,
> digits, dots, underscores and hyphens, starting with a letter or digit. A
> part's value is tagged with its kind: `@files`, `@fetch`, `@run` or
> `@system`. The fields of each are those of the schema
> ([spec:ars:req:build.recipe.schema]). Unless the command line names a file,
> the recipe is `image.styx` in the current folder.

> [spec:ars:req:build.recipe.validate]
> Before it looks anything up, downloads, runs or writes anything, a build
> MUST read the whole recipe with its included files and refuse it for: a
> field or tag it does not know; a value of the wrong form; a name of a part,
> arg or image that is not there or is there twice; parts that need each other
> in a circle; a part of another kind where a `@system` part has to be named;
> a `@system` part with neither `run` nor `files`; and an image that lists a
> part twice. It MUST report every fault it finds,
> each with its file, line and column, and warn of a part that nothing uses.

> [spec:ars:req:build.recipe.schema]
> What a recipe and its lock file may hold MUST be written down as Styx
> schemas, `recipe.schema.styx` and `lock.schema.styx` in
> `crates/arsonist-build/src/`, which say of every field what it is for. Each
> schema and its parser MUST know the same fields and tags, and a schema MUST
> NOT refuse a file the parser accepts. `arsonist build schema` MUST print
> them, and the binary MUST carry the recipe's where Styx's own tools find it
> without running anything. The parser alone decides whether a file is
> accepted: an editor's check of the schema may see less.

> [spec:ars:sem:build.recipe.include]
> `include` names other files, seen from the file that names them. Their
> `args` and `parts` count as the recipe's own, and their `root` is their own.
> An included file has no `images`. A file included twice counts once.

> [spec:ars:req:build.args]
> A recipe's `args` are values that `--arg NAME=VALUE` can change. Each has a
> default, or is `@required`, and a build that needs a required one without a
> value MUST fail. A part or image sees only the args it lists. Changing an
> arg MUST NOT cause anything that does not list it to be made again. Every
> build also has `TARGETPLATFORM`, `TARGETARCH`, `BUILDPLATFORM` and
> `BUILDARCH`, with the values BuildKit gives them, for what lists them.

> [spec:ars:syn:build.placeholders]
> `{NAME}` in a string of a part or image stands for the arg of that name,
> which it has to list. In an image's `env`, a name that is not a listed arg
> stands for the base's variable, or for nothing where the base has none. `{{`
> and `}}` stand for braces. A `run` script is never changed: it gets its args
> as environment variables.

> [spec:ars:sem:build.per-platform]
> `@per-platform` gives a field one value for each platform. A build for a
> platform it does not list fails. A part's `platforms` limits it to those:
> an image for another platform leaves it out, and a part that needs it there
> fails validation.

## Files

> [spec:ars:req:build.files]
> `files` maps each destination, an absolute path in the image, to where it
> comes from: a path or pattern, or several; `@file`, which adds a mode or an
> owner; `@text`, written in the recipe; `@dir`, an empty folder; or `@link`, a
> symbolic link. A destination without a trailing `/` takes exactly one file
> or folder, the latter with all that is in it. One with a trailing `/` is a
> folder that takes any number, each at its path below the pattern's leading
> folders that have no wildcard. A pattern that matches nothing MUST fail the
> part. `*` matches within one name and `**` matches any number of folders.

> [spec:ars:req:build.files.attributes]
> Files MUST belong to 0:0 unless `owner` says otherwise. Files from the
> recipe's `root` MUST get mode 0755 when their owner may execute them and 0644
> when not, folders 0755, so that a checkout's umask does not count. Files
> from an archive or image MUST keep their mode and extended attributes.
> `@text` files get 0644 and `@dir` folders 0755 unless `mode` says otherwise.
> Symbolic links MUST be copied as links and never followed out of the tree
> they are in.

> [spec:ars:req:build.source]
> Files from the recipe's `root`, for `@files` and for a step's `source`, MUST
> be regular files, folders and links below it. In a git checkout, `.git` MUST
> be left out, and a file git ignores MUST be left out unless a pattern without
> a wildcard names it. Their modification times MUST NOT count for anything.

## Fetching

> [spec:ars:req:build.fetch]
> A `@fetch` part takes files from an `https` address, a file of a GitHub
> release, a git commit or another image. An archive (tar, plain or compressed
> with gzip, xz, zstd or bzip2, or zip) MUST be recognized by its content and
> unpacked, unless `unpack` is false, and `strip` leading folders dropped.
> Anything else is one file, named as the last part of its address. Entries
> with an absolute path, a `..`, or a link that leads out of the archive MUST
> fail the part.

> [spec:ars:req:build.fetch.integrity]
> A download MUST have the length and SHA-256 checksum the lock file has for
> it, and the one the recipe gives in `sha256`, before anything reads its
> content. A plain `http` address MUST be refused unless the recipe gives its
> checksum. A redirect MUST NOT lead from `https` to `http`. A `token` MUST go
> to the address's own host alone, never to one it redirects to. A lookup,
> connection or server that briefly fails MUST be tried again.

## Steps

> [spec:ars:def:build.step]
> The step of a `@run` or `@system` part is its program with all it may use:
> the system it runs on (`on`), the parts, source files, caches, secrets,
> network and environment the part lists. It sees nothing else of the machine
> that builds.

> [spec:ars:req:build.run]
> A `@run` part's tree MUST be what its step leaves in `/out`, with the modes
> and owners it has there, and nothing else the step wrote. A step that leaves
> `/out` empty MUST fail.

> [spec:ars:req:build.system]
> A `@system` part's tree MUST be every change its step makes to the root
> filesystem: files added, changed and deleted, and folders whose mode or owner
> changed. `files` are put in first and count as changes. Left out are
> `/dev`, `/proc`, `/sys`, `/run` and `/tmp`, which are the step's own; its
> source, caches and `/out`; and `/etc/hostname`, `/etc/hosts` and
> `/etc/resolv.conf`.

> [spec:ars:req:build.step.with]
> The parts a step lists in `with` MUST be in its root filesystem while it
> runs, and MUST fit each other and the system under them as an image's parts
> do ([spec:ars:req:build.image.conflicts]). They are not part of the step's
> own tree. A `@run` step may change their files, which has no effect after it
> ends. A `@system` step that does MUST fail, naming the file, since the change
> would be missing from the image.

> [spec:ars:req:build.step.environment]
> A step MUST start with the environment, user's home and `PATH` of the image
> it is on, then its args, then its `env`, and with `SOURCE_DATE_EPOCH` set to
> the time layers are dated with. It MUST NOT get any variable of the shell
> that ran the build. `run` is a script for `shell`, by default
> `/bin/sh -eu`, or with `@exec` a program and its arguments. It runs as root
> unless `user` says otherwise, in `/src` when it has `source`, and in `/` when
> not, unless `workdir` says otherwise. It has no terminal and no input.

> [spec:ars:req:build.step.isolation]
> A step MUST run as root of a virtual machine of its own, with the isolation
> of an on-demand sandbox run, booted from the merged layers it is on. The
> machine MUST end with the step. The daemon MUST run steps only for the peers
> its configuration lets build, within the limits of their sandbox runs.

> [spec:ars:req:build.step.in-place]
> Where no virtual machine can be started, a step MAY run in place: as root of
> the building machine, in mount, process and network namespaces of its own on
> an overlay of its layers. This does not isolate the machine from the step,
> so it MUST happen only with `--in-place`, or in a guest of arsonist's, which
> ends with its job. A build with neither, and no way to start a virtual
> machine, MUST fail before it does anything and name the parts that need a
> step.

> [spec:ars:req:build.step.platform]
> A step runs on the processor its image is for, or with `runs_on @builder` on
> the building machine's. Where the machine cannot run a step's platform, the
> build MUST fail before it does anything, and name the part and the platform.

> [spec:ars:req:build.step.network]
> A step MUST have no network unless `network` says otherwise. `@egress` gives
> it the sandbox's `egress`, and `@allow` its `allowlist` with the names and
> address ranges listed.

> [spec:ars:req:build.step.secrets]
> A step can read each secret it lists as `/run/secrets/<name>`, a file on a
> memory filesystem that only the step's user can read. Their values come from
> `--secret NAME=FILE` or `--secret NAME=env:VARIABLE`. A build that needs a
> secret it was not given MUST fail before it does anything, unless the recipe
> lists it as `@optional`. A secret's value MUST NOT be in a key, a record, a
> log line or an error, and a part whose tree holds the value of a secret of 8
> or more bytes in a file, as it is, MUST fail. `ssh true` gives the step an
> SSH agent that signs with the builder's.

> [spec:ars:req:build.step.cache]
> A `cache` folder keeps its files from one build to the next, by its name, its
> platform and the recipe's `store`. A step MUST NOT depend on what is in it,
> and nothing in it is part of a tree or a key. Two steps that use one cache
> MUST take turns.

> [spec:ars:req:build.step.failure]
> When a step fails, or takes longer than its `timeout`, the build MUST say
> which part it was, show its output, and fail once the steps already running
> have ended. Parts that finished MUST be kept for the next build. `arsonist
> build shell PART` MUST open a shell in the system the part's step gets, with
> the same files, caches, secrets and network.

## Layers and images

> [spec:ars:req:build.layer+1]
> Each part added to an image MUST be one layer, and so MUST each `@system`
> part under it. A layer MUST list only what its part put there, sorted by
> path, with numeric owners and no names, access times or other traces of the
> machine; a folder above its files is listed only if the part itself made it
> or set its mode or owner. A modification time later than the build's date,
> 2000-01-01T00:00:00Z, MUST be that date. Two builds of one tree MUST give
> layers with the same uncompressed digest on any machine.

> [spec:ars:req:build.image.conflicts]
> The parts added to an image MUST NOT depend on their order. A build MUST
> refuse an image in which two of them have the same path, unless both have it
> as a folder with the same mode and owner; one has something other than a
> folder where another has a path below; or one adds a path below a symbolic
> link of the base. A path the base has MUST also be refused, unless the part
> lists it, or a folder above it, in `replaces`, or both have a folder there.
> The message MUST name the path and both parts.

> [spec:ars:req:build.image.order]
> An image's layers MUST be its base's, then those of its `add` in the order it
> lists them. The descriptor of each added layer MUST carry the annotations
> `nu.necessary.arsonist.part`, the part's name, and
> `nu.necessary.arsonist.order`, `any`, which say that the layer can change
> places with the others so marked. An image of more than 125 layers MUST be
> refused, since Docker cannot run it.

> [spec:ars:req:build.image.config]
> An image MUST start with its base's configuration, as Docker keeps it: `env`,
> `labels`, `expose` and `volumes` add to the base's, any other field takes
> the place of the base's, and an `entrypoint` drops the base's `command`. A
> `@system` part's own `env` and `user` are its step's alone. A base whose
> configuration has `ONBUILD` triggers MUST be refused, naming them. With base
> `@none` an image holds its parts alone.

> [spec:ars:req:build.image.check]
> An image's `check` MUST run in the finished image, as a step of its own with
> the image's user and environment and no network, before the image or any
> record of it leaves the machine. When it fails, nothing is pushed, loaded or
> written, for any platform.

> [spec:ars:req:build.image.docker]
> Images MUST be OCI images that Docker pulls, loads, runs and builds `FROM`
> without knowing of arsonist: layers are tar compressed with gzip, or with
> zstd where the image asks for it, and deleted paths are marked as OCI marks
> them. An image for one platform is a manifest, and one for several is an
> index of them.

## Reuse

> [spec:ars:def:build.key]
> A part's key for a platform is the SHA-256 digest of all that its tree
> depends on: its kind and fields with placeholders filled in, except comments
> and `platforms`; the values of the args it lists; the digests of the images
> and the keys of the parts it names; the checksums or commit of what it
> fetches; the paths, modes and content of the files it takes from `root`; the
> time in the lock file's `rebuilds`; and the version of the key's own format.

> [spec:ars:req:build.reuse]
> A finished part MUST be recorded by its key, with its layer's digests. A
> build MUST NOT fetch for or run a part whose key has a record, on this
> machine or in the recipe's `store`, whose layer is still there. It MUST NOT
> download a layer it only has to name. So a change to one part makes that part
> and the ones that need it, and nothing else, on any machine that can read the
> store.

> [spec:ars:req:build.explain]
> For each part a build MUST say whether it reuses it or makes it, and if it
> makes it, what changed since the last record it knows: which field, arg, file,
> image, download or part. `--plan` MUST say so without making anything.

> [spec:ars:req:build.parallel]
> Parts that do not need each other MUST be made at the same time, up to
> `--jobs`, whose default follows the machine's processors and memory.

> [spec:ars:req:build.store]
> With `--push`, each record MUST be kept in `store` as an OCI manifest tagged
> `part-<key>` with the part's layer, after the layer itself. Without
> `--push`, nothing is written to a registry. `store` is by default the
> repository of the first image's first name. Each layer that is used from it
> MUST have the digest its record gives.

## The lock file

> [spec:ars:req:build.lock]
> The lock file of `NAME.styx` is `NAME.lock.styx` beside it. It MUST hold the
> digest of every image the recipe names by tag, the address, length and
> checksum of every download, and the commit of every git ref, with the time
> each was looked up. A build MUST take what the lock file has and MUST NOT
> look it up again. What the recipe has and the lock file lacks, or has for
> another address, ref or name, MUST be looked up and added, and what the
> recipe no longer names dropped. With `--locked` a build MUST fail instead of
> changing the lock file. The file is written whole, sorted, in one form.

> [spec:ars:req:build.lock.update]
> `--update` MUST look up everything the recipe names again, and
> `--update PART` only what that part names. `--rebuild PART` MUST set the
> part's time in `rebuilds`, which makes it again though nothing it names
> changed, as for newer packages from `apt`. Both MUST say what changed.

## Output

> [spec:ars:req:build.push]
> `--push` MUST upload what the registry does not have, taking a layer from
> another repository of the same registry without uploading it where the
> registry allows that, and set the image's names, and any given with `--tag`,
> last, once every platform's image is there and its check has passed. A push
> that fails MUST leave every name as it was. The client MUST scope its
> credentials to the repositories it reads and writes.

> [spec:ars:req:build.load]
> `--load` MUST publish the image for the machine's own platform as a new
> generation of the local image `local/<image>`, through the staging,
> publication and retention of pulled images, for stacks, pools and sandbox
> runs of this machine.

> [spec:ars:req:build.write]
> `--oci FILE` MUST write the image as a tar of an OCI layout, which `docker
> load` reads. `--files DIR` MUST write the image's added parts as plain files,
> without its base. Neither may leave a partial result behind.

> [spec:ars:syn:build.command]
> `arsonist build [FILE]` builds every image of a recipe, or those named with
> `--image`, for all their platforms or those named with `--platform`. It
> takes `--arg`, `--secret`, `--tag`, `--locked`, `--update [PART]`,
> `--rebuild PART`, `--plan`, `--jobs`, `--in-place`, `--push`, `--load`,
> `--oci` and `--files`. Without one of the last four it makes and checks the
> images and keeps their parts for the next build. `arsonist build check`
> validates a recipe, `build schema` prints the schemas, `build shell` opens a
> part's system and `build import` converts a Dockerfile.

## Dockerfiles

> [spec:ars:req:build.import]
> `arsonist build import DOCKERFILE` MUST write a recipe that builds the same
> images: one for each stage no other stage uses, or the one named with
> `--target`. Comments MUST be kept beside what they were beside. An
> instruction or flag it cannot convert MUST fail the conversion with its line
> and the reason, never be left out in silence. `ONBUILD`, `# syntax=` other
> than Docker's own, and Windows Dockerfiles are among those.

> [spec:ars:req:build.import.equivalent]
> An image built from a converted recipe MUST have the same files as the one
> Docker builds from the Dockerfile, with the same types, modes, owners, link
> targets, extended attributes and content, and the same configuration.
> Modification times, the layers themselves, and files that differ between two
> of Docker's own builds do not count. The conversion MUST be tested so on the
> Linux Dockerfiles of this repository and on ones that use every
> instruction and flag it converts.
