# Images

## Registry pulls

> [spec:ars:req:images.registry+1]
> A pull MUST resolve an OCI or Docker image to a single manifest. For an index, it MUST choose the first entry that declares the requested target platform (`linux/amd64`, `linux/arm64`, `darwin/arm64`, or `windows/amd64`) and fail if none matches. The identity returned to the caller MUST be the SHA-256 digest of the selected manifest's bytes.

> [spec:ars:syn:images.registry.reference]
> An image reference has the form `[registry/]repository[:tag][@digest]`. Each repository component starts with a lowercase ASCII letter or digit and may also contain dots, underscores and hyphens. A tag has 1–128 ASCII letters, digits, dots, underscores or hyphens and starts with a letter, digit or underscore. A digest consists of `sha256:` followed by 64 lowercase hexadecimal digits.

> [spec:ars:sem:images.registry.selector]
> A first path component containing a dot or colon, or equal to `localhost`, selects a registry. Other references use Docker Hub, where a single-component repository expands under `library/`. The Hub hosts `index.docker.io` and `registry-1.docker.io` canonicalize to `docker.io`. The pull uses the explicit digest first, then the explicit tag, then `latest`. A pinned image name consists of the canonical registry and repository followed by `@` and its digest.

> [spec:ars:def:images.registry.credentials]
> Registry credentials are Docker `config.json` authentication entries keyed by registry host. The client recognizes an explicit username and password or a base64-encoded pair split at its first colon. It normalizes Docker Hub aliases and treats a missing credentials file as an empty credential set.

> [spec:ars:req:images.registry.challenge]
> On HTTP 401 the client MUST answer at most one authentication challenge per GET and scope the cached authorization to the API host and repository. Basic authentication requires registry credentials. For Bearer authentication the client MUST request a token at the supplied realm, forward the supplied service and scope when present, and default the scope to pull access for the repository. It MUST accept either token field, `token` or `access_token`.

> [spec:ars:req:images.registry.integrity]
> A manifest requested by a `sha256:` digest and every downloaded image config MUST match the expected digest. A layer download MUST match both its declared byte count and its SHA-256 digest. The client MUST limit manifest bodies to 4 MiB and config bodies to 16 MiB.

## Layer merging

> [spec:ars:req:images.layers]
> Given blobs in base-to-top order, the merger MUST emit a single tar stream containing the surviving paths and their required parent directories. The plan's path count and membership MUST include directories implied by surviving entries.

> [spec:ars:sem:images.layers.compression]
> The layer reader recognizes gzip and zstd by their leading magic bytes and reads other input as plain tar. It concatenates gzip members and reads successive zstd frames, skipping skippable frames encountered within a recognized zstd stream.

> [spec:ars:syn:images.layers.paths]
> Entry paths and hard-link targets are sequences of byte components separated by slashes. Normalization discards empty components and `.` and rejects any `..` component. A normalized empty entry path denotes the archive root and is skipped. Symbolic links keep their target bytes.

> [spec:ars:sem:images.layers.precedence]
> For duplicate entries at one path in a layer, the last entry wins. An upper entry shadows the same path below it. An upper non-directory also shadows lower descendants, even when a still higher layer subsequently recreates that directory.

> [spec:ars:sem:images.layers.whiteouts]
> A `.wh.NAME` marker removes a lower path named `NAME` and its descendants. A `.wh..wh..opq` marker hides lower contents of its containing directory. Other `.wh..wh.*` bookkeeping entries are ignored. Entries added in the marker's layer remain eligible for output. The emitted filesystem omits these markers.

> [spec:ars:req:images.layers.hardlinks]
> A surviving hard link to an earlier regular file in the same layer MUST retain that version's data when the target path is replaced or hidden above it. The merger MUST write the data under the first surviving link's name and point subsequent surviving links to that name.

> [spec:ars:req:images.layers.parents]
> The tar stream MUST emit each parent directory once before its children, using the highest surviving directory entry's metadata. An implied directory without an explicit entry MUST use mode 0755, UID and GID zero, and modification time zero.

> [spec:ars:def:images.layers.pax]
> The output archive uses ustar headers and per-entry PAX records. PAX carries paths and link targets exceeding the 100-byte fields, numeric size, UID, GID or modification time that exceeds its octal field, and source extended attributes such as file capabilities. Rewritten path, link target and size fields describe the emitted entry.

## Converted versions

> [spec:ars:req:images.versions]
> Before switching consumers to a new digest, conversion MUST finish the build and write `image.json` in a digest-specific staging directory. The updater MUST rename the completed directory into place and publish it by atomically replacing the relative `current` symlink. Resolving to the current digest MUST skip conversion. A previously completed generation may be selected again.

> [spec:ars:def:images.versions.directory+3]
> The kernel's versions live under `state_dir/kernel`. Pool image versions live
> under `state_dir/images/<ref-key>`, where `ref-key` is a deterministic,
> collision-resistant encoding of the complete canonical configured reference,
> including its digest when present. Within either directory, a version is
> named by the manifest's hexadecimal SHA-256 digest. Its `image.json` records
> the pinned reference, the canonical reference the generation was published
> for (`reference`), environment pairs, and optional OCI execution metadata
> (`entrypoint`, `cmd`, `user`, `working_dir`). Absent fields default to empty.

> [spec:ars:req:images.versions.identity]
> Two distinct canonical image references MUST NOT share a version directory.
> Before booting or reporting a generation, Arsonist MUST verify that its
> recorded pinned reference agrees with the requested canonical reference and
> any requested digest. A directory collision or mismatched generation MUST
> fail closed rather than selecting another reference's `current` generation.

> [spec:ars:sem:images.versions.environment]
> Image environment entries split at the first equals sign and retain their input order, including empty values and additional equals signs. Entries with an empty name or without an equals sign are discarded.

> [spec:ars:req:images.versions.kernel+1]
> Kernel conversion MUST extract the surviving regular-file kernel for the target Linux platform (`/vmlinux` checked for the four ELF magic bytes on `linux/amd64`; `/Image` checked for the ARM64 boot header magic `ARM\x64` at offset `0x38` on `linux/arm64`) and publish the file with mode 0644. A missing file, short header or magic mismatch MUST fail conversion.

> [spec:ars:req:images.versions.rootfs+2]
> Linux image conversion MUST reject a nonempty config OS or architecture other than the requested Linux target (`linux/amd64` or `linux/arm64`). It MUST stream the merged tar into `mkfs.erofs` and pass `fsck.erofs` before publishing `rootfs.erofs` with mode 0644, without requiring any specific CI agent binary on `PATH`.

> [spec:ars:req:images.versions.retention]
> After switching `current`, pruning MUST keep the selected generation and at most one other completed generation, chosen by directory modification time. It MUST remove leftover partial directories. Hard links already held by a running jail keep that boot's files alive after their generation directory is removed.

> [spec:ars:req:images.versions.refresh]
> Image update runs sharing a state directory MUST serialize on its image lock. Each run MUST try the kernel and each distinct configured pool image, continue after individual conversion failures, and report a failing result if any update failed.

> [spec:ars:sem:images.versions.export]
> Image export resolves the requested reference, downloads its layers, and writes their merged tar directly to the selected output. Export consumes the registry image and requires neither a configured pool nor an existing converted generation.

## Local images

> [spec:ars:sem:images.local.reference]
> A reference whose first path component is `local` names a local image: one
> published on this host from files, never pulled. The rest of it follows the
> repository and tag syntax of a registry reference, without a digest. Its
> versions live in the directory its reference names, as a pulled image's do.
> `docker.io/local/NAME` still names Docker Hub.

> [spec:ars:req:images.local.registry]
> Arsonist MUST NOT contact a registry for a local image: `images pull` and
> `images export` MUST refuse one. The updater MUST count a pool's local image
> as up to date when it has a current generation, and as a failed update when
> it has none.

> [spec:ars:req:images.local.import]
> `images import` MUST publish a directory's `disk.img`, `nvram.bin` and
> `macos.json` as a new generation of a local macOS image, holding the image
> lock and going through the updater's staging, publication and retention.
> Before staging anything it MUST refuse a backend other than `crabapple`, a
> reference that is not local, a disk or auxiliary storage that is missing,
> empty or not a regular file, and metadata that exceeds 64 KiB, has fields
> other than `hardware_model`, or whose hardware model is empty or not
> base64. A failed import MUST leave `current` as it was and no staging
> directory behind.

> [spec:ars:req:images.local.copy]
> An import MUST copy each file as an APFS clone owned by the importer where
> the filesystem allows one, and otherwise as a sparse copy that leaves the
> source's zero runs unallocated. It MUST publish the disk and auxiliary
> storage read-only, at the source's lengths.

> [spec:ars:def:images.local.version]
> An imported generation is named by the SHA-256 digest of its reference, its
> `macos.json` and the time of the import in nanoseconds, so each import is a
> new generation. Its `image.json` records the macOS metadata, the pinned
> reference `local/NAME[:TAG]@import:<digest>`, and `local`: the source
> directory and the import time in Unix seconds.

> [spec:ars:req:images.local.status]
> `arsonist status` and `images import` MUST show a local image as imported,
> with its source directory, import time and generation, and MUST NOT present
> the generation as a registry digest.
