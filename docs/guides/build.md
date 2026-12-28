# Image Builds

`arsonist build` builds deterministic, digest-pinned OCI images from Styx recipes (`image.styx`), without a Docker daemon.

## Why Styx recipes

- **Order-independent parts**: A recipe declares named `parts` and assembles `images` from them. Parts that write overlapping paths are refused unless the overriding part explicitly declares `replaces`.
- **Reproducible layers**: Every layer is sorted by path, carries normalized permissions and owners, omits host timestamps, and clamps mtimes to `2000-01-01T00:00:00Z`. The same inputs produce the same layer digest on any machine.
- **Pinned inputs**: External images, downloads, GitHub releases, and git commits are recorded by digest in a sibling lock file (`image.lock.styx`) committed alongside the recipe.
- **Shared registry cache**: Each part is keyed by a hash of its resolved inputs and cached both locally and in the target registry (`store`), so CI runners and developer machines skip unchanged parts without re-downloading layers they do not need.
- **VM-isolated steps**: Build steps (`@run`, `@system`) run in Firecracker microVMs by default with no network (`@none`) unless opted into `@egress` or an allowlist. Inside an arsonist CI job VM, steps automatically run in place in isolated namespaces; `--in-place` opts into namespace execution on Linux hosts without nested KVM.

## Minimal recipe

```styx
// image.styx
parts {
  build @run{
    on @image"docker.io/library/rust:1.100-trixie"
    source ("Cargo.toml" "Cargo.lock" "src/**")
    cache { "/root/.cargo/registry" cargo }
    network @egress
    workdir "/src"
    run "cargo build --release && install -Dm755 target/release/app /out/usr/local/bin/app"
  }
}

images {
  app {
    name ("ghcr.io/example/app:latest")
    platforms (linux/amd64)
    base @image"docker.io/library/debian:trixie-slim"
    add (build)
    user "10001:10001"
    entrypoint ("/usr/local/bin/app")
    check { run "/usr/local/bin/app --version" }
  }
}
```

See [`docs/examples/build/`](../examples/build/) for complete recipes (`server.styx`, `ci.styx`, `kernel.styx`).

### Part kinds

| Kind | Produces |
| --- | --- |
| `@files` | Files copied from the recipe's root directory (`.git` and `.gitignore` excluded for globs), inline `@text`, `@dir`, and `@link`. |
| `@fetch` | Files unpacked from an HTTP/HTTPS archive, GitHub release, git commit, or another OCI `@image`. |
| `@run` | Files written under `/out` by a command running on `on` (with optional `source`, `with`, `cache`, `secrets`, `ssh`). |
| `@system` | The filesystem diff (including OCI whiteouts) left on `on` by a package-install or system-setup command, excluding `/tmp`, `/proc`, `/sys`, `/dev`, `/src`, `/out`, and caches. |

## Usage

```sh
# Validate recipe syntax, args, types, and part graph
arsonist build check [image.styx] [--arg NAME=VALUE]

# Preview what will be reused (local or registry store) vs made, and why
arsonist build [image.styx] --plan

# Build and push images + part cache records to the registry
arsonist build [image.styx] --push [--tag REF] [--locked]

# Build locally into arsonist's local/<image> store, an OCI tar, or plain files
arsonist build [image.styx] --load
arsonist build [image.styx] --oci out.tar
arsonist build [image.styx] --files out-dir/

# Refresh pinned lock entries (all or one part), or force a part rebuild
arsonist build [image.styx] --update [PART]
arsonist build [image.styx] --rebuild PART

# Pass secrets (mounted under /run/secrets/<NAME>; scrubbed from errors and refused in output layers)
arsonist build [image.styx] --secret TOKEN=env:MY_TOKEN --secret KEY=/path/to/key

# Run steps in isolated Linux namespaces without a VM
sudo arsonist build [image.styx] --in-place --oci out.tar
```

## Importing Dockerfiles & debugging steps

Convert an existing Linux Dockerfile into a Styx recipe:

```sh
arsonist build import Dockerfile -o image.styx
arsonist build check image.styx
```

Open an interactive shell inside any `@run` or `@system` part's exact environment (base image, `with` parts, `source`, caches, secrets, network mode):

```sh
arsonist build shell <part> [--file image.styx] [--in-place]
```

Print the embedded Styx schemas for editor validation:

```sh
arsonist build schema recipe
arsonist build schema lock
```

## Authentication

`arsonist build` loads registry credentials from `images.auth_file` (`/etc/arsonist/auth.json` by default) and falls back to `$DOCKER_CONFIG/config.json` or `~/.docker/config.json` when absent. During `--plan` or non-push local builds, unreadable/private remote `store` repositories (`401`/`403`/`404`) degrade with a warning to local build planning.

See [`docs/design/build.md`](../design/build.md) and [`docs/spec/build.md`](../spec/build.md) for the full specification.
