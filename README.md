# arsonist

Hardware-isolated microVMs from OCI images on **Linux** (Firecracker & Windows-on-KVM), **Apple silicon macOS** (Crabapple), and **Windows `x86_64`** (Arrowslit).

Every workload boots a fresh VM with its own kernel, clean copy-on-write root filesystem, and per-slot network/identity isolation—then discards the VM on exit. No Docker daemon, sysbox, or privileged host containers.

## Modes

| Mode | Driven by | Best for | Guide |
| --- | --- | --- | --- |
| **CI pools (slots)** | `systemd` / `launchd` / Windows Services looping one job per boot | Ephemeral CI runners (Buildkite, GitHub Actions, GitLab, custom) | [Operating](docs/guides/operations.md) |
| **On-demand sandboxes** | `arsonist serve` (Unix socket / named pipe API) or `arsonist run` | Untrusted code execution, multi-tenant workloads, coding agents | [Sandboxes](docs/guides/sandboxes.md) |
| **Service stacks** | `arsonist stack up` (`systemd` on Linux, stack supervisor on macOS) | Multi-VM application stacks with least-privilege links, TLS SNI & overlap deploys | [Stacks](docs/guides/stacks.md) |
| **Image builds** | `arsonist build` (`image.styx` + `image.lock.styx`) | Deterministic, VM-isolated OCI builds & Dockerfile import without Docker | [Image Builds](docs/guides/build.md) |

All three modes share the same image pipeline, `/30` per-VM network isolation, persistent named volumes, scoped host bridges, and optional OpenBao SSH signing (`bao-ssh-agent`).

## Supported platforms

| Host | Executor (`backend`) | Guest `platform` | Stacks | Example config |
| --- | --- | --- | --- | --- |
| Linux `x86_64` (`/dev/kvm`) | `firecracker` | `linux/amd64` | Yes | [`config.example.toml`](config.example.toml) |
| Linux `x86_64` (`/dev/kvm`) | `windows-kvm` | `windows/amd64` (VMs & OCI containers) | — | [`config.windows-kvm.example.toml`](config.windows-kvm.example.toml) |
| Apple silicon macOS | `crabapple` | `darwin/arm64`, `linux/arm64` | Yes (`linux/arm64`) | [`config.macos.example.toml`](config.macos.example.toml) |
| Windows `x86_64` (Hyper-V) | `windows-container` / `windows-hyperv` | `windows/amd64` | — | [`config.windows.example.toml`](config.windows.example.toml) |

## Architecture

```mermaid
flowchart TB
    ci["<b>CI Pools</b><br/>systemd · launchd · SCM"] --> core
    api["<b>On-Demand Sandboxes</b><br/>arsonist serve · CLI"] --> core
    stk["<b>Service Stacks</b><br/>arsonist stack up"] --> core

    core["<b>Shared Control Plane</b><br/>OCI images · /30 net · volumes · bridges · SSH"]

    core --> fc
    core --> wkvm
    core --> cb
    core --> win

    fc["<b>Linux (firecracker)</b><br/>Jailer + Firecracker<br/>EROFS · static /init<br/>TAP + nftables · vsock"]
    wkvm["<b>Linux KVM (windows-kvm)</b><br/>QEMU/KVM · OVMF · swtpm<br/>MAP_PRIVATE snaps · NTFS<br/>viosock · 2025 UVM HCS"]
    cb["<b>macOS (crabapple)</b><br/>Virtualization.framework<br/>macOS & linux/arm64 guests<br/>smoltcp Link · vsock · StackRouter"]
    win["<b>Windows (arrowslit)</b><br/>Hyper-V HCS containers<br/>Gen 2 VMs · diff VHDX<br/>HNS VFP ACLs · AF_HYPERV"]
```

## Quick start

Example on `x86_64` Linux (see [Platform Setup Guides](docs/guides/platforms.md) for macOS, Windows, and `windows-kvm`):

```sh
gh release download --repo necessary-nu/arsonist --pattern arsonist-x86_64-linux
sudo install -m 755 arsonist-x86_64-linux /usr/local/bin/arsonist
sudo arsonist setup
sudoedit /etc/arsonist/config.toml
sudo arsonist install
sudo arsonist status
```

Run an ephemeral sandbox with streaming stdio, a locked volume, a host bridge, and no internet:

```sh
arsonist run \
  --image ghcr.io/example/agent:latest \
  --volume tenant_a:/home/agent/profile:512 \
  --bridge mcp:tcp:4400 \
  --network none \
  -- /usr/local/bin/agent-acp
```

## Documentation

### Guides
- [Platform Setup](docs/guides/platforms.md) — host setup, guest images, `arsonist-init`, Tart/local macOS images, and Windows services
- [Image Builds](docs/guides/build.md) — `image.styx` recipes, lock files, registry part cache, Dockerfile import, and `build shell`
- [On-Demand Sandboxes](docs/guides/sandboxes.md) — `[sandbox]` config, `arsonist serve`, peer isolation, and the HTTP API
- [Service Stacks](docs/guides/stacks.md) — `stack.toml`, grants, `links`, TLS SNI passthrough, zero-downtime `deploy = "overlap"`, Linux & macOS supervision
- [Operating](docs/guides/operations.md) — `[runner]` pools, OpenBao SSH signing, logs, rollouts, and CLI cheatsheet
- [Developing](docs/guides/developing.md) — building, cross-compiling, QEMU boots, and live VM / acceptance test suites

### Architecture & Specifications
- **Design docs**: [Build](docs/design/build.md) · [Sandbox](docs/design/sandbox.md) · [Stacks](docs/design/stacks.md) · [Stack Networks](docs/design/stack-networks.md) · [Crabapple](docs/design/crabapple.md) · [Arrowslit](docs/design/arrowslit.md) · [Windows KVM](docs/design/windows-kvm.md)
- **Specifications**: [`docs/spec/`](docs/spec) (tracked with `nplan` under namespace `ars`)
- **Work breakdown**: [`plan/main.styx`](plan/main.styx)
- **Crates**: [`arsonist-base`](crates/arsonist-base) (what the host crates share: logging, external commands, signals, and the names, ports and networks configurations hold) · [`arsonist-config`](crates/arsonist-config) (the host configuration) · [`arsonist-oci`](crates/arsonist-oci) (registry client, image layers and tar archives) · [`arsonist-vm`](crates/arsonist-vm) (what every guest's boot needs: machine configurations, jails, the initramfs, disks, volumes and host networking) · [`arsonist-images`](crates/arsonist-images) (converting images and kernels into what a host boots) · [`arsonist-build`](crates/arsonist-build) (image builds from recipes) · [`arsonist-mesh`](crates/arsonist-mesh) (the host mesh's data plane) · [`arsonist-stack`](crates/arsonist-stack) (stacks: service VMs, jobs and the networks that join them) · [`arsonist-client`](crates/arsonist-client) (daemon client) · [`arsonist-init`](crates/arsonist-init) (static Linux `/init`) · [`bao-ssh-agent`](crates/bao-ssh-agent) (OpenBao SSH signing) · [`crabapple`](crates/crabapple) (macOS VZ executor) · [`arrowslit`](crates/arrowslit) (Windows Hyper-V executor)

## Developing

```sh
nplan check   # format, clippy, bundle lint, and workspace unit tests
```

See [Developing Arsonist](docs/guides/developing.md) for cross-compilation, kernel builds, and live VM test instructions.

## Licence

EUPL-1.2. See [LICENSE](LICENSE).
