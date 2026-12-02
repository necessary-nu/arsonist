# arsonist

Buildkite agents in single-use Firecracker microVMs, booted straight from
OCI images.

A host runs a fixed set of **slots**. A slot boots a microVM, the VM's agent
takes one job (`--disconnect-after-job`), and when the job is done the VM is
thrown away and the slot boots a new one. Every job starts from a clean root
filesystem, gets its own kernel, and can run a real `dockerd`. No Docker,
sysbox or privileged containers on the host.

It is one static binary. On the host it converts images, sets up the
network and runs the slots under systemd; inside each VM the same binary is
init.

## How it works

```
image (any OCI/Docker image with buildkite-agent on its PATH)
  │  arsonist images update: resolve tag → linux/amd64 digest, download the
  │  layers, flatten them, stream through mkfs.erofs
  ▼
/var/lib/arsonist/images/<ref>/<digest>/rootfs.erofs      ← current symlink
/var/lib/arsonist/kernel/<digest>/vmlinux                 ← current symlink

arsonist@<slot>.service ── per boot ─┬─ initrd.cpio: arsonist as /init, plus this
                                     │  boot's config, token and shared files
                                     ├─ rootfs.erofs (hard link, read-only)
                                     ├─ scratch.ext4 (new, empty)
                                     ├─ cache.ext4 (the slot's, kept)
                                     └─ jailer ─▶ firecracker ─▶ guest
```

**Images** are ordinary container images. The host checks each pool's tag
every five minutes. A new digest is downloaded and its layers flattened the
way overlayfs would stack them, whiteouts and opaque directories included,
then streamed into `mkfs.erofs`. The image config's `Env` is kept, as Docker
would have set it. An image with no `buildkite-agent` on its `PATH` is
refused before it can reach a slot.

**Every boot** gets a fresh initramfs holding this binary as `/init` and a
JSON config: the agent's token, name and tags, the image's environment, the
cache paths, and copies of the host files listed under `[[files]]` (hooks,
secrets). Secrets live in the guest's memory, nowhere on its disks. Nothing
in the image has to know about arsonist.

**In the guest**, init finds the drives by superblock (the one erofs, and
ext4 labels `arsonist-scratch` and `arsonist-cache`), puts the image under an
overlay whose upper layer is the scratch disk, and switches into it. It
mounts what a container runtime would, binds each `cache.paths` entry from
the cache disk, binds the shared files, starts `dockerd` if the image has
it, and runs `buildkite-agent start --disconnect-after-job`, by default with
`--no-pty`: jobs get no terminal, so a tool that would prompt (ssh asking
about a host key, git for a password) fails instead of waiting for an
answer. When the agent
exits, init stops everything, puts the cache disk away cleanly and resets
the VM. Firecracker exits and the slot boots the next VM.

**The kernel** is Amazon Linux's `microvm-kernel-*` tree built with
Firecracker's own guest config for that series, which is the combination
Firecracker validates, plus [`kernel/arsonist.config`](kernel/arsonist.config).
CI publishes it as `ghcr.io/necessary-nu/arsonist-kernel:latest`, a public
package, and hosts pull it like any image. Its source is the Amazon Linux
tag `KERNEL_TAG` in [`kernel/Dockerfile`](kernel/Dockerfile) names, configured
as that file says; the image carries the resulting `/config` beside
`/vmlinux`.

**Networking**: slot _n_ gets a tap `arsonist<n>` and the _n_th /30 of
`network.subnet`. The kernel configures the guest from `ip=`, so the guest
runs no DHCP. The host NATs the guests out; guests cannot reach each other
or open connections to the host.

**Isolation**: Firecracker runs under its jailer, chrooted, as its own uid
per slot (`uid_base + n`), inside the slot unit's cgroup. A VM's memory and
CPUs are bounded by its size.

**The ssh agent**: with `[ssh_agent]` configured, jobs find an agent at
`SSH_AUTH_SOCK` whose one key is an Ed25519 key in OpenBao's transit
engine. Guest init bridges that socket over vsock to the slot on the host,
which answers as [bao-ssh-agent](crates/bao-ssh-agent) and has OpenBao sign.
Jobs can use the key for as long as their VM lives, but cannot take it
away: it is not in the VM, and nor is the AppRole the host logs in to
OpenBao with. Every signature is logged under the slot that asked for it.

## Stopping and rolling out

There is nothing to drain. Each slot boots its next VM from whatever
`current` points at once its job ends, and a running VM keeps the image it
booted from, since its jail holds hard links to it.

`systemctl stop arsonist@linux-1` asks the guest to stop with Ctrl-Alt-Del.
Init passes one SIGTERM to the agent, which finishes its job and exits; then
the VM resets and the slot stops. A second stop signal kills the VM.

Upgrading arsonist itself works the same way: replace the binary, and each
slot restarts into the new one between jobs.

By default a slot's cache disk starts over when its pool's image changes.
It also starts over when it is more than `cache.reset_usage` full at boot,
when its configured size changes, or when `e2fsck` cannot repair it.

To hold a pool on a known-good image, pin its digest:
`image = "ghcr.io/divvun/divvun-actions:ubuntu-latest@sha256:…"`.

## Setting up a host

Requirements: x86_64 with `/dev/kvm`, systemd with cgroup v2, and apt for
the automatic package install (Ubuntu 24.04 is what this targets).

Hosts need registry credentials only for private images their pools boot,
saved with `arsonist auth login`; the kernel needs none.

```sh
gh release download --repo necessary-nu/arsonist --pattern arsonist-x86_64-linux
sudo install -m 755 arsonist-x86_64-linux /usr/local/bin/arsonist
sudo arsonist setup          # e2fsprogs, erofs-utils, iproute2, nftables; pinned Firecracker; example config
sudoedit /etc/arsonist/config.toml
echo -n "$BUILDKITE_AGENT_TOKEN" | sudo install -m 600 /dev/stdin /etc/arsonist/agent-token
echo -n "$GHCR_TOKEN" | sudo arsonist auth login ghcr.io -u <github user>   # private images only
sudo arsonist install        # systemd units, one arsonist@<slot> per slot
sudo arsonist status
```

For the ssh agent, make the transit key and an AppRole that may only use
it, as [bao-ssh-agent's README](crates/bao-ssh-agent/README.md#setting-up-openbao)
shows. Then give the host the AppRole, and register the key with the git
host:

```sh
echo '{"role_id": "…", "secret_id": "…"}' | sudo install -m 600 /dev/stdin /etc/arsonist/openbao-approle.json
sudo arsonist ssh-agent public-key   # add this to the git host, e.g. a bot account's SSH keys
sudo arsonist ssh-agent serve /tmp/a.sock & SSH_AUTH_SOCK=/tmp/a.sock ssh -T git@github.com
```

Slots read the config again before every boot, so an edit applies from
each slot's next job. Run `install` again when slots are added or removed:
it enables new ones, and stops removed ones once their jobs finish.

If Docker also runs on the host, its FORWARD policy is handled through the
`DOCKER-USER` chain. Any other default-drop FORWARD policy (ufw) has to
allow `arsonist+`.

## Operating

|                                |                                                    |
| ------------------------------ | -------------------------------------------------- |
| Logs (agent and guest console) | `journalctl -u arsonist@linux-1 -f`                |
| Image conversions              | `journalctl -u arsonist-images`                    |
| Convert now                    | `sudo systemctl start arsonist-images`             |
| Stop a slot after its job      | `sudo systemctl stop arsonist@linux-1`             |
| Stop it now, killing the job   | `sudo systemctl kill -s SIGKILL arsonist@linux-1`  |
| Empty a slot's cache           | `sudo arsonist slot reset-cache linux-1`           |
| See what a guest would get     | `arsonist images export <image> -o rootfs.tar`     |
| See the whole kernel boot      | `[kernel] args = ""`, then restart the slot        |

A guest that cannot start (a broken image, `dockerd` not coming up, the
agent failing to register) waits 60 seconds before it resets, so a bad
release shows up as slots repeatedly logging the failure, not as a tight
boot loop. The host backs off the same way when Firecracker itself fails.

Jobs can read `/run/arsonist/vm.json` for the slot, host, image digest and
kernel digest they run on.

## Developing

arsonist builds and runs on Linux only. On a Mac, test in a container and
cross-build:

```sh
docker run --rm -v "$PWD:/src" -w /src rust:1 cargo test --workspace
cargo zigbuild --release --target x86_64-unknown-linux-musl
docker buildx build --platform linux/amd64 --output type=local,dest=out kernel/
scripts/qemu-boot.sh out/vmlinux target/x86_64-unknown-linux-musl/release/arsonist
crates/bao-ssh-agent/scripts/e2e.sh
```

`scripts/qemu-boot.sh` boots a guest the way a slot does, but under QEMU
with no KVM needed, against a stand-in image whose `buildkite-agent` reports
what it finds. It boots twice on one cache disk. The first job runs to the
end; the second is stopped with Ctrl-Alt-Del and must still finish. Its
guest also reaches an ssh agent on the host over vsock, which needs
`/dev/vhost-vsock` where Docker runs.

`crates/bao-ssh-agent/scripts/e2e.sh` runs the agent against OpenBao's dev
server and logs in to sshd with it, before and after OpenBao revokes the
agent's token.

The Linux binary must be static: the initramfs holds nothing else, so the guest
has no libc to load. Firecracker slot execution refuses a dynamically linked build.

## Planning and specifications

The repository tracks its contracts in [`docs/spec`](docs/spec) and work in
[`plan/main.styx`](plan/main.styx), using nplan with the `ars` rule namespace.
The planned Apple backend is specified in [`docs/spec/crabapple.md`](docs/spec/crabapple.md).
Implementation annotations identify the code responsible for a rule. Test
annotations identify relevant assertions; they do not prove that every part
of a rule is tested or that a VM integration test has been run.

Use `nplan next` for ready work, `nplan spec status` for coverage, and
`nplan audit` before reconciling with `nplan sync`. Commit tracked work through
`nplan commit` so the plan and validation evidence stay together.

`nplan check` runs formatting, Clippy and workspace tests using the installed
Rust toolchain on Linux and macOS:

```sh
nplan check
```

The QEMU guest and OpenBao integration scripts remain separate checks.
Crabapple confinement, cross-job isolation and teardown requirements require
`/test/e2e` evidence from real macOS VMs; unit tests or Linux guests do not
satisfy that criterion.

The macOS host commands and OCI bundle format are documented in
[`docs/design/crabapple.md`](docs/design/crabapple.md), with configuration in
[`config.macos.example.toml`](config.macos.example.toml). Real macOS VM tests
are opt-in through `macos-vm-tests` and require `CRABAPPLE_EXECUTABLE` and
`CRABAPPLE_TEST_IMAGE`. They run as the current unprivileged user; they never
create system accounts or install system services.

The host/executor acceptance test uses an executor built with its `vm-tests`
feature. Package that executable with the normal signing identifier and the
normal App Sandbox/virtualization entitlements:

```sh
cargo build --manifest-path crates/crabapple/Cargo.toml --locked --features vm-tests
sh crates/crabapple/package.sh crates/crabapple/target/debug/crabapple /path/to/Crabapple.app
CRABAPPLE_EXECUTABLE=/path/to/Crabapple.app/Contents/MacOS/crabapple \
CRABAPPLE_TEST_IMAGE=/path/to/prepared-macos-image \
cargo test --locked --features macos-vm-tests --test apple_executor -- --nocapture
```

The test exercises actual file, process, network and framework disk-access
denials inside that executor before and during VM execution, directly and
through a temporary current-user launchd service. Synthetic files, a disposable
process and loopback listeners supply positive controls. Missing instrumentation
fails the test. The additional code and fixture-copying path are excluded from
normal builds. These assertions cover the attempted operations; separate-slot
accounts and complete framework-helper containment remain unverified.

This acceptance test currently fails its framework NAT-denial assertion on
macOS 27.2 (26B123): the sandboxed executor can start an independent NAT
attachment. The check uses diskless firmware VMs and never attaches the prepared
guest disk to NAT. Cleanup runs before reporting the failure, both directly and
through the user-domain service. See the [confinement findings](docs/design/crabapple.md)
for the evidence and limits. Crabapple is not ready for CI deployment while
this boundary remains unresolved.

Run the complete OCI download/publication/boot test with optimized decompression:

```sh
cargo test --release --locked --features macos-vm-tests --lib images::publication::tests::native -- --nocapture
```

That test packages the source image into a disposable OCI layer. Set
`CRABAPPLE_TEST_BUNDLE` to reuse a fixture bundle made from the same source
image and host metadata; the registry download, integrity checks, publication,
and VM boot still run.

## Licence

EUPL-1.2. See [LICENSE](LICENSE).
