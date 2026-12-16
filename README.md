# arsonist

Single-use microVMs from OCI images on **Linux** (Firecracker & Windows-on-KVM), **Apple silicon macOS** (Crabapple), and **Windows x86_64** (Arrowslit).

Every run boots a fresh VM with its own kernel, clean copy-on-write root filesystem, and hardware isolation — then throws the VM away on exit. No Docker daemon, sysbox, or privileged containers on the host. The `arsonist` binary is the host controller and, on macOS and Windows, the guest bootstrap (`arsonist macos-guest`, `arsonist windows-guest`); Linux guests boot the small static `arsonist-init` as `/init`, which shares only the boot protocol with `arsonist`.

## Two ways to use it

| Mode | Driven by | Best for |
| --- | --- | --- |
| **CI pools (slots)** | `systemd` / `launchd` / Windows Services (SCM) looping one job per boot | Buildkite, GitHub Actions ephemeral runners, GitLab, or custom CI workers |
| **On-demand sandboxes** | `arsonist serve` (Unix-socket or Windows named-pipe API) or `arsonist run` (CLI) | Multi-tenant workloads, hosted coding/ACP agents, untrusted code execution |

Both modes share the same image pipeline, per-slot `/30` subnet & identity isolation, and Linux/macOS/Windows backends. Dynamic sandboxes lease non-overlapping slot indices above any configured static pools.

## Architecture

```mermaid
flowchart TB
    ci["<b>CI Pools</b><br/>systemd · launchd · SCM"] --> slot["arsonist slot run"]
    api["<b>On-Demand Sandboxes</b><br/>CLI · socket · pipe"] --> serve["arsonist serve"]

    slot --> core
    serve --> core

    core["<b>Shared Control Plane</b><br/>/30 net · per-slot ID<br/>volumes · bridges · SSH"]

    core --> fc
    core --> wkvm
    core --> cb
    core --> win

    fc["<b>Linux (firecracker)</b><br/>Jailer + Firecracker<br/>EROFS · static /init<br/>TAP + nftables · vsock"]
    wkvm["<b>Linux KVM (windows-kvm)</b><br/>QEMU/KVM · OVMF · swtpm<br/>MAP_PRIVATE snaps · NTFS<br/>viosock · 2025 UVM HCS"]
    cb["<b>macOS (crabapple)</b><br/>Virtualization.framework<br/>Warm snaps · APFS clone<br/>smoltcp Link · USB APFS"]
    win["<b>Windows (arrowslit)</b><br/>Hyper-V HCS containers<br/>Gen 2 VMs · diff VHDX<br/>HNS VFP ACLs · AF_HYPERV"]
```

### Generic CI runners (`[runner]`)

Arsonist is runner-agnostic. Configure a workload once under `[runner]` and override per pool under `[pools.<name>]`:

- `command` — guest argv for one job (optional on Linux, `windows-container`, and `windows-kvm` UVM mode, where the image's OCI `ENTRYPOINT`, `CMD`, `USER`, and `WORKDIR` are honoured automatically).
- `env` & `env_files` — static environment and host files read fresh and trimmed on every boot (kept in guest memory, never written to guest disks).
- `prepare` — optional host pre-boot hook receiving slot/image metadata as JSON on stdin and returning per-boot `command`/`env` JSON on stdout (for JIT registration tokens, dynamic labels, etc.).
- `dockerd` — if the Linux image ships `dockerd`, guest init starts it automatically so jobs can build and run containers inside their own VM.

### On-demand sandboxes (`[sandbox]`)

Built for services that need one hardware-isolated VM per request without granting the caller root:

- **Streaming stdio**: full-duplex stdin/stdout/stderr over vsock (Linux & `windows-kvm`), the guest Link (macOS), or HCS `HcsCreateProcess` pipes / `AF_HYPERV` (Windows) with bounded 64 KiB frames, backpressure, stdin EOF half-close, and exact guest exit-code propagation.
- **Named per-tenant volumes**: isolated ext4 (Linux), APFS (macOS), NTFS (`windows-kvm`), or NTFS VHDX (Windows) images under `<state_dir>/volumes/`, guarded by exclusive advisory `flock` (Unix) or exclusive `CreateFileW` share-mode (Windows) locks so concurrent runs cannot corrupt a volume and active volumes cannot be deleted.
- **Scoped host-service bridges**: expose allowlisted host Unix sockets or loopback TCP ports inside one guest (for example an MCP callback endpoint on `127.0.0.1:4400`) without exposing the host or LAN; revoked immediately when the run ends.
- **Per-run network policies**:
  - `none` — no NIC on Linux or Windows, no uplink on macOS; all egress dropped while stdio and bridges keep working.
  - `egress` — internet uplink only; host, other slots, loopback, and broadcast denied (nftables on Linux, `smoltcp` uplink on macOS, HNS NAT + VFP ACLs on Windows).
  - `allowlist` — default-deny egress except explicitly listed IPv4 CIDRs and host-resolved hostnames.
- **Local daemon (`arsonist serve`)**: mode `0660` Unix socket with `SO_PEERCRED` / `getpeereid` peer-UID access control on Linux/macOS, or an SDDL-protected overlapped full-duplex named pipe (`\\.\pipe\arsonist`) with `allowed_sids` on Windows, so unprivileged apps can launch VMs safely. It serves at most `max_requests` connections and `max_streams` streaming runs at once, turning the rest away before starting a thread for them, and gives each peer `request_timeout_secs` to send its whole request; a run whose caller hangs up is drained. Each peer UID or SID reaches only the runs it started and its own volumes, however many peers are allowed; `trust = "shared"` declares every allowed peer a mutually trusted administrator of every run and the shared volumes.
- **SSH signing for sandbox runs**: a run gets the host's `[ssh_agent]` only when root or the daemon's own account asked for it, or its peer UID is in `[sandbox] ssh_agent_peers` (empty by default). An operator whose provisioner's runs must sign, cicada's for instance, lists the provisioner's account there; trusting a peer with `trust = "shared"` does not lend it the key.
- **Secrets stay put**: a run's environment and inline files never appear in an answer, an error, a listing or a log line, and a Linux run's initramfs, which carries them, is readable only by the run's UID and deleted once Firecracker runs the VM.

### Service stacks (`[stacks]`)

On Linux (`firecracker`), an application can ship its long-lived services and one-shot jobs in a stack file, in place of a docker compose file, and Arsonist runs each unit as its own microVM under systemd. Units reach each other only along declared `links`, publish host ports only as the host's `[stacks.grants.<stack>]` allows, keep named volumes across restarts and image changes, and start in `after` order: after a service once it is ready, after a job once it has succeeded.

```sh
sudo arsonist stack up -f /opt/cicada/stack.toml --wait   # register, pull, start; restart changed services
sudo arsonist stack ps cicada                              # kind, state, readiness, address, ports, image
arsonist stack logs cicada server -f
sudo arsonist stack restart cicada server
sudo arsonist stack down cicada                            # keeps volumes unless --volumes
```

`stack up` writes `arsonist-stack@<stack>:<unit>.service` instances of one template, with a drop-in per unit, and enables them so they come back after a reboot; services restart five seconds after an exit, backing off to five minutes. See the [stack spec](docs/spec/stacks.md) and [design](docs/design/stacks.md).

Several services, in one stack or several, can share a host TCP port by TLS server name. A service publishes `443/tls`, and the host's grant gives it the names it answers to, with at most one default per port for a ClientHello that names no server or an unknown one:

```toml
# stack.toml
[services.ui]
publish = ["443/tls"]
[services.relay]
publish = ["443:3340/tls", "7842/udp"]

# /etc/arsonist/config.toml
[stacks.grants.cicada]
publish = ["443/tls", "7842/udp"]
server_names = { ui = ["ci.example.com"], relay = ["relay.ci.example.com"] }
tls_default = { 443 = "ui" }
```

`arsonist-publish.service` then reads each connection's ClientHello and passes the whole stream, unterminated, to the unit its name picks, from the client's own address; each unit keeps its keys and does its own ACME, TLS-ALPN-01 included. After an upgrade, `arsonist install` (or the next `stack up`) reloads it: the new binary takes over its listening sockets, and the old process finishes the connections it carries, so none is cut or refused. See [Publishing by server name](docs/design/stacks.md#publishing-by-server-name).

### OpenBao SSH signing (`[ssh_agent]`)

With `[ssh_agent]` configured, guests get `SSH_AUTH_SOCK` (or `\\.\pipe\openssh-ssh-agent` on Windows) backed by an Ed25519 key in OpenBao's transit engine via [bao-ssh-agent](crates/bao-ssh-agent). The private key and AppRole credentials never enter any VM, and every signature is logged under the requesting slot.

## Quick start

Pick the backend for your host and guest OS:

| Host | Guest | `backend` | Example config | Design doc |
| --- | --- | --- | --- | --- |
| Linux `x86_64` (`/dev/kvm`) | Linux OCI images | `firecracker` | [`config.example.toml`](config.example.toml) | [`docs/design/sandbox.md`](docs/design/sandbox.md) |
| Linux `x86_64` (`/dev/kvm`) | Windows VMs & OCI containers | `windows-kvm` | [`config.windows-kvm.example.toml`](config.windows-kvm.example.toml) | [`docs/design/windows-kvm.md`](docs/design/windows-kvm.md) |
| Apple silicon macOS | macOS VM images | `crabapple` | [`config.macos.example.toml`](config.macos.example.toml) | [`docs/design/crabapple.md`](docs/design/crabapple.md) |
| Windows `x86_64` (Hyper-V) | Windows OCI containers / VMs | `windows-container` / `windows-hyperv` | [`config.windows.example.toml`](config.windows.example.toml) | [`docs/design/arrowslit.md`](docs/design/arrowslit.md) |

### 1. Set up the host

#### Linux (`firecracker`)

Requires `x86_64` Linux with `/dev/kvm`, systemd (cgroup v2), and `apt` (Debian/Ubuntu) for `arsonist setup`.

```sh
gh release download --repo necessary-nu/arsonist --pattern arsonist-x86_64-linux
sudo install -m 755 arsonist-x86_64-linux /usr/local/bin/arsonist
sudo arsonist setup          # installs dependencies, pinned Firecracker, arsonist-init, and example config
sudoedit /etc/arsonist/config.toml
echo -n "$RUNNER_TOKEN" | sudo install -m 600 /dev/stdin /etc/arsonist/agent-token
echo -n "$GHCR_TOKEN"   | sudo arsonist auth login ghcr.io -u <user>   # private registries only
sudo arsonist install        # enables systemd units for slots, networking, image sync, and serve
sudo arsonist status
```

Linux guests boot `arsonist-init`, a small static program from the same release, which Arsonist looks for beside its own executable (here `/usr/local/bin/arsonist-init`) unless `[firecracker] init` names another path. Before each boot it checks that the init is static and speaks its boot protocol, and refuses to boot otherwise. The release's `arsonist` carries its `arsonist-init`, and `arsonist setup` installs it beside itself, so run `arsonist setup` again after upgrading; `arsonist status` shows the init and its boot protocol. Each release also publishes `arsonist-init-x86_64-linux` on its own, for a program that embeds Arsonist to ship and name with `[firecracker] init` (or `SandboxManager::with_linux_init`), and `arsonist setup --init PATH` installs a given build instead.

The Firecracker guest kernel (`ghcr.io/necessary-nu/arsonist-kernel:latest`) is pulled automatically. If `ufw` or another default-drop firewall runs alongside Arsonist, permit forwarding on `arsonist+` (Docker's `DOCKER-USER` chain is handled automatically).

#### Linux running Windows (`windows-kvm`)

Runs direct Windows VMs (Server or Windows 11) and stock `windows/amd64` OCI containers (via a warm-snapshotted Server 2025 LTSC UVM) on Linux `/dev/kvm`.

```sh
sudo apt install -y qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools ntfs-3g xorriso
sudo modprobe vhost_vsock
# Copy config.windows-kvm.example.toml -> /etc/arsonist/config.toml, then:
sudo arsonist setup
sudo arsonist install
```

To run standard `windows/amd64` OCI containers (`nanoserver:ltsc2025`, `servercore:ltsc2025`), build the stripped Server 2025 LTSC UVM image once (**2.95 GiB** compressed `qcow2`, **~150–235 ms** warm restore, **~43 MiB** marginal RAM per idle VM) and point `windows_kvm.uvm_image` at it:

```sh
./scripts/build-win2025-uvm.sh --oci-tar --benchmark
```

#### Apple silicon macOS (`crabapple`)

```sh
gh release download --repo necessary-nu/arsonist --pattern arsonist-aarch64-darwin --pattern Crabapple-aarch64-darwin.app.tar.gz
sudo install -m 755 arsonist-aarch64-darwin /usr/local/bin/arsonist
sudo tar -xzf Crabapple-aarch64-darwin.app.tar.gz -C /Applications
# Copy config.macos.example.toml -> /etc/arsonist/config.toml, then:
sudo arsonist setup          # verifies Crabapple entitlements and slot user accounts
sudo arsonist install        # registers launchd daemons
sudo arsonist snapshot warm  # optional: pre-warm APFS-cloned VM snapshots (~5 s warm vs ~15 s cold)
```

A pool can also boot a **local image**, published on the host from a VM's files rather than pulled from a registry. Name it `local/NAME[:TAG]` in the pool's `image`, then publish a directory holding `disk.img`, `nvram.bin` and `macos.json` (`{"hardware_model": "<base64 VZMacHardwareModel.dataRepresentation>"}`) as its next generation:

```sh
sudo arsonist images import local/xcode:16 /path/to/vm-files
sudo arsonist status         # image local/xcode:16 (local import 3f2a9c1d0b4e, 2026-12-09 10:00 UTC from /path/to/vm-files)
```

`arsonist images prepare-macos` makes such a directory from a stopped [Tart](https://tart.run) VM whose user logs in automatically, for example one with Xcode already installed. It clones the VM's disk (the VM itself is only read), mounts the clone's Data volume with ownership enabled, and installs this `arsonist` binary at `~/.arsonist/arsonist` with the launch agent `nu.necessary.arsonist.guest` that runs `arsonist macos-guest` at login. The guest's `arsonist` must be the host's own build, so prepare and import with the `arsonist` the host runs, and again after upgrading it. `--install HOST_PATH=GUEST_PATH` (repeatable) copies further files or directories onto the image, below `/Users`, `/Applications`, `/Library`, `/opt` or `/usr/local`, owned as the directory they land in:

```sh
sudo arsonist images prepare-macos --from-tart ~/.tart/vms/xcode-16 --guest-user admin \
  --out /var/tmp/xcode-16 \
  --install /usr/local/bin/my-agent=/Users/admin/.my-agent/my-agent
sudo arsonist images import local/xcode:16 /var/tmp/xcode-16
```

The import clones the files on APFS (or copies them sparsely elsewhere) and publishes them as `images update` publishes a pull: a new immutable generation, an atomic switch of `current`, and the previous generation kept for rollback. It refuses incomplete or invalid input without touching `current`. The updater never pulls a `local/` image; it reports a pool's local image as up to date once something has been imported, and as failed until then. Each import is a new generation, so a slot's cache is reset and its warm snapshot rebuilt, as after a pull of a new digest.

#### Windows `x86_64` (`windows-container` / `windows-hyperv`)

Enable the Hyper-V and Containers Windows features, install `arsonist-x86_64-windows.exe` and `arrowslit-x86_64-windows.exe`, copy [`config.windows.example.toml`](config.windows.example.toml) to `C:\ProgramData\arsonist\config.toml`, then run from an elevated prompt:

```powershell
arsonist setup
arsonist install
arsonist status
```

`install` registers a Windows service for each slot, the image updater (every five minutes) and, with `[sandbox]`, `arsonist serve`, all started automatically at boot (delayed), restarted ten seconds after a failure, and left stopped after `Stop-Service`. A stop waits for the running job: the service stays `STOP_PENDING` until it has finished, and a host shutdown waits for slots and `serve` the same way. Their logs are in the Application Event Log under source `Arsonist`; `arsonist slot logs <slot>` shows a slot's. To upgrade, rename the running `arsonist.exe` (Windows does not let it be overwritten), put the new one in its place or anywhere else, and run its `install`: each service restarts into it once its job is done.

`setup` and `install` give `C:\ProgramData\arsonist` and the state directory an owner and DACL that admit only `SYSTEM`, which the services run as, and Administrators. The services refuse to start while either lets anyone else in. On a host upgraded from an Arsonist that left them with `ProgramData`'s inherited ACL, run `arsonist setup` or `arsonist install` again: each first searches them for anything a non-administrator made or could have turned into a link, and lists what it finds, changing nothing, for you to remove.

### 2. Run on-demand sandboxes (optional)

Add a `[sandbox]` block to your config:

```toml
[sandbox]
socket = "/run/arsonist/daemon.sock"   # or \\.\pipe\arsonist with allowed_sids on Windows
max_concurrent = 4
allowed_uids = [1000]                  # each peer sees only its own runs and volumes
ssh_agent_peers = [1000]               # peers whose runs get the host's [ssh_agent]; none unless listed
images = ["ghcr.io/example/*"]         # what runs and pulls may name; peers pull only once this is set
memory = "2G"                          # a run's memory unless it asks for other
max_memory = "8G"                      # the most a run may ask for (default: memory)
max_vcpus = 8                          # likewise for vcpus
timeout_secs = 1800

[sandbox.bridges.mcp]
kind = "tcp"
port = 4400
```

Pull an image, start the daemon (or let `arsonist install` manage it), and launch ephemeral runs as an unprivileged user:

```sh
sudo arsonist images pull ghcr.io/example/agent:latest
sudo arsonist serve

# Streaming stdio, locked per-tenant volume, scoped bridge, no internet
# (first Ctrl-C drains cleanly; second Ctrl-C forces power-off)
arsonist run \
  --image ghcr.io/example/agent:latest \
  --volume tenant_a:/home/agent/profile:512 \
  --bridge mcp:tcp:4400 \
  --network none \
  -- /usr/local/bin/agent-acp

arsonist sandbox list
arsonist sandbox cancel <run-id>
arsonist volume list
arsonist volume delete tenant_a
```

#### Daemon HTTP API (`arsonist serve`)

| Endpoint | Behaviour |
| --- | --- |
| `GET /v1/health` | API version (`api_version`, `min_client_api_version`), whether a run can boot (`ready`, named `problems`: host, kernel, init, capacity), the kernel and init a run would boot, and capacity (`max_concurrent`, active runs, per-run `max_vcpus`, `max_memory_mib`, `max_scratch_mib`) |
| `GET /v1/runs` | Active sandbox runs (`id`, `image`, `slot`, `started_at_unix`, `owner`, `labels`) |
| `POST /v1/runs` | Streams NDJSON events (`started` with the run's `id`, `labels` and the pinned `image` and `kernel` it boots, `stdout`, `stderr`, `exited`, `error`); the request may carry `labels` (at most 32, printable), `scratch_mib` (at most `[sandbox] scratch`) and `detach` (the run outlives its client's connection) |
| `POST /v1/runs?stream=framed` | Upgrades (`101`) with `X-Arsonist-Run-Id` and `X-Arsonist-Started` (the `started` event as JSON) to full-duplex framed stdio |
| `GET /v1/runs/{id}/events?from=n` | Re-attaches to a detached run (`"detach": true` in the request) from event number `n`; events are numbered (`"n"`), output past 8 MiB is dropped oldest first with a `dropped` marker, and a run's events stay 10 minutes after it ends |
| `POST /v1/runs/{id}/cancel` | Graceful `SIGTERM` drain (`?force=1` powers off immediately) |
| `POST /v1/images/pull` | `{"reference": "…"}`: pulls and converts with the host's registry credentials; answers the `pinned` generation now current for it |
| `GET /v1/images` | Installed images (`reference`, `pinned`, `local`) |
| `GET /v1/volumes` | Named volumes, byte sizes, and lock state |
| `DELETE /v1/volumes/{name}` | Removes an unlocked volume (`409` if in use, `404` if absent) |

Services that run VMs through the daemon link [`arsonist-client`](crates/arsonist-client), which holds these wire types and a client that checks the daemon's identity before it sends a request, rather than arsonist itself.

### 3. Add OpenBao SSH signing (optional)

Create a transit key and scoped AppRole per [bao-ssh-agent's README](crates/bao-ssh-agent/README.md#setting-up-openbao), then:

```sh
echo '{"role_id":"…","secret_id":"…"}' | sudo install -m 600 /dev/stdin /etc/arsonist/openbao-approle.json
sudo arsonist ssh-agent public-key   # register on your git host
```

## Operating

- **Zero-downtime rollouts**: slots reload config between boots and pin the image digest they booted from. Stopping a slot drains the active job first; a second stop forces power-off.
- **Unified logs**: host and guest output goes to `journald` (Linux), `os_log` `nu.necessary.arsonist` (macOS), or Windows Event Log `Arsonist` — read anywhere with `arsonist slot logs`.
- **Guest metadata**: `$ARSONIST_VM_INFO` (`%ARSONIST_VM_INFO%` on Windows) points to `vm.json` (slot, host, image digest, and version).

| Task | Command |
| --- | --- |
| Status (host, slots, daemon, snapshots, stacks) | `sudo arsonist status` |
| Tail or query slot logs | `arsonist slot logs <slot> -f` / `--last 30m` |
| Pull or sync images | `sudo arsonist images pull <ref>` / `images update` |
| Publish a local macOS image | `sudo arsonist images prepare-macos --from-tart <vm dir> --guest-user <user> --out <dir>` / `images import local/<name> <dir>` |
| Active sandbox runs | `arsonist sandbox list` / `sandbox cancel <id>` |
| Warm snapshots (macOS & Windows) | `arsonist snapshot list` / `warm [--image <ref>]` / `prune` |
| Reset a slot's cache disk | `sudo arsonist slot reset-cache <slot>` |
| Export flattened OCI rootfs | `arsonist images export <ref> -o rootfs.tar` |
| Run an application's stack file | `sudo arsonist stack up [-f stack.toml] [--wait] [unit...]` / `stack down <stack> [--volumes]` |
| Inspect stacks | `sudo arsonist stack ls` / `stack ps [<stack>]` / `stack logs <stack> [unit] [-f] [--since -1h]` |
| Control stack units | `sudo arsonist stack start\|stop\|restart <stack> [unit...]` |
| Stack images and definition | `sudo arsonist stack pull [-f stack.toml]` / `arsonist stack config [-f stack.toml]` |
| Stack volumes (cold backup) | `sudo arsonist stack volume ls <stack>` / `export` / `import` / `rm` |

## Developing

Arsonist builds and tests natively on Linux, Apple silicon macOS, and Windows x86_64. Linux guests boot `arsonist-init` (`crates/arsonist-init`), which must be statically linked because it is copied directly into each VM's initramfs as `/init`; build it for `x86_64-unknown-linux-musl`.

```sh
# Format, clippy (all targets + macos-vm-tests), bundle lint, and unit tests
nplan check

# Cross-check the Windows target from Linux/macOS (requires x86_64-pc-windows-msvc rustup target)
cargo clippy --workspace --target x86_64-pc-windows-msvc --all-targets -- -D warnings

# Build the static guest init, and an arsonist that carries it for `arsonist setup`, as releases do
cargo build --locked -p arsonist-init --target x86_64-unknown-linux-musl
ARSONIST_INIT=$PWD/target/x86_64-unknown-linux-musl/debug/arsonist-init cargo build --locked -p arsonist

# Cross-compile static Linux binaries from macOS
cargo zigbuild --workspace --locked --target x86_64-unknown-linux-musl

# Boot a Linux guest under QEMU (no KVM required)
docker buildx build --platform linux/amd64 --output type=local,dest=out kernel/
scripts/qemu-boot.sh out/vmlinux target/x86_64-unknown-linux-musl/debug/arsonist-init

# Run a cicada-shaped stack and a builder end to end on real Firecracker
# (root and /dev/kvm; confined to network namespaces unless --host)
cargo build --release --locked --target x86_64-unknown-linux-musl -p arsonist -p arsonist-init
sudo scripts/stack-acceptance.sh

# Check the stack firewall and the publish proxy with real traffic in
# unprivileged namespaces, then publishing by server name on real
# Firecracker with real TLS (root and /dev/kvm; confined to namespaces)
scripts/stack-netns-test.sh
sudo scripts/tls-publish-acceptance.sh

# Boot real macOS guests end to end on Apple silicon (see src/apple/vm_tests.rs)
cargo build --workspace --bins --examples
sh crates/crabapple/package.sh target/debug/crabapple /private/tmp/Crabapple.app
cargo run --example macos_guest_fixture -- ~/.tart/vms/<vm> /private/tmp/arsonist-fixture admin
CRABAPPLE=/private/tmp/Crabapple.app/Contents/MacOS/crabapple \
  ARSONIST_FIXTURE=/private/tmp/arsonist-fixture GUEST_HOME=/Users/admin \
  cargo test --features macos-vm-tests apple::vm_tests -- --test-threads 1 --nocapture

# Run live Windows Hyper-V & container tests on a Windows x86_64 host (Administrator)
cargo build --workspace --bins
cargo test --features windows-vm-tests windows::vm_tests -- --test-threads 1 --nocapture

# Run live Windows KVM tests on a Linux x86_64 host with /dev/kvm
BIN=$(cargo test --lib --features windows-kvm-tests --no-run --message-format=json | python3 -c 'import sys,json; [print(m["executable"]) for l in sys.stdin if (m:=json.loads(l)).get("executable") and m.get("target",{}).get("name")=="arsonist"]')
sudo "$BIN" windows_kvm::vm_tests --test-threads=1 --nocapture

# OpenBao SSH agent e2e test
crates/bao-ssh-agent/scripts/e2e.sh
```

## Specs & Design

- Specifications: [`docs/spec/`](docs/spec) (tracked with `nplan` under namespace `ars`)
- Design docs: [`docs/design/sandbox.md`](docs/design/sandbox.md), [`docs/design/stacks.md`](docs/design/stacks.md), [`docs/design/crabapple.md`](docs/design/crabapple.md), [`docs/design/arrowslit.md`](docs/design/arrowslit.md), [`docs/design/windows-kvm.md`](docs/design/windows-kvm.md)
- Work breakdown: [`plan/main.styx`](plan/main.styx)

## Licence

EUPL-1.2. See [LICENSE](LICENSE).
