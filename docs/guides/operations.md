# Operating Arsonist

Day-2 operations for CI runner pools, SSH signing, logging, and CLI administration.

## CI runner pools (`[runner]`)

Arsonist is runner-agnostic. Define defaults under `[runner]` and override per pool under `[pools.<name>]`:

- `command` — Guest argv for one job. Optional on Linux, `windows-container`, and `windows-kvm` UVM mode, where the image's OCI `ENTRYPOINT`, `CMD`, `USER`, and `WORKDIR` are used automatically.
- `env` & `env_files` — Static environment variables and host files read fresh and trimmed on every boot (kept in guest memory, never written to guest disks).
- `prepare` — Optional host pre-boot hook that receives slot/image metadata as JSON on stdin and prints per-boot `command`/`env` JSON on stdout (useful for JIT registration tokens or dynamic labels).
- `dockerd` — On Linux, if the guest image ships `dockerd`, `arsonist-init` starts it automatically so jobs can build and run containers inside their own VM. Its data in `/var/lib/docker` is on the cache disk if `[cache] paths` lists that directory (the default), and otherwise on the VM's scratch disk, so size `scratch` for the images a job pulls.

## OpenBao SSH signing (`[ssh_agent]`)

With `[ssh_agent]` configured, guests receive `SSH_AUTH_SOCK` (or `\\.\pipe\openssh-ssh-agent` on Windows) backed by an Ed25519 key in OpenBao's transit engine via [`bao-ssh-agent`](../../crates/bao-ssh-agent). The private key and AppRole credentials never enter any VM, and every signature is logged with the requesting slot.

1. Create a transit key and scoped AppRole following [bao-ssh-agent's setup guide](../../crates/bao-ssh-agent/README.md#setting-up-openbao).
2. Install the AppRole credentials and export the public key to register on your git host:
   ```sh
   echo '{"role_id":"…","secret_id":"…"}' | sudo install -m 600 /dev/stdin /etc/arsonist/openbao-approle.json
   sudo arsonist ssh-agent public-key
   ```

## Rollouts, logs, and guest metadata

- **Zero-downtime rollouts**: Slots reload configuration between boots and stay pinned to the image digest they booted from. Stopping a slot drains the active job first; a second stop forces power-off.
- **Unified logs**: Host and guest output goes to `journald` (Linux), `os_log` `nu.necessary.arsonist` (macOS), or Windows Event Log `Arsonist`—accessible everywhere with `arsonist slot logs`.
- **Guest metadata**: `$ARSONIST_VM_INFO` (`%ARSONIST_VM_INFO%` on Windows) points to `vm.json`, containing the slot name, host name, pinned image digest, and Arsonist version.

## CLI reference

| Task | Command |
| --- | --- |
| Overall host status (slots, daemon, snapshots, stacks) | `sudo arsonist status` |
| Tail or query slot logs | `arsonist slot logs <slot> -f` / `--last 30m` |
| Reset a slot's persistent cache disk | `sudo arsonist slot reset-cache <slot>` |
| Pull or update configured images | `sudo arsonist images pull <ref>` / `images update` |
| Export flattened OCI rootfs | `sudo arsonist images export <ref> -o rootfs.tar` |
| Prepare & import local macOS image | `sudo arsonist images prepare-macos --from-tart <vm> --guest-user <user> --out <dir>` / `images import local/<name> <dir>` |
| Manage active sandbox runs | `arsonist sandbox list` / `sandbox cancel <id>` |
| Manage warm snapshots (macOS & Windows) | `arsonist snapshot list` / `warm [--image <ref>]` / `prune` |
| Deploy or tear down a stack | `sudo arsonist stack up [-f stack.toml] [--wait] [unit...]` / `stack down <stack> [--volumes]` |
| Inspect stacks & logs | `sudo arsonist stack ls` / `stack ps [<stack>]` / `stack logs <stack> [unit] [-f]` |
| Control stack units | `sudo arsonist stack start\|stop\|restart <stack> [unit...]` |
| Stack images & config | `sudo arsonist stack pull [-f stack.toml]` / `stack config [-f stack.toml]` |
| Stack volume cold backups | `sudo arsonist stack volume ls\|export\|import\|rm <stack> ...` |
| Build OCI images from a Styx recipe | `arsonist build [image.styx] [--plan] [--push] [--load] [--oci FILE] [--files DIR] [--in-place]` |
| Validate recipe or print Styx schema | `arsonist build check [image.styx]` / `build schema [recipe\|lock]` |
| Import a Dockerfile or debug a build part | `arsonist build import Dockerfile [-o image.styx]` / `build shell <part>` |
