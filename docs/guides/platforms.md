# Platform Setup Guides

Arsonist separates the host executor (`backend`) from the guest image platform (`platform`, formatted as `os/arch`). Pick the section matching your host below.

| Host | `backend` | Supported guest `platform` | Example config |
| --- | --- | --- | --- |
| Linux `x86_64` (`/dev/kvm`) | `firecracker` | `linux/amd64` | [`config.example.toml`](../../config.example.toml) |
| Linux `x86_64` (`/dev/kvm`) | `windows-kvm` | `windows/amd64` | [`config.windows-kvm.example.toml`](../../config.windows-kvm.example.toml) |
| Apple silicon macOS | `crabapple` | `darwin/arm64` (default), `linux/arm64` | [`config.macos.example.toml`](../../config.macos.example.toml) |
| Windows `x86_64` (Hyper-V) | `windows-container` / `windows-hyperv` | `windows/amd64` | [`config.windows.example.toml`](../../config.windows.example.toml) |

---

## Linux (`firecracker`)

Requires `x86_64` Linux with `/dev/kvm`, `systemd` (cgroup v2), and `apt` (Debian/Ubuntu) for automated dependency installation.

```sh
gh release download --repo necessary-nu/arsonist --pattern arsonist-x86_64-linux
sudo install -m 755 arsonist-x86_64-linux /usr/local/bin/arsonist
sudo arsonist setup          # installs dependencies, pinned Firecracker, arsonist-init, example config
sudoedit /etc/arsonist/config.toml
echo -n "$RUNNER_TOKEN" | sudo install -m 600 /dev/stdin /etc/arsonist/agent-token
echo -n "$GHCR_TOKEN"   | sudo arsonist auth login ghcr.io -u <user>   # private registries only
sudo arsonist install        # enables systemd units for slots, networking, image sync, and serve
sudo arsonist status
```

### Guest kernel and `arsonist-init`

- **Kernel**: `ghcr.io/necessary-nu/arsonist-kernel:latest` is pulled automatically.
- **Init**: Linux guests boot the static `arsonist-init` binary as `/init`. Arsonist looks for `arsonist-init` beside its own executable unless `[kernel] init` (or `[firecracker] init`) specifies another path. Before booting, Arsonist verifies the binary is statically linked for the target architecture and matches its boot protocol.
- **Upgrades**: Release `arsonist` binaries embed their matching `arsonist-init`. Re-run `sudo arsonist setup` after upgrading (or pass `--init PATH` to install a custom build). Releases also publish standalone `arsonist-init-x86_64-linux` and `arsonist-init-aarch64-linux` binaries for embedders.
- **Firewall**: Docker's `DOCKER-USER` chain is handled automatically. If you run `ufw` or another default-drop firewall, allow forwarding on `arsonist+`.

---

## Linux KVM running Windows (`windows-kvm`)

Runs direct Windows VMs (Server or Windows 11) and stock `windows/amd64` OCI containers (via a warm-snapshotted Server 2025 LTSC UVM) on Linux `/dev/kvm`.

```sh
sudo apt install -y qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools ntfs-3g xorriso
sudo modprobe vhost_vsock
# Copy config.windows-kvm.example.toml -> /etc/arsonist/config.toml, then:
sudo arsonist setup
sudo arsonist install
```

### Building the Server 2025 UVM (for OCI containers)

To run stock `windows/amd64` OCI images (`nanoserver:ltsc2025`, `servercore:ltsc2025`), build the stripped Server 2025 LTSC UVM image once (~2.95 GiB compressed `qcow2`, ~150–235 ms warm restore, ~43 MiB marginal RAM per idle VM) and set `windows_kvm.uvm_image`:

```sh
./scripts/build-win2025-uvm.sh --oci-tar --benchmark
```

See [`docs/design/windows-kvm.md`](../design/windows-kvm.md) for architecture details.

---

## Apple silicon macOS (`crabapple`)

Crabapple runs inside Apple's `Virtualization.framework` with a strict two-entitlement App Sandbox and supports both **macOS (`darwin/arm64`)** and **Linux (`linux/arm64`)** guests on Apple silicon.

```sh
gh release download --repo necessary-nu/arsonist \
  --pattern arsonist-aarch64-darwin \
  --pattern Crabapple-aarch64-darwin.app.tar.gz
sudo install -m 755 arsonist-aarch64-darwin /usr/local/bin/arsonist
sudo tar -xzf Crabapple-aarch64-darwin.app.tar.gz -C /Applications
# Copy config.macos.example.toml -> /etc/arsonist/config.toml, then:
sudo arsonist setup          # verifies Crabapple entitlements and slot user accounts
sudo arsonist install        # registers launchd daemons
```

### macOS guests (`darwin/arm64`)

Pre-warm APFS-cloned snapshots to cut boot time from ~15 s cold to ~5 s warm:

```sh
sudo arsonist snapshot warm
```

#### Local and Tart images

Instead of pulling from a registry, you can publish a local image (`local/NAME[:TAG]`) from a directory containing `disk.img`, `nvram.bin`, and `macos.json` (`{"hardware_model": "<base64 VZMacHardwareModel.dataRepresentation>"}`):

```sh
sudo arsonist images import local/xcode:16 /path/to/vm-files
sudo arsonist status
```

To build that directory from a stopped [Tart](https://tart.run) VM configured for auto-login:

```sh
sudo arsonist images prepare-macos \
  --from-tart ~/.tart/vms/xcode-16 \
  --guest-user admin \
  --out /var/tmp/xcode-16 \
  --install /usr/local/bin/my-agent=/Users/admin/.my-agent/my-agent
sudo arsonist images import local/xcode:16 /var/tmp/xcode-16
```

Notes on `prepare-macos` and `images import`:

- `prepare-macos` APFS-clones the VM disk (the source Tart VM is read-only), installs the current `arsonist` binary at `~/.arsonist/arsonist` with the `nu.necessary.arsonist.guest` launch agent, and copies any repeatable `--install HOST_PATH=GUEST_PATH` entries beneath `/Users`, `/Applications`, `/Library`, `/opt`, or `/usr/local`.
- Re-prepare and re-import after upgrading `arsonist` so guest and host builds stay aligned.
- `images import` publishes an immutable generation, atomically flips `current`, keeps the prior generation for rollback, resets slot caches, and rebuilds warm snapshots. `images update` never attempts to pull `local/` images.

### Linux guests (`linux/arm64`) and stacks on macOS

Apple silicon hosts can also boot `linux/arm64` OCI sandboxes, slots, and [service stacks](stacks.md) natively via `VZGenericPlatformConfiguration` + `VZLinuxBootLoader`.

1. Install host filesystem tools (discovered automatically via `PATH`, Homebrew, or `[tools]` overrides in `config.toml`):
   ```sh
   brew install erofs-utils e2fsprogs
   ```
2. Install an `aarch64-unknown-linux-musl` `arsonist-init` binary beside `arsonist` (or set `[kernel] init = "/path/to/arsonist-init"`).
3. Select `platform = "linux/arm64"` on a pool, sandbox default, or CLI invocation (`arsonist run --platform linux/arm64 ...`). Stacks on `crabapple` target `linux/arm64` automatically.

See [`docs/design/crabapple.md`](../design/crabapple.md) and [`docs/spec/macos-linux.md`](../spec/macos-linux.md) for details.

---

## Windows `x86_64` (`windows-container` / `windows-hyperv`)

Enable the **Hyper-V** and **Containers** Windows features, install `arsonist-x86_64-windows.exe` and `arrowslit-x86_64-windows.exe`, copy [`config.windows.example.toml`](../../config.windows.example.toml) to `C:\ProgramData\arsonist\config.toml`, and run from an elevated prompt:

```powershell
arsonist setup
arsonist install
arsonist status
```

### Services, upgrades, and ACL hardening

- **Windows Services**: `install` registers delayed auto-start services for each slot, the 5-minute image updater, and (when `[sandbox]` is configured) `arsonist serve`. Stopping a service or shutting down the host waits in `STOP_PENDING` until the active job finishes. Logs go to the Application Event Log under source `Arsonist` (readable with `arsonist slot logs <slot>`).
- **Upgrades**: Rename the running `arsonist.exe` (Windows locks in-use executables), place the new binary in position, and run `arsonist install`. Each service restarts onto the new binary once its current job exits.
- **Directory permissions**: `setup` and `install` lock down `C:\ProgramData\arsonist` and the state directory so only `SYSTEM` and `Administrators` have access. Services refuse to start if permissions are looser. If upgrading from an older install with inherited `ProgramData` ACLs, re-run `arsonist setup` or `arsonist install`—it will report any non-administrator files or links it finds without modifying them so you can remove them first.

See [`docs/design/arrowslit.md`](../design/arrowslit.md) for details.
