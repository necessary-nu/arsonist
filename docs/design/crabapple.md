# Crabapple: how macOS guests run

The [spec](../spec/crabapple.md) says what must hold. This is how it does.

## A boot

```text
arsonist slot run macos-1                       (root, launchd daemon)
  ├─ clone image disk.img + nvram.bin ──▶ ~slot/Library/Containers/
  │                                        nu.necessary.arsonist.crabapple/Data/boot/
  ├─ write boot/vm.json
  ├─ Link: the guest's network, in userspace (smoltcp)
  └─ crabapple boot/vm.json                     (slot user, App Sandbox)
       fd 3 ◀── Ethernet frames ──▶ Link
       └─ Virtualization.framework ─▶ macOS guest
                                        └─ arsonist macos-guest (launch agent)
                                             └─ buildkite-agent start --disconnect-after-job
```

`src/apple/mod.rs` is the slot loop's macOS runtime, alongside the Linux one
in `src/slot.rs`; `src/slot/supervisor.rs` drives both.

1. **Prepare.** Find the pool's current image version. Clone its disk and
   auxiliary storage into the boot directory (`fs::copy` is `clonefile` on
   APFS), make or keep the cache disk, write `vm.json`, give it all to the
   slot's user, start the ssh agent's listener, and set up the Link.
2. **Start.** Run Crabapple as the slot's user with the Link's other end on
   fd 3. Crabapple builds the VM, boots it, and runs until it stops.
3. **Run.** The guest gets an address from the Link's DHCP and listens on
   its control port; the Link dials it every second until it answers. The
   host sends the job, then the files. The guest mounts the cache, starts
   the agent, and says so. When the agent exits it says so, and the host
   SIGTERMs Crabapple, which powers the VM off.
4. **Dispose.** SIGTERM Crabapple if it is still running and wait for it,
   SIGKILL after 30 s; drop the Link and the ssh agent; remove the boot
   directory.

A stop drains: the host sends `drain` and the guest SIGTERMs the agent,
which finishes its job first. A guest that never connected is powered off.
A second stop powers off at once.

## Crabapple

`crates/crabapple`: a `Config` type Arsonist writes, and a binary that
reads it, builds a `VZVirtualMachineConfiguration` (Mac platform with the
image's hardware model and a new machine identifier, the disk and optional
cache disk, a virtio NIC on fd 3, a display), boots it, and runs the main
run loop until the VM stops or SIGTERM arrives. About 250 lines.

`package.sh` signs it as an app bundle with two entitlements:
`com.apple.security.virtualization`, without which the framework refuses,
and `com.apple.security.app-sandbox`. Crabapple refuses to boot without the
sandbox, which it tells by being able to listen on a socket.

## Confinement

Firecracker's jailer runs Firecracker as its own uid in a chroot, network
namespace and cgroup, because Firecracker emulates the guest's devices, so a
guest escape lands in it. The macOS equivalents:

| Firecracker jailer | Crabapple |
|---|---|
| a uid per slot | the slot's account (`uid_base + index`) |
| chroot | App Sandbox: its container, and system libraries read-only |
| network namespace with one tap | no network entitlement; the NIC is fd 3 |
| clean environment and descriptors | `HOME` and `USER`; stdio and fd 3 |

The difference: on macOS the guest's devices are emulated by Apple's
`com.apple.Virtualization.VirtualMachine` helper, not by Crabapple, and its
frames go between that helper and fd 3. Crabapple never parses guest data.
Neither can confine the helper; it runs under Apple's own sandbox, which
allows Apple's VM NAT. A guest escaping into the helper could use that NAT
rather than the Link. A host that must rule that out disables it for every
VM, with `launchctl disable system/com.apple.NetworkSharing` and a restart;
Arsonist does not need it.

The App Sandbox container is per user and bundle identifier, in the user's
home, so slot accounts need homes. Arsonist runs `crabapple --init` once as
the slot's user if the container is missing, which is how macOS makes it.

## Network

`src/apple/link.rs` and `src/apple/network.rs` are the guest's whole
network, since there is no tap to give it:

- **DHCP**: the guest's one address, the gateway, and the uplink's DNS
  servers, if the policy allows them.
- **TCP**: a guest SYN to an allowed address makes a socket on the host,
  bound to the uplink with `IP_BOUND_IF`, and the connection is relayed
  through smoltcp. Allowed: unicast, not the host's own addresses, not the
  slots' subnet.
- **UDP**: datagrams relayed through connected host sockets, the same way.
- **The gateway** answers no connections. The host connects to the guest
  instead: to its control port, once per boot, and to its ssh agent port
  each time the guest asks over the control connection, carrying that
  connection to the host's agent. macOS's local network privacy stops a
  launch agent connecting to its own network, the gateway's, but lets it
  listen.
- Frames from any other MAC or source address, fragments and other
  protocols are dropped.

## Cache

`src/apple/cache.rs` makes a raw disk image with one APFS volume,
`arsonist-cache`, with `diskutil image create blank`, and a world-writable
`data` directory on it (the volume's root is root's, the guest's user is
not). It lives in the slot's container next to the boot directory, with a
marker naming the image it was made for, so the Linux policy decides when to
replace it. The guest finds it mounted at `/Volumes/arsonist-cache`, empties
`data` if it is fuller than `reset_usage`, and symlinks each cache path to
its place there.

## Images

A macOS image is an OCI image for `darwin/arm64` whose layers hold
`/disk.img`, `/nvram.bin` and `/macos.json` (`{"hardware_model": "<base64
VZMacHardwareModel.dataRepresentation>"}`). `arsonist images update`
converts it like a Linux image: the layers are applied, the disk written
sparse.

A guest image needs `arsonist` installed and run by a launch agent at login,
with the user logging in automatically. `arsonist images prepare-macos`
makes one from a stopped Tart VM (`crates/arsonist-images/src/macos/prepare.rs`); the test
fixture (`examples/macos_guest_fixture.rs`) is the same with a fake
`buildkite-agent` added:

1. Refuse a VM that is not macOS (no `hardwareModel` in Tart's
   `config.json`) or is running (another process holds Tart's lock on
   `config.json`), and an output directory that exists.
2. Clone `disk.img` and `nvram.bin` into the output directory and write
   `macos.json` from the hardware model.
3. `hdiutil attach -nomount` the clone, find the Data volume of the APFS
   container whose physical store is on that attachment (never the host's),
   mount it with `-mountOptions owners` and check with `diskutil info` that
   ownership is enabled, so installed files keep the image's owners.
4. Install `arsonist` at `/Users/<user>/.arsonist/arsonist` and the launch
   agent `~/Library/LaunchAgents/nu.necessary.arsonist.guest.plist`
   (`arsonist macos-guest`, `RunAtLoad`, log in `~/.arsonist/guest.log`),
   then each `--install`. New files and directories take the owner of the
   directory they are made in; a symlink on the image is never followed,
   since an absolute one would resolve on the host. Warn if the
   login window's `autoLoginUser` is not the user.
5. Unmount and detach on every path (`hdiutil detach -force` if a plain
   detach fails), and remove the output directory after a failure unless
   the clone is still attached.

### Local images

A pool or sandbox can also boot `local/NAME[:TAG]`, an image published on
the host from files instead of pulled. `arsonist images import local/NAME
<dir>` takes a directory with the same three files, checks them as a pull's
are checked (regular, nonempty files; `macos.json` with nothing but a base64
hardware model), and hands them to the updater's publication
(`images::publish`): staged in `<generation>.partial`, renamed into place
with its `image.json`, `current` switched atomically, older generations
pruned to one. The files are `clonefile`d without their owner, so the
importer owns the read-only clone, or copied sparsely where APFS cannot
clone. A failed import removes its staging directory and leaves `current`
alone.

There is no registry digest, so a generation is named by a SHA-256 over the
reference, `macos.json` and the import's time: every import is a new
generation, which the cache policy and the warm snapshot key see as a new
image. `image.json` records `local/NAME@import:<generation>` and a `local`
object with the source directory and time, which `arsonist status` shows in
place of a digest. `images update` never pulls a `local/` reference, and
`images pull` and `images export` refuse one; `docker.io/local/NAME` still
names Docker Hub.

## Warm snapshots

Cold-booting a full macOS VM takes ~15–20 s. On Apple silicon macOS 15+,
Crabapple supports `VZVirtualMachine` save/restore combined with hot-pluggable
USB mass storage (`VZXHCIControllerConfiguration` + `VZUSBMassStorageDevice`):

1. On the first boot for a given `(image_digest, cpus, memory_mib, mac_address,
   arsonist_version, macos_build)`, Arsonist boots a jobless warming VM with an
   empty XHCI USB controller and zero cache/volume disks attached.
2. Once `arsonist macos-guest` acquires DHCP and listens on `CONTROL_PORT`, the
   host sends `ToGuest::Snapshot`. The guest closes that probe connection
   cleanly, calls `sync()`, and loops back to `accept()` for the real job.
3. The host sends `SIGUSR1` to Crabapple, which pauses the VM, saves
   `state.vzvmsave` and its `VZMacMachineIdentifier`, and stops.
4. Every subsequent boot APFS-clones the snapshotted `disk.img` and `nvram.bin`,
   restores `state.vzvmsave`, resumes, and hot-attaches any `cache` and
   per-tenant `volumes` as USB mass storage devices so macOS auto-mounts them
   fresh with no stale page cache. Newly created APFS cache and tenant volumes
   include `.metadata_never_index` at the volume root so Spotlight (`mds`) does
   not index hot-attached disks. Each VM attaches a `VZVirtioEntropyDevice` and
   receives a fresh 64-byte host entropy seed in `ToGuest::Job` (written to
   `/dev/random` before the workload starts) so guests restored from the same
   snapshot diverge immediately. If restore ever fails (for example after a
   host macOS update), Arsonist deletes the snapshot and falls back to a cold
   boot.

## Tests

`cargo test` runs everything that needs no VM. With `--features
macos-vm-tests`, `src/apple/vm_tests.rs` boots real guests as the current
user; its docs say how to make the signed Crabapple and the fixture image.
