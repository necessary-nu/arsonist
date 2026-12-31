# Arrowslit: how Windows containers and VMs run

The [spec](../spec/arrowslit.md) says what must hold. This explains how
Arsonist implements both `backend = "windows-container"` and
`backend = "windows-hyperv"` on Windows x86_64 (Windows Server 2022/2025 and
Windows 11) using Hyper-V's Host Compute System (HCS).

## Overview

```text
arsonist slot run win-1 / arsonist serve        (Windows Service / SYSTEM)
  ├─ prepare boot dir + NTFS DACL (SYSTEM + NT VIRTUAL MACHINE\<VM-GUID>)
  ├─ prepare storage:
  │    • windows-container: vmcompute.dll CreateSandboxLayer (sandbox.vhdx) over finalized OCI layers
  │    • windows-hyperv:    VirtDisk.dll differencing VHDX -> base disk.vhdx
  ├─ prepare network (skipped for --network none):
  │    • HNS NAT endpoint + VFP outbound ACLs (egress or allowlist)
  └─ crates/arrowslit (HCS computecore.dll)
       └─ vmwp.exe (NT VIRTUAL MACHINE\<VM-GUID>)
            ├─ windows-container: HCS v1 Container (HvPartition + HvRuntime UVM) + HcsCreateProcess
            └─ windows-hyperv:    HCS v2 VirtualMachine (Gen 2 UEFI Windows VM)
                                    └─ arsonist windows-guest (Windows Service)
                                         ◀── AF_HYPERV (vsock template GUIDs) ──▶ host
```

Both Windows backends share one host foundation:

- **HCS (`computecore.dll`)**: JSON-configured compute system lifecycle
  (`HcsCreateComputeSystem`, `HcsStartComputeSystem`, `HcsModifyComputeSystem`,
  `HcsPauseComputeSystem`, `HcsSaveComputeSystem`, `HcsShutDownComputeSystem`,
  `HcsTerminateComputeSystem`, plus `HcsCreateProcess` and `HcsModifyProcess`
  for `windows-container` workloads).
- **Container layers (`vmcompute.dll`)**: Windows OCI layer finalization and
  per-boot sandbox disks (`ProcessBaseImage`, `ProcessUtilityImage`,
  `ImportLayer`, `CreateSandboxLayer`, `DestroyLayer`).
- **Storage (`VirtDisk.dll`)**: Differencing VHDX creation (O(1) CoW on both
  NTFS and ReFS) for VM boot disks, plus NTFS VHDX disks for slot caches and
  exclusively locked named per-tenant volumes.
- **Networking (`computenetwork.dll` / HNS)**: One Arsonist-owned HNS NAT
  network (`arsonist-nat`) plus per-boot endpoints with VFP outbound ACLs.
  `--network none` attaches no NIC at all.
- **Boot-private channel (`AF_HYPERV`)**: Native Hyper-V sockets using
  Microsoft's vsock GUID template (`{0000XXXX-facb-11e6-bd58-64006a7986d3}`),
  carrying control, framed stdio, OpenBao SSH agent forwarding, and scoped
  host-service bridges without needing any IP network.

## Two Windows backends

| Aspect | `windows-container` | `windows-hyperv` |
| --- | --- | --- |
| **HCS schema & type** | HCS v1 `Container` (`HvPartition: true`, `HvRuntime.ImagePath`: the topmost layer's `UtilityVM`) | HCS Schema v2 `VirtualMachine` (Gen 2 UEFI) |
| **OCI image payload** | Standard `windows/amd64` OCI container layers (`nanoserver`, `servercore`, `windows`) | `windows/amd64` OCI image containing `/disk.vhdx` and `/windows.json` |
| **Per-boot CoW state** | Fresh `vmcompute.dll` `CreateSandboxLayer` (`sandbox.vhdx`) over finalized immutable OCI layers | Differencing VHDX (`VirtDisk.dll`) with immutable base `disk.vhdx` as parent |
| **Interactive GUI / Win 11** | No (headless container UVM) | Yes (full Windows OS, interactive desktop/UI session capable) |
| **Command execution** | `HcsCreateProcess` + `HcsModifyProcess` (`CloseHandle` `StdIn` on EOF) | `arsonist windows-guest` Windows Service over `AF_HYPERV` |
| **Cache & volumes** | Mapped directories / HCS SCSI VHDX | Virtual SCSI VHDX hot-attached via `HcsModifyComputeSystem` |
| **Warm fast start** | HCS automatic UVM template caching | `HcsPauseComputeSystem` + `HcsSaveComputeSystem` + `RestoreState` + differencing VHDX + SCSI hot-attach |

## Windows OCI layer preparation

Windows OCI container layers carry NTFS-specific PAX metadata that plain tar
extraction discards. `crates/arrowslit/src/layer.rs` and
`crates/arsonist-images/src/windows/bundle.rs` extract layers using `\\?\` extended-length
paths (avoiding `MAX_PATH` failures on WinSxS paths), enable
`SeBackupPrivilege`, `SeRestorePrivilege`, and `SeSecurityPrivilege`, and apply
`BackupWrite` streams for:

- Raw security descriptors (`MSWINDOWS.rawsd` / `MSWINDOWS.sd`) and Win32 file
  attributes (`MSWINDOWS.fileattr`).
- Extended Attributes (`MSWINDOWS.xattr.*`), including `$CI.CATALOGHINT`
  required by Windows Code Integrity inside the container.
- Symlinks, directory symlinks, hardlinks, and reparse points.

After `images.rs` atomically renames a downloaded image from `.partial` into
its permanent `version_dir`, Arsonist finalizes the base layer with
`ProcessBaseImage` + `ProcessUtilityImage` (producing `<base>\UtilityVM`) and
each child layer with `ImportLayer` at its permanent path so the layer chain
stays intact. A child layer's archive waits in the layers directory until then
and is written (`crates/arsonist-images/src/windows/child.rs`) into the transport layout
`ImportLayer` reads, as hcsshim's legacy layer writer does: a
`<dir>.$wcidirs$` file describes each directory, each file under `Files\`
holds its Win32 attributes and backup stream, and hive deltas are plain files.
Import expands the layer over its parents, leaving their entries as
placeholders; the layer's `.wh.` whiteouts then delete those placeholders and
its hard links are made between the imported files. Every directory above a
child layer entry must appear in the archive before it, since import makes
only the directories it is told about. HCS boots a Hyper-V container's
utility VM from one folder, so a child layer that changes the utility VM,
as Server Core's update layers do, gets a whole one, as hcsshim's legacy
writer makes it (`crates/arsonist-images/src/windows/uvm.rs`). Before the layer's first
utility VM entry, the `UtilityVM\Files` of the topmost parent that has a
utility VM is cloned into the layer's own folder. Each regular file is
hard-linked except the BCD files `ProcessUtilityImage` rewrites, which are
copied. The layer's entries then replace what they land on, and its
whiteouts delete from the clone, so nothing is written through a link
into a parent. `ImportLayer` leaves that folder alone, and
`ProcessUtilityImage` finalizes it afterwards. A container boots the
utility VM of its topmost layer that has one.

A child layer's hard links are made after `ImportLayer`, and update layers
use two kinds that a base layer never holds. A link may name a file the
layer does not hold, which is then the file at that path in the topmost
parent that has a regular file there. A link may also join the layer's
`Files` and its `UtilityVM\Files`, so the container and the utility VM
share one updated file. Each boot creates an isolated `sandbox.vhdx` via
`CreateSandboxLayer`, and both per-boot sandboxes and pruned images are cleaned
up with `DestroyLayer`.

## Layer folders and path lengths

HCS identifies a container layer by its folder's name (hcsshim's `LayerID`
hashes it), and a child layer records its parents' IDs when it is imported.
So each layer folder is named for its content: the first 32 hex digits of
an OCI-style chain over the layers' manifest digests, the base layer's own
digest and, above it, `sha256(<chain below> <digest>)`. Two images' layers
share a name, and so an ID, only when they are the same layer over the same
parents; the digests, unlike the image config's diff IDs, are checked on
download. Layers are not shared on disk: each generation unpacks its own.

HCS opens a base layer's `UtilityVM\SystemTemplateBase.vhdx` by an ordinary
path, which must stay within `MAX_PATH` (Hyper-V containers failed with
`0x80070003` at 263 characters), so on Windows an image directory is keyed
`+<32 hex digits of the reference's SHA-256>`, without the readable hint
other hosts keep. Under the default state directory the longest path a
converted layer holds outside its `Files` folders is

```text
C:\ProgramData\arsonist\state\images\+<32>\<64-hex manifest digest>\layers\<32>\UtilityVM\SystemTemplateBase.vhdx
```

209 characters. The files below `UtilityVM\Files` run past 260 characters
under any state directory, as under Docker's own layer store, and containers
boot regardless. Image directories a Windows host keyed before are ignored,
and the next `images update` converts the pool images again into the new
ones; nothing is deleted.

## Crate and module layout

- `crates/arrowslit`: Minimal Windows HCS executor library + CLI (`arrowslit`)
  that validates one JSON boot config, runs one compute system (`container` or
  `hyperv`), handles drain/save/terminate signals, and exits with the compute
  system's status. On a Windows host Arsonist hands a `container` config,
  whose process parameters carry the workload's environment, to
  `arrowslit -` as the first line of its stdin, ahead of the stdin it relays
  to the process, and never writes it to disk, with the job's files after
  it, which Arrowslit unpacks inside the container before the process
  starts; a `hyperv` config is a file in the boot directory. Pure config/schema/policy types compile on all targets so
  `cargo test` runs on Linux and macOS; Win32 FFI calls compile under
  `#[cfg(windows)]`:
  - `hcs.rs`: `computecore.dll` compute system lifecycle, `HcsCreateProcess`
    stdio relay, `HcsModifyProcess` stdin EOF half-close, pause/save, and SCSI
    hot-attach.
  - `hcs_schema.rs`: HCS v1 `Container` (`HvPartition` / `HvRuntime` +
    deterministic RFC 4122 layer GUIDs) and HCS Schema v2 `VirtualMachine` JSON
    builders.
  - `layer.rs`: Windows OCI PAX tar extraction (`BackupWrite` SDs, EAs,
    symlinks/hardlinks, `\\?\` paths) and `vmcompute.dll` layer/sandbox FFI.
  - `confinement.rs`: `NT VIRTUAL MACHINE\<VM-GUID>` SID resolution and
    protected NTFS DACLs, plus `VirtDisk.dll` differencing and NTFS VHDX
    creation.
  - `host_dir.rs`: the owner and DACL of Arsonist's host directories, and
    reading an entry's owner, DACL and links without following them.
  - `hcn.rs`: `computenetwork.dll` (HNS) NAT network and VFP endpoint lifecycle.
  - `hv_socket.rs`: `AF_HYPERV` socket primitives (`HV_GUID_VSOCK_TEMPLATE`).
  - `job.rs`: Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for
    guest process-tree teardown.
  - `event_log.rs`: Windows Application Event Log reporting.
- `crates/arsonist-client/src/pipe.rs`: SDDL-protected `FILE_FLAG_OVERLAPPED`
  full-duplex named pipe server/client (`OverlappedPipe`) for `arsonist serve`
  and its clients.
- `src/windows/`: Arsonist's Windows platform adapter:
  - `runtime.rs`: `Runtime` and `Boot` implementations for `WindowsContainer`
    and `WindowsHyperv`, driven by `src/slot/supervisor.rs`.
  - `sandbox.rs`: On-demand sandbox execution, per-boot container sandboxes,
    HNS networking, volumes, and stdio streaming.
  - `cache.rs`: Per-slot NTFS VHDX cache disks and exclusive
    `CreateFileW(dwShareMode = 0)` volume locks.
  - `network.rs`: HNS NAT network lifecycle (`arsonist-nat`) and VFP outbound
    ACL synthesis for `none`, `egress`, and `allowlist`.
  - `hv_socket.rs`: Host/guest `AF_HYPERV` channel bindings (ports `1021`
    control, `1022` SSH agent, `1023` framed stdio, `1024 + i` bridges).
  - `protocol.rs`: Host/guest JSON control framing (`ToGuest` / `ToHost`).
  - `guest.rs`: `arsonist windows-guest` service for `windows-hyperv` guests
    (mount cache/volumes, write `vm.json`, expose `\\.\pipe\openssh-ssh-agent`
    and scoped bridges, spawn workload in a Windows Job Object, handle drain).
  - `service.rs`: Windows Service Control Manager (SCM) installation,
    reconciliation, and Event Log queries (`arsonist install`,
    `arsonist setup`, `arsonist status`, `arsonist slot logs`), and
    securing and checking the state and configuration directories.
  - `dispatcher.rs`: the services' entry point under SCM
    (`StartServiceCtrlDispatcherW`, the service's main and its control
    handler), which `arsonist --service <command>` runs.
  - `snapshot.rs`: Host-local warm saved states and per-boot writable
    `state.vmrs` copies.
  - `vm_tests.rs`: Live Hyper-V and container integration tests gated behind
    `--features windows-vm-tests`.
- `crates/arsonist-images/src/windows/bundle.rs`: Windows OCI image pulling, PAX layer
  extraction, permanent-path finalization, and `disk.vhdx` extraction.
- `src/sandbox/daemon/windows.rs`: Overlapped named-pipe HTTP/NDJSON and
  upgraded full-duplex framed-stdio daemon loop.

## Confinement

Hyper-V isolates every compute system inside a hardware-enforced partition
whose device emulation runs in a dedicated `vmwp.exe` process authenticated as
`NT VIRTUAL MACHINE\<VM-GUID>`:

| Firecracker jailer | Crabapple | Arrowslit |
| --- | --- | --- |
| Per-slot UID | Slot macOS user (`uid_base + index`) | Per-VM virtual account `NT VIRTUAL MACHINE\<VM-GUID>` |
| Chroot | App Sandbox container | Per-boot directory + explicit NTFS DACL scoped to VM GUID SID |
| Netns + TAP + nftables | No network entitlement + `smoltcp` Link | No NIC (`none`) or HNS endpoint + VFP outbound ACLs |
| Clean env / FDs | `HOME`/`USER`, stdio, fd 3 | Explicit HCS JSON devices only; zero inherited host handles |

### The host directories

Arsonist's Windows services run as `SYSTEM` (`arsonist install` registers
them with no other account), and they trust what they find in the state
directory and, at the default path, in the configuration directory,
`C:\ProgramData\arsonist`. A directory made under `C:\ProgramData`
inherits its ACL: every local user may read everything in it and make files
and directories in it, which they then own. On build 26200, with the state
directory under that ACL, an unprivileged local user read `config.toml`,
`image.json` and `layerchain.json`; made `auth.json` and
`openbao-approle.json` where the configuration expects them, a cache disk
before the slot's first boot, a volume store and an image directory; made a
slot's boot path first, private to itself, after which the slot failed
every boot ("clearing previous boot dir: Access is denied"); and turned an
empty directory an administrator had made into a junction, which the ACL's
`Users` entry allows.

So these directories get `arrowslit::host_dir::HOST_DIR_SDDL`: owned by
`Administrators`, with a protected DACL granting full control to `SYSTEM`
and `Administrators` only, which everything made inside inherits unless
Arsonist gives it a DACL of its own (a boot's, a snapshot's, a base disk's).

- **Setup and install.** `arsonist setup` and `arsonist install` give both
  directories that security (`install` before it registers a service),
  making those missing with `CreateDirectoryW` and the DACL already on
  them.
- **Start.** A slot (`slot run`), `serve`, `run --direct`, `images`,
  `snapshot warm` and `auth login` (for the default credentials file) check
  them before using them: a missing state directory is made as at install,
  and one that lets anyone else in, or is a link, is refused, naming why
  and saying to run `arsonist setup` or `arsonist install`. They refuse
  rather than correct it: services start together at boot, and each would
  rewrite the tree's ACLs under the others; correcting an existing
  directory needs the search below, which can end in an administrator's
  decision; and a directory that lost its protection after install was
  changed by an administrator, which a refusal shows and a silent
  correction would hide.
- **Upgraded hosts.** A directory an older Arsonist made under the
  inherited ACL may hold what a local user made. Before changing it,
  `setup` or `install` searches it for entries owned by anyone but
  `SYSTEM`, `Administrators`, `TrustedInstaller` or an account in
  `Administrators` (directly or through other groups, so a file an
  administrator copied in from an unelevated prompt passes), for links,
  and for files with more than one name outside a container layer's folder
  (HCS gives a base layer's hives a second name). It looks inside every
  directory whose DACL is inherited; one with a protected DACL kept out
  what its parent let in, and a container layer's `Files` (and its utility
  VM's) hold the image's own files, owned as the image says. Finding any,
  it changes nothing and fails, listing each, for an administrator to
  remove. It does not reset ACLs down the tree and carry on, which would
  leave a local user owning what they planted and so able to grant
  themselves access again; nor does it quarantine, which would move things
  whose meaning it cannot judge, such as a volume. With nothing found, it
  sets the owner and DACL, which Windows passes on to every entry that
  inherits, stopping at protected DACLs (so no image file changes) and at
  links, which it does not follow.

What this does not reach: a container layer's `Files` and
`UtilityVM\Files` keep the DACLs the image gives them, and Windows images
let `Users` make directories in the root of `C:\` and files below it, and
in `ProgramData`. Local users bypass traverse checking, so they can open
those directories by full path whatever the state directory's DACL, and
the image's directory names are predictable. On build 26200 a local user
made a directory in a nanoserver layer's `Files` and a file in its
`Files\ProgramData`, and both appeared in every container booted from that
image, before this change and after it.

### The boot directory

Arsonist makes each boot's directory with `CreateDirectoryW`, the boot's
protected DACL already on it: full control for `SYSTEM` and
`Administrators`, which Arsonist runs as, and for the boot's
`NT VIRTUAL MACHINE\<VM-GUID>`, with nothing inherited from the state
directory. It refuses a path anything already stands at. The boot's ID is
chosen first, so the directory never exists under another DACL, and
everything made in it inherits that DACL: the differencing disk, the
per-boot saved state, `vm.json`, the sandbox folder, `layerchain.json` and
`sandbox.vhdx`.

A directory that inherited the state directory's ACL would, under
`C:\ProgramData`, let every local user read in it and make things in it. On
build 26200, against such a directory, an unprivileged local user opened a
run's `layerchain.json` and `sandbox.vhdx` before `arrowslit` protected the
sandbox folder, kept the handles, and through them read the run's inline
file off the disk while the job ran. Against a directory made under the
boot's DACL, the same user is denied the directory and everything in it
from the moment it exists.

### What Windows adds to a boot's disk ACLs

Of a boot's disks, only a container's `sandbox.vhdx` gets entries beyond
those Arsonist gives it, and `CreateSandboxLayer` adds them as it makes the
disk. Each grants read and write (`0x1201bf`):

- `NT VIRTUAL MACHINE\Virtual Machines` (`S-1-5-83-0`), a group in every VM
  worker's token;
- `S-1-15-3-1024-2268835264-3721307629-241982045-173645152-1490879176-104643441-2915960892-1612460704`,
  the capability SID `DeriveCapabilitySidsFromName` gives for
  `vmWorkerProcess`. It matches only an AppContainer token holding that
  capability. On Windows 11 build 26200 no VM worker runs as an
  AppContainer, so the entry admits no one there.

HCS needs the group entry, but only while `HcsCreateComputeSystem` runs. A
Hyper-V container's utility VM runs under `NT VIRTUAL MACHINE\<runtime ID>`,
where HCS picks the runtime ID during that call; it is not the container's
ID. So no DACL can name the utility VM's account in advance. The utility
VM's worker opens `sandbox.vhdx` during that call, admitted through the
group: without the group entry, the call fails with `0x80070005` ("Failed to
create the Virtual Machine for Hyper-V Container"). The worker keeps that
handle, so start, the files `tar.exe` unpacks, the workload's writes,
shutdown and `DestroyLayer` all work without either entry. As soon as
`HcsCreateComputeSystem` returns, `arrowslit` gives `sandbox.vhdx` the
boot's protected DACL, removing both entries.

So in a container boot:

- the boot directory, the sandbox folder and `layerchain.json` grant
  `SYSTEM`, `Administrators` and the container's ID throughout. The utility
  VM's worker needs none of them: it opens `sandbox.vhdx` by its path, and
  its token's `SeChangeNotifyPrivilege` skips the traverse checks on the
  folders above it.
- `sandbox.vhdx` grants the same, plus `CreateSandboxLayer`'s two entries
  until `HcsCreateComputeSystem` returns.
- the container's ID is no account any process runs as. After create,
  only Arsonist can open anything in the boot directory, and the utility
  VM's worker works through the handle it opened during create. The ID
  stays in the DACL because one DACL serves both backends, and a
  `windows-hyperv` boot's worker does run as its ID. Granting the utility
  VM's own account after create would admit only a worker that already
  holds its handle.

While the entries stand, any VM's worker can open the disk. On build 26200,
with the entries left in place, a sibling container's worker, using its own
token, opened another container's running `sandbox.vhdx` and read that
run's inline file off it. A read-write open passed the DACL and failed only
on the sharing mode. Once the boot's DACL replaces the entries, every open
from a sibling, and every new open from the boot's own worker, is denied.

One window remains. From `CreateSandboxLayer`, in the boot's preparation,
until `HcsCreateComputeSystem` returns, any VM's worker can open the boot's
`sandbox.vhdx` for reading and writing. Local users cannot, because the boot
directory's DACL already applies. The window lasts as long as the hand-off
to `arrowslit` and the create call: on build 26200, create took about one
second, and eight for the first boot in a while. The disk then holds
nothing of the job, whose files and environment reach the container after
it starts, but a worker that opened the disk in the window would keep its
handle. Closing the window needs HCS to admit the utility VM's account by
name, which it cannot do before it has picked that account.

HCS adds nothing to the boot or sandbox folders. For `windows-hyperv` it
adds nothing to the differencing disk, the cache and volume disks (attached
at create or hot-attached after a restore), the per-boot copy of a saved
state, or the state file a save writes. Each keeps the DACL Arsonist gives
it, and the VM's worker runs as `NT VIRTUAL MACHINE\<VM-GUID>` of the
boot's own ID. A snapshot's disk and saved state are parents shared by
every boot restored from them, so they grant the group read-only access by
design.

## Networking (`none`, `egress`, `allowlist`)

- **`none`**: No HNS endpoint or synthetic NIC is attached to the compute
  system. Control, stdio, OpenBao SSH signing, and scoped bridges run entirely
  over `AF_HYPERV` / HCS pipes.
- **`egress`**: Attaches one HNS endpoint on Arsonist's dedicated HNS NAT
  network (`network.subnet`). VFP outbound ACLs drop traffic to the host's own
  IPv4 addresses, the slot subnet (preventing slot-to-slot traffic), loopback
  (`127.0.0.0/8`), link-local (`169.254.0.0/16`), and broadcast, permitting
  remaining internet egress.
- **`allowlist`**: Adds a low-priority outbound deny-all (`0.0.0.0/0`) VFP ACL
  and higher-priority outbound allow rules only for the run's explicit IPv4
  CIDRs and host-resolved hostname IPs (still denying host, sibling slots,
  loopback, and broadcast).

## On-demand sandboxes (`arsonist serve` / `arsonist run`)

On Windows, `arsonist serve` listens on an SDDL-protected named pipe (default
`\\.\pipe\arsonist`) opened with `FILE_FLAG_OVERLAPPED` (`OverlappedPipe`) so
concurrent reads and writes never block each other during bidirectional framed
stdio streaming. The explicit SDDL security descriptor grants access only to
`SYSTEM`, `Administrators`, and the configured `allowed_sids` (replacing POSIX
`0660` + `SO_PEERCRED`). The HTTP/NDJSON and upgraded `101` framed-stdio
protocol is identical to Linux and macOS.

For `windows-container` runs, `arrowslit` launches the workload via
`HcsCreateProcess`, streams stdout/stderr/stdin concurrently, and closes the
guest's stdin handle on host EOF using `HcsModifyProcess`
(`{"Operation":"CloseHandle","CloseHandle":{"Handle":"StdIn"}}`) so interactive
and piped commands observe clean EOF and exit cleanly with their exact process
exit code.

A container's files (a run's configured `[[files]]`, then its inline files,
so that an inline file wins a shared path; a slot's configured files) reach
`arrowslit` as a tar on its stdin right after the config line, whose `files`
gives the tar's length. Once the compute system is up, `arrowslit` starts
`C:\Windows\System32\tar.exe`, which every Windows base image has, inside
the container as `ContainerAdministrator`, feeds it the tar, and starts the
workload only after it exits 0; a failure fails the boot. The files pass
through no host path: the container's own sandbox layer, under the boot's
DACL and gone with the boot directory, is the only disk they are written to,
and no name in them is resolved on the host, where an image's links lead
into the host's own `C:\` when its layers are mounted there. Each file's
directories precede it in the tar as entries of their own, since `tar.exe`
cannot make a missing directory at the drive's root for a file beneath it.
Inside a `windows-kvm` Utility VM, a container's files are still unpacked
into the Utility VM's `C:\`, outside the container.

Named volumes live under `<state_dir>\volumes\<name>.vhdx` with sibling
`<name>.lock` files opened with Windows exclusive share mode (`dwShareMode = 0`)
for the duration of a run.

## Warm snapshots and UVM cloning

- **`windows-hyperv`**: Boots a jobless warming VM with an empty virtual SCSI
  controller and zero cache/volume disks attached. Once `arsonist windows-guest`
  connects over `AF_HYPERV`, the host sends `ToGuest::Snapshot`, the guest
  flushes disks and closes the probe stream, and the host invokes
  `HcsPauseComputeSystem` followed by `HcsSaveComputeSystem`. Subsequent boots
  create a fresh differencing VHDX from the snapshotted disk and a per-boot
  writable copy of `state.vmrs`, start with `RestoreState`, hot-attach cache
  and per-tenant VHDX disks over SCSI (`HcsModifyComputeSystem`), inject 64
  bytes of fresh host entropy, and deliver the job over a fresh `AF_HYPERV`
  connection.
- **`windows-container`**: Relies on HCS's built-in Utility VM template caching
  per finalized `<base>\UtilityVM` image, creating only a lightweight per-boot
  `sandbox.vhdx` layer via `CreateSandboxLayer`.
- Any snapshot incompatibility (for example after a host Windows cumulative
  update or vTPM key mismatch) deletes the stale snapshot and falls back
  cleanly to a cold boot.

## Windows services

`arsonist install` registers one service per slot (`ArsonistSlot-<slot>`),
the image updater (`ArsonistImages`) and, with `[sandbox]`, `arsonist serve`
(`ArsonistServe`), each running as `LocalSystem`:

- **Command line.** `"<arsonist.exe>" --config <config> --service <command>`.
  `--service` (hidden from `--help`) has `arsonist` call
  `StartServiceCtrlDispatcherW` and run the command on the service's thread,
  where an `arsonist` without it would leave SCM waiting for a dispatcher
  until it killed the process after 30 seconds (System events 7009 and
  7000). Run from a console, the same commands behave as they always have.
- **Start.** Automatic and delayed (`start= delayed-auto`), after
  `vmcompute` (HCS) and, for slots and `serve`, `hns`
  (`depend= vmcompute/hns`). The service reports `SERVICE_START_PENDING`,
  allocates a console of its own, and reports `SERVICE_RUNNING` before it
  runs the command. The console is for its children: `arrowslit` takes a
  drain as Ctrl+Break on its parent's console, which a service otherwise
  lacks.
- **Stop.** `STOP`, `SHUTDOWN` and, for slots and `serve`, `PRESHUTDOWN`
  reach the command as Ctrl+C does on a console, by
  `signals::notify_stop`; a command that starts listening after the stop
  still hears it. A slot drains its job (powering a boot off at once if its
  job has not started), `serve` drains its runs and waits for every
  connection's thread, and the image updater finishes its pass. Until the
  command returns the service reports `SERVICE_STOP_PENDING`, every 10
  seconds a further checkpoint with a 30-second wait hint, so SCM never
  takes it for hung, however long the job takes. A drained container slot
  is asked to finish with Ctrl+C (`HcsSignalProcess`) and waited for:
  `arrowslit` never terminates the process on its own, so a job that keeps
  running after the drain is waited for to its end. Slots and `serve` have
  an infinite pre-shutdown timeout, so a host shutdown waits for their jobs
  as a stop does; the image updater does not hold shutdown, since an
  interrupted pass leaves only a staging directory the next pass removes.
- **Exit codes.** A service that was asked to stop reports
  `SERVICE_STOPPED` with exit code 0, whatever its command returned, so it
  stays stopped. A command that fails, panics or ends on its own with a
  failure (a slot whose `arsonist` was replaced does, to upgrade) reports
  `ERROR_SERVICE_SPECIFIC_ERROR` with service-specific code 1. Install sets
  `sc failure ... reset= 86400 actions= restart/10000/restart/10000/restart/10000`
  and `sc failureflag ... 1`, so SCM restarts it ten seconds later, as it
  does a process that dies without reporting `SERVICE_STOPPED`; the last
  action repeats for every later failure.
- **A killed service.** SCM restarts a service whose process dies ten
  seconds later. A slot's `arrowslit`, which nothing ties to the dead
  process, runs its job to the end; the restarted slot retries with backoff
  until it can clear the boot directory, then deletes the HNS endpoint the
  dead boot left under the slot's name (`HcnEnumerateEndpoints` by name),
  which would otherwise hold the slot's address and fail every later boot
  with "An address provided is invalid or reserved". `serve` does the same
  for a sandbox slot's endpoint.
- **Upgrade.** `install` again, from a new `arsonist.exe` or after putting
  one in the old one's place (Windows lets a running executable be renamed,
  not overwritten), reconfigures each service and sends each running one
  control 128. A service whose registered command line differs from its own,
  or whose executable file was replaced since it started, stops as for a
  stop and then reports the failure exit code, which has SCM start the new
  one; any other ignores the control. A slot also notices a replaced
  executable between boots, as on Linux and macOS.
- **Image updates.** Under `--service`, `images update` runs every five
  minutes until the service stops, as the systemd timer and the launchd
  daemon run it; a failed pass is logged and tried again at the next.
- **Logs.** `install` registers the Application log's `Arsonist` source with
  .NET Framework's `EventLogMessages.dll`, whose messages are their first
  insert, so the Event Log shows each event's text and `Get-WinEvent`, and
  with it `arsonist slot logs`, can select the source. A slot's own lines
  name it (`win-1: ...`), and every line `arrowslit` writes for a slot's boot,
  the container job's output among them, is logged as `slot.<slot>: <line>`.

## Live host verification

End-to-end validation on Windows 11 Pro (x86_64, Build 26200) with Hyper-V and
Containers enabled covers:

- `windows-container` pulling and finalizing
  `mcr.microsoft.com/windows/nanoserver:ltsc2025` through `ProcessBaseImage`,
  `ProcessUtilityImage`, `ImportLayer`, `CreateSandboxLayer`, and
  `DestroyLayer`.
- Live Hyper-V container runs exercising stdout/stderr/env, exact non-zero exit
  code propagation, piped stdin + EOF half-close (`HcsModifyProcess`), and
  `--network none`, `egress`, and `allowlist` via HNS NAT + VFP ACLs.
- SDDL-protected overlapped named-pipe `arsonist serve` + `arsonist run`
  (interactive console and piped stdin).
- `windows-hyperv` HCS Schema v2 VM boot, `HcsPauseComputeSystem` +
  `HcsSaveComputeSystem` + `RestoreState` warm restore, virtual SCSI VHDX
  hot-attach, per-VM NTFS DACLs, and Job Object teardown (`--features
  windows-vm-tests`).
- A `windows-container` slot, the image updater and `serve` as services
  under SCM: installed delayed-automatic with their failure actions, running,
  stopped while idle and while a slot's job and a `serve` run went on (each
  service stayed `SERVICE_STOP_PENDING` until its job had finished), killed
  with `taskkill` and restarted, left stopped after a stop, restarted by an
  `install` of a new `arsonist.exe` at another path and in the old one's
  place, and removed by `install` once no longer configured.
