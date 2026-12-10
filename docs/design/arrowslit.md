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
| **HCS schema & type** | HCS v1 `Container` (`HvPartition: true`, `HvRuntime.ImagePath: <base>\UtilityVM`) | HCS Schema v2 `VirtualMachine` (Gen 2 UEFI) |
| **OCI image payload** | Standard `windows/amd64` OCI container layers (`nanoserver`, `servercore`, `windows`) | `windows/amd64` OCI image containing `/disk.vhdx` and `/windows.json` |
| **Per-boot CoW state** | Fresh `vmcompute.dll` `CreateSandboxLayer` (`sandbox.vhdx`) over finalized immutable OCI layers | Differencing VHDX (`VirtDisk.dll`) with immutable base `disk.vhdx` as parent |
| **Interactive GUI / Win 11** | No (headless container UVM) | Yes (full Windows OS, interactive desktop/UI session capable) |
| **Command execution** | `HcsCreateProcess` + `HcsModifyProcess` (`CloseHandle` `StdIn` on EOF) | `arsonist windows-guest` Windows Service over `AF_HYPERV` |
| **Cache & volumes** | Mapped directories / HCS SCSI VHDX | Virtual SCSI VHDX hot-attached via `HcsModifyComputeSystem` |
| **Warm fast start** | HCS automatic UVM template caching | `HcsPauseComputeSystem` + `HcsSaveComputeSystem` + `RestoreState` + differencing VHDX + SCSI hot-attach |

## Windows OCI layer preparation

Windows OCI container layers carry NTFS-specific PAX metadata that plain tar
extraction discards. `crates/arrowslit/src/layer.rs` and
`src/images/windows/bundle.rs` extract layers using `\\?\` extended-length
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
and is written (`src/images/windows/child.rs`) into the transport layout
`ImportLayer` reads, as hcsshim's legacy layer writer does: a
`<dir>.$wcidirs$` file describes each directory, each file under `Files\`
holds its Win32 attributes and backup stream, and hive deltas are plain files.
Import expands the layer over its parents, leaving their entries as
placeholders; the layer's `.wh.` whiteouts then delete those placeholders and
its hard links are made between the imported files. Every directory above a
child layer entry must appear in the archive before it, since import makes
only the directories it is told about, and a child layer that changes the
utility VM is refused. Each boot creates an isolated `sandbox.vhdx` via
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
    `arsonist setup`, `arsonist status`, `arsonist slot logs`).
  - `snapshot.rs`: Host-local warm saved states and per-boot writable
    `state.vmrs` copies.
  - `vm_tests.rs`: Live Hyper-V and container integration tests gated behind
    `--features windows-vm-tests`.
- `src/images/windows/bundle.rs`: Windows OCI image pulling, PAX layer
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
