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
  │    • windows-container: HCS sandbox.vhdx + OCI layerchain.json
  │    • windows-hyperv:    VirtDisk.dll differencing VHDX -> base disk.vhdx
  ├─ prepare network (skipped for --network none):
  │    • HNS NAT endpoint + VFP outbound ACLs (egress or allowlist)
  └─ crates/arrowslit (HCS computecore.dll)
       └─ vmwp.exe (NT VIRTUAL MACHINE\<VM-GUID>)
            ├─ windows-container: Hyper-V UVM + HcsCreateProcess / AF_HYPERV
            └─ windows-hyperv:    Gen 2 UEFI Windows VM
                                    └─ arsonist windows-guest (Windows Service)
                                         ◀── AF_HYPERV (vsock template GUIDs) ──▶ host
```

Both Windows backends share one host foundation:

- **HCS (`computecore.dll`)**: JSON-configured compute system lifecycle
  (`HcsCreateComputeSystem`, `HcsStartComputeSystem`, `HcsModifyComputeSystem`,
  `HcsSaveComputeSystem`, `HcsShutDownComputeSystem`,
  `HcsTerminateComputeSystem`).
- **Storage (`VirtDisk.dll`)**: Differencing VHDX creation (O(1) CoW on both
  NTFS and ReFS) for VM boot disks, plus NTFS VHDX disks for slot caches and
  exclusively locked named per-tenant volumes.
- **Networking (`computenetwork.dll` / HNS)**: One Arsonist-owned HNS NAT
  network plus per-boot endpoints with VFP outbound ACLs. `--network none`
  attaches no NIC at all.
- **Boot-private channel (`AF_HYPERV`)**: Native Hyper-V sockets using
  Microsoft's vsock GUID template (`{0000XXXX-facb-11e6-bd58-64006a7986d3}`),
  carrying control, framed stdio, OpenBao SSH agent forwarding, and scoped
  host-service bridges without needing any IP network.

## Two Windows backends

| Aspect | `windows-container` | `windows-hyperv` |
| --- | --- | --- |
| **HCS Schema v2 type** | `Container` with `HvRuntime` (Hyper-V Utility VM) | `VirtualMachine` (Gen 2 UEFI) |
| **OCI image payload** | Standard `windows/amd64` OCI container layers (`servercore`, `nanoserver`, `windows`) | `windows/amd64` OCI image containing `/disk.vhdx` and `/windows.json` |
| **Per-boot CoW state** | Fresh HCS `sandbox.vhdx` layered over immutable OCI layers | Differencing VHDX (`VirtDisk.dll`) with immutable base `disk.vhdx` as parent |
| **Interactive GUI / Win 11** | No (headless container UVM) | Yes (full Windows OS, interactive desktop/UI session capable) |
| **Command execution** | `HcsCreateProcess` (or `AF_HYPERV` helper for bridges/SSH) | `arsonist windows-guest` Windows Service over `AF_HYPERV` |
| **Cache & volumes** | HCS SCSI VHDX / mapped mounts | Virtual SCSI VHDX hot-attached via `HcsModifyComputeSystem` |
| **Warm fast start** | HCS UVM template cloning | `HcsSaveComputeSystem` + `RestoreState` + differencing VHDX + SCSI hot-attach |

## Crate and module layout

- `crates/arrowslit`: Minimal Windows HCS executor library + CLI (`arrowslit`)
  that validates one JSON boot config, runs one compute system (`container` or
  `hyperv`), handles drain/save/terminate signals, and exits with the compute
  system's status. Pure config/schema/policy types compile on all targets so
  `cargo test` runs on Linux and macOS; `computecore.dll` / `VirtDisk.dll` /
  `computenetwork.dll` calls compile under `#[cfg(windows)]`.
- `src/windows/`: Arsonist's Windows platform adapter:
  - `mod.rs`: `Runtime` and `Boot` implementations for `WindowsContainer` and
    `WindowsHyperv`, driven by `src/slot/supervisor.rs`.
  - `storage.rs`: `VirtDisk.dll` differencing VHDX, NTFS VHDX volume/cache
    formatting, NTFS DACLs (`NT VIRTUAL MACHINE\<VM-GUID>`), and exclusive
    `CreateFileW(share_mode = 0)` volume locks.
  - `network.rs`: HNS NAT network lifecycle and VFP outbound ACL synthesis for
    `none`, `egress`, and `allowlist`.
  - `hv_socket.rs`: `AF_HYPERV` socket wrapper (`HV_GUID_VSOCK_TEMPLATE` ports:
    `1021` control, `1022` SSH agent, `1023` framed stdio, `1024 + i` bridges).
  - `guest.rs`: `arsonist windows-guest` service for `windows-hyperv` guests
    (mount cache/volumes, write `vm.json`, expose `\\.\pipe\openssh-ssh-agent`
    and scoped bridges, spawn workload in a Windows Job Object, handle drain).
  - `service.rs`: Windows Service Control Manager (SCM) installation,
    reconciliation, and Windows Event Log reporting (`arsonist install`,
    `arsonist setup`, `arsonist status`, `arsonist slot logs`).
  - `snapshot.rs`: Host-local warm saved states and UVM templates.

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

On Windows, `arsonist serve` listens on a named pipe (default
`\\.\pipe\arsonist`) created with an explicit SDDL security descriptor that
grants access only to `SYSTEM`, `Administrators`, and the configured
`allowed_sids` (replacing POSIX `0660` + `SO_PEERCRED`). The HTTP/NDJSON and
upgraded framed-stdio protocol is identical to Linux and macOS.

Named volumes live under `<state_dir>\volumes\<name>.vhdx` with sibling
`<name>.lock` files opened with Windows exclusive share mode (`dwShareMode = 0`)
for the duration of a run.

## Warm snapshots and UVM cloning

- **`windows-hyperv`**: Boots a jobless warming VM with an empty virtual SCSI
  controller and zero cache/volume disks attached. Once `arsonist windows-guest`
  connects over `AF_HYPERV`, the host sends `ToGuest::Snapshot`, the guest
  flushes disks and closes the probe stream, and the host invokes
  `HcsSaveComputeSystem`. Subsequent boots create a fresh differencing VHDX
  from the snapshotted disk, start with `RestoreState`, hot-attach cache and
  per-tenant VHDX disks over SCSI (`HcsModifyComputeSystem`), inject 64 bytes of
  fresh host entropy, and deliver the job over a fresh `AF_HYPERV` connection.
- **`windows-container`**: Pre-warms a cloneable Hyper-V Utility VM template
  per `(image_digest, cpus, memory, arsonist_version, host_windows_build)` and
  clones fresh sandboxes off it, attaching cache and volumes via SCSI.
- Any snapshot incompatibility (for example after a host Windows cumulative
  update or vTPM key mismatch) deletes the stale snapshot and falls back
  cleanly to a cold boot.
