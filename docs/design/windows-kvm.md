# Windows KVM: how Windows guests run on Linux `/dev/kvm`

The [spec](../spec/windows-kvm.md) says what must hold. This explains how
Arsonist implements `backend = "windows-kvm"` on Linux x86_64 hosts with
`/dev/kvm`.

## Overview

```text
arsonist slot run win-1 / arsonist serve        (Linux systemd / root)
  ├─ existing Linux networking (skipped for --network none):
  │    • per-slot /30 TAP + nftables (egress or allowlist)
  ├─ existing Linux volumes & SSH signing:
  │    • flock-locked NTFS raw/qcow2 disks (mkfs.ntfs)
  │    • bao-ssh-agent Unix socket
  └─ qemu-system-x86_64 + KVM + OVMF + optional swtpm   (slot UID, -sandbox on)
       ├─ MAP_PRIVATE snapshot.mem (shared clean OS pages across slots)
       ├─ qcow2 CoW overlay (~192 KiB) + QMP virtio-scsi hot-attach
       └─ vhost-vsock-pci (guest-cid = slot_cid, ports 1021..1024+i)
            ◀── AF_VSOCK / viosock ──▶ arsonist windows-guest
                                            ├─ Direct VM mode: run workload in Job Object
                                            └─ UVM container mode: run HvPartition:false HCS container
```

## Two image modes under one backend

| Mode | OCI image payload | Execution |
| --- | --- | --- |
| **Direct Windows VM** | `/disk.vhdx` or `/disk.qcow2` + `/windows.json` (+ optional `/ovmf_vars.fd`) | Boots directly under QEMU/KVM with a `qcow2` backing-file overlay; supports Windows Server and Windows 11 (Secure Boot + `swtpm` vTPM 2.0 + optional UI). Same VHDX OCI image works on both `windows-hyperv` and `windows-kvm`. |
| **KVM UVM Container** | Standard `windows/amd64` OCI container layers (`nanoserver:ltsc2025`, `servercore:ltsc2025`, `windows:ltsc2025`) | Restores a warm-snapshotted stripped Windows Server 2025 LTSC Server Core UVM (`windows_kvm.uvm_image`) over `MAP_PRIVATE` RAM, hot-attaches the finalized container layer disk via `virtio-scsi`, and runs the container with process-isolated HCS (`HvPartition: false`) via `crates/arrowslit`. |

## Module layout

- `src/windows_kvm/`:
  - `qmp.rs`: Minimal synchronous QMP Unix-socket client (`qmp_capabilities`, `blockdev-add`, `device_add`, `stop`, `cont`, `migrate`, `migrate-incoming`, `query-migrate`, `system_powerdown`, `quit`).
  - `vm.rs`: Unprivileged QEMU/KVM + `swtpm` launcher, OVMF firmware discovery, trimmed `q35` machine (`sata=off,smbus=off,hpet=off,vmport=off,usb=off`, plus `i8042=off,graphics=off` when headless), thin-provisioned `qcow2` overlay (`discard=unmap,detect-zeroes=unmap`, `rotation_rate=1`), Hyper-V CPU enlightenment flags, pre-opened TAP fd handoff, and `-sandbox on` confinement.
  - `vsock.rs`: Linux host `AF_VSOCK` client/listener matching `windows::protocol` ports (`1021` control, `1022` SSH agent, `1023` framed stdio, `1024 + i` scoped bridges).
  - `cache.rs`: Per-slot NTFS cache disk (`mkfs.ntfs -F -Q`), `reset_usage` accounting, and per-tenant NTFS volume creation.
  - `snapshot.rs`: Warm snapshots with `memory-backend-file,share=off,readonly=on,rom=off` (`MAP_PRIVATE` CoW sharing across concurrent slots), configurable post-boot settle window (`windows_kvm.snapshot_settle_secs`, default `90`), cloned `OVMF_VARS.fd` / `swtpm` state / `qcow2` overlay, QMP SCSI hot-attach, and cold-boot fallback.
  - `uvm.rs`: Prep-boot container layer finalizer and process-isolated (`HvPartition: false`) container dispatch inside the Server 2025 LTSC KVM UVM. The prep boot sends the image's layer blobs to the UVM's `blobs\<layer>.blob` on a fresh `layers.ntfs.img` and runs `arsonist.exe images finalize-layers <dir> <layer>...` there, a Windows-only command that unpacks them into `layers\<layer>` and finalizes them in place with `vmcompute.dll`. Each `<layer>` is the folder name the image's conversion staged its blob under, named for its content as on a Windows host (see [arrowslit](arrowslit.md#layer-folders-and-path-lengths)); blobs staged before that keep their `layer-NNN` names, and the prep and run boots both take the names from the staged blobs. The run boot hot-attaches that disk read-only and an empty sandbox disk; `arrowslit.exe` makes the sandbox layer there (`CreateSandboxLayer`), mounts it over the image layers as hcsshim mounts a process-isolated container (`ActivateLayer`, `PrepareLayer`, `GetLayerMountPath`) and hands HCS the mounted volume as `VolumePath`. Layer IDs derive from each layer folder's name, so the IDs a child layer recorded for its parents at prep time still hold when the run boot reaches the layers through another path.
  - `runtime.rs`: `Runtime` and `Boot` implementations driven by `src/slot/supervisor.rs`.
  - `sandbox.rs`: `SandboxBackend` wired into Linux `arsonist serve`.
  - `vm_tests.rs`: Live KVM integration tests (`--features windows-kvm-tests`).
- `src/windows/guest.rs`: Extended with `VioSockGuestHooks` (Winsock `viosock` provider) + transport auto-detection (`AF_HYPERV` vs `viosock`), UTC clock resync on post-snapshot job delivery, best-effort modified-page flush and Standby Cache purge (`NtSetSystemInformation`) on `ToGuest::Snapshot`, and optional `HvPartition: false` container execution mode.
- `scripts/build-windows-kvm-uvm.sh` & `scripts/build-win2025-uvm.sh`: Headless Linux builder + one-command ISO fetcher and `--benchmark` harness. Installs Windows Server 2025 LTSC Server Core (index 1, build 26100) from ISO + `virtio-win.iso` via AHCI `ide-cd` media and single-version WinPE `vioscsi` driver injection, installs `Containers` + VirtIO drivers + `arsonist.exe`, strips Defender, WinRE, pagefile/hiberfil, scheduled tasks, and 16 background services, runs `DISM /ResetBase` + `CompactOS` + `Optimize-Volume -ReTrim` (with QEMU `detect-zeroes=unmap` and `rotation_rate=1`), and packages a compressed `qcow2` + `windows.json` + `ovmf_vars.fd` bundle (defaulting to `/data` when writable).

## Memory sharing with `MAP_PRIVATE` warm snapshots

A cold-booted Windows Server 2025 LTSC Server Core UVM consumes ~420–585 MiB of
host RAM when settled at idle, which would add up quickly across concurrent
sandboxes. `windows-kvm` avoids paying that footprint per VM by saving the
settled warm VM's RAM into a backing file (`snapshot.mem`) and restoring every
slot with:

```text
-object memory-backend-file,id=ram0,mem-path=<snapshot.mem>,size=<bytes>,share=off,readonly=on,rom=off
```

- `share=off` maps `snapshot.mem` with `MAP_PRIVATE`, so Linux shares the clean
  Windows OS pages once in page cache across all concurrent QEMU processes and
  only allocates private host RAM for pages a workload dirties after resume.
- `readonly=on,rom=off` opens the shared backing file read-only (safe across
  unprivileged slot UIDs) while keeping the KVM memory slot writable CoW rather
  than `KVM_MEM_READONLY` (which QEMU's default `rom=auto` would otherwise set
  when `readonly=on`).
- Waiting `windows_kvm.snapshot_settle_secs` (default `90s`) from boot and
  flushing guest modified/standby lists on `ToGuest::Snapshot` lets Windows
  finish delayed-start services and zero-page scrubbing *before* `snapshot.mem`
  is captured, avoiding a ~150 MiB post-restore CoW spike in every clone.

### Measured Server 2025 LTSC UVM footprint (`scripts/build-win2025-uvm.sh --benchmark`)

| Metric | Measured (1024 MiB guest, 2 concurrent VMs) |
| --- | --- |
| `C:` NTFS used after `ResetBase` + `CompactOS` | **3,540.7 MiB** (3.46 GiB) |
| Compressed `disk.qcow2` (`qemu-img convert -c`) | **2.95 GiB** on disk (`32 GiB` virtual) |
| Warm restore latency (VM #1 / VM #2) | **235 ms** / **154 ms** |
| Restored VM @ `+2s` (`Pss` / `Private_Dirty`) | **64.4 / 22.1 MiB** (combined 2-VM PSS: **125.3 MiB**) |
| Restored VM @ `+15s` (`Pss` / `Private_Dirty`) | **131.1 / 42.6 MiB** (combined 2-VM PSS: **261.6 MiB**) |

Because QEMU's own `[anon]` + `[heap]` + shared libraries account for ~35 MiB of
that `Private_Dirty`, each additional warm-restored Windows Server 2025 guest
dirties only ~7–10 MiB of private RAM while idle (~43 MiB marginal host RAM per
extra concurrent VM, with ~177 MiB `Shared_Clean` shared across all clones).
