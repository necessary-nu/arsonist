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
  - `vm.rs`: Unprivileged QEMU/KVM + `swtpm` launcher, OVMF firmware discovery, `qcow2` overlay creation, Hyper-V CPU enlightenment flags, pre-opened TAP fd handoff, and `-sandbox on` confinement.
  - `vsock.rs`: Linux host `AF_VSOCK` client/listener matching `windows::protocol` ports (`1021` control, `1022` SSH agent, `1023` framed stdio, `1024 + i` scoped bridges).
  - `cache.rs`: Per-slot NTFS cache disk (`mkfs.ntfs -F -Q`), `reset_usage` accounting, and per-tenant NTFS volume creation.
  - `snapshot.rs`: Warm snapshots with `memory-backend-file,share=off` (`MAP_PRIVATE` CoW sharing across concurrent slots), cloned `OVMF_VARS.fd` / `swtpm` state / `qcow2` overlay, QMP SCSI hot-attach, and cold-boot fallback.
  - `uvm.rs`: Prep-boot container layer finalizer and process-isolated (`HvPartition: false`) container dispatch inside the Server 2025 LTSC KVM UVM.
  - `runtime.rs`: `Runtime` and `Boot` implementations driven by `src/slot/supervisor.rs`.
  - `sandbox.rs`: `SandboxBackend` wired into Linux `arsonist serve`.
  - `vm_tests.rs`: Live KVM integration tests (`--features windows-kvm-tests`).
- `src/windows/guest.rs`: Extended with `VioSockHooks` (Winsock `viosock` provider) + transport auto-detection (`AF_HYPERV` vs `viosock`), UTC clock resync on post-snapshot job delivery, and optional `HvPartition: false` container execution mode.
- `scripts/build-windows-kvm-uvm.sh`: Headless Linux builder script that installs Windows Server 2025 LTSC Server Core from ISO + `virtio-win.iso` under QEMU, installs `Containers` + `virtio-win` + `arsonist.exe`, strips Defender/WinRE/unused drivers/tasks, runs `ResetBase` + CompactOS, and packages an OCI-ready `qcow2` + `windows.json` bundle.

## Memory sharing with `MAP_PRIVATE` warm snapshots

Windows Server Core's idle footprint (~250 MB after stripping Defender and
background services) would be expensive if multiplied across 10+ concurrent
sandboxes. `windows-kvm` avoids `N × 250 MB` by saving the warm VM's RAM into
a backing file (`snapshot.mem`) and restoring every slot with:

```text
-object memory-backend-file,id=ram0,mem-path=<snapshot.mem>,size=<bytes>,share=off
```

Because `share=off` uses `MAP_PRIVATE`, Linux shares the clean Windows OS
pages once in page cache across all concurrent QEMU processes and only
allocates physical host RAM for pages each workload actually dirties after
resume.
