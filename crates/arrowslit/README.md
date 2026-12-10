# Arrowslit

Arsonist's Windows x86_64 executor, its Firecracker: one process runs one
Hyper-V compute system via the Host Compute System (`computecore.dll`) and
exits when it stops. Arsonist does everything else; see
[the design](../../docs/design/arrowslit.md).

```sh
arrowslit --check              # verify Hyper-V HCS & HNS host prerequisites
arrowslit <boot-dir>/vm.json   # run one container or Gen 2 VM; Ctrl-C / break drains or saves
```

On non-Windows hosts, `arrowslit --validate <vm.json>` checks a boot config
against the schema without loading Windows DLLs.

## Modes

`vm.json` (`arrowslit::Config`) selects one of two Hyper-V execution modes:

- **`windows-container`**: HCS v1 `Container` with `HvPartition: true` and
  `HvRuntime.ImagePath` pointing at `<base>\UtilityVM`. Unpacks the job's
  files, the `files` bytes of tar that follow the config on stdin, with a
  `tar.exe` run inside the container, then launches the workload
  via `HcsCreateProcess`, streams stdout/stderr/stdin concurrently (closing
  guest stdin on EOF via `HcsModifyProcess`), and exits with the process's
  exit code.
- **`windows-hyperv`**: HCS Schema v2 Generation 2 UEFI `VirtualMachine` booted
  from a differencing VHDX, with optional `RestoreState` warm resume, virtual
  SCSI VHDX hot-attach (`HcsModifyComputeSystem`), and pause-then-save
  (`HcsPauseComputeSystem` + `HcsSaveComputeSystem`) snapshot capture.

The crate also hosts Arsonist's shared Windows Win32/HCS/HNS/VirtDisk FFI
modules: `vmcompute.dll` OCI layer extraction and sandboxes (`layer`),
per-VM `NT VIRTUAL MACHINE\<VM-GUID>` NTFS DACLs and VHDX helpers
(`confinement`), HNS NAT + VFP endpoints (`hcn`), `AF_HYPERV` sockets
(`hv_socket`), Job Objects (`job`), and Windows Event Log reporting
(`event_log`). The daemon's named pipes live in `arsonist-client`.

## Building and testing

```sh
# Pure schema/policy tests run on Linux, macOS, and Windows
cargo test -p arrowslit

# Cross-check the Windows target from Linux/macOS
cargo clippy -p arrowslit --target x86_64-pc-windows-msvc --all-targets -- -D warnings

# Native Windows build and live Hyper-V integration tests (Administrator)
cargo build --release -p arrowslit
cargo test --features windows-vm-tests windows::vm_tests -- --test-threads 1 --nocapture
```
