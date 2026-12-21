# Arrowslit: Windows containers and VMs

Arsonist runs native Windows guests on Windows x86_64 hosts (Windows Server
2022/2025 and Windows 11) in two Hyper-V-backed modes: Hyper-V-isolated Windows
containers (`backend = "windows-container"`) and full Generation 2 UEFI Windows
VMs (`backend = "windows-hyperv"`). Arrowslit is the Firecracker/Crabapple
equivalent: one HCS compute system per job or sandbox run, booted from prepared
files and disposed of on exit. The [design](../design/arrowslit.md) explains
how.

## Ownership and host integration

> [spec:ars:req:arrowslit.boundary]
> Arsonist MUST own pools, the slot loop, OCI image conversion, network policy,
> cache disks, named volumes, the OpenBao SSH signing agent, and lifecycle
> supervision. Arrowslit MUST only execute the one HCS compute system it is
> given from files Arsonist prepared, and MUST NOT fetch images, schedule
> slots, or hold signing credentials.

> [spec:ars:req:arrowslit.host.platform]
> The Windows backends MUST run on x86_64 Windows hosts (`windows`/`x86_64`).
> Arsonist MUST select them explicitly with `backend = "windows-container"` or
> `backend = "windows-hyperv"` and refuse any backend the current host cannot
> run. Linux Firecracker and macOS Crabapple configs and behavior MUST remain
> unchanged.

> [spec:ars:req:arrowslit.host.compatibility]
> Before booting, Arrowslit MUST validate that Hyper-V and HCS are available on
> the host and that the image metadata is compatible with the selected backend
> (Windows OS build compatibility for `windows-container`; Gen 2 UEFI, Secure
> Boot and vTPM requirements for `windows-hyperv`), reporting any mismatch as
> the boot's error.

> [spec:ars:req:arrowslit.host.service]
> `arsonist install` on Windows MUST register and reconcile Windows Services
> (SCM) for each configured slot, the periodic image updater, and `arsonist
> serve` when `[sandbox]` is configured: started at boot, restarted on failure
> or upgrade, not restarted after a stop, and never killed while a job drains.
> `arsonist setup` MUST verify Hyper-V/HCS prerequisites and preserve an
> existing config while writing the Windows example when absent. Host and slot
> logs MUST be recorded to the Windows Event Log and readable via `arsonist
> slot logs`.

## Images

> [spec:ars:req:arrowslit.images.container]
> A `windows-container` image MUST be a `windows/amd64` OCI container image.
> Arsonist MUST unpack its layers into immutable generation directories with
> HCS layer metadata (`layerchain.json`) and publish generations atomically
> without mutating prior generations.

> [spec:ars:req:arrowslit.images.hard-link-chains]
> Container layer conversion MUST accept a hard link whose source is
> another hard link of the same layer, linking it to the regular file at
> the end of the chain, and MUST refuse a chain that loops or that ends
> anywhere other than a regular file of the same layer.

> [spec:ars:req:arrowslit.images.child-utility-vm]
> Container layer conversion MUST accept a child layer that changes the
> utility VM through entries under `UtilityVM\Files`, as Server Core's
> update layers do, and MUST refuse any other entry under `UtilityVM`. Such
> a layer MUST get a whole utility VM of its own: the utility VM of the
> topmost parent layer that has one, with the layer's own entries and
> whiteouts applied over it, finalized as a utility VM image. Conversion
> MUST NOT change a parent layer's files in doing so. A Hyper-V-isolated
> container MUST boot the utility VM of the topmost layer that has one.

> [spec:ars:req:arrowslit.images.cross-layer-links]
> As an exception to arrowslit.images.hard-link-chains, a hard link of a
> child layer MAY name a source the layer does not hold, as Server Core's
> update layers do. Conversion MUST then link it to the regular file at
> that path in the topmost parent layer that has one there, or, below
> `UtilityVM\Files`, in the layer's own utility VM, and MUST refuse it
> when there is none. A child layer's hard link MAY also join its `Files`
> and its `UtilityVM\Files`, in either direction.

> [spec:ars:req:arrowslit.images.windows-paths]
> On Windows, every path a converted container image gives HCS, including
> the deepest file of a layer's utility VM, MUST stay within 260
> characters under the default state directory. The folder a layer is
> stored in MUST be named uniquely for that layer's content, because HCS
> derives a layer's identity from its folder name and two images must
> never share one.

> [spec:ars:req:arrowslit.images.vm]
> A `windows-hyperv` image MUST be a `windows/amd64` OCI image whose layers
> provide `/disk.vhdx` and `/windows.json` describing firmware settings (UEFI
> Secure Boot template and vTPM requirement). Arsonist MUST extract the VHDX
> sparsely and publish immutable generations atomically.

> [spec:ars:req:arrowslit.images.clone]
> Every boot MUST run on a private writable clone of the published generation
> (a fresh HCS `sandbox.vhdx` for `windows-container`, or a `VirtDisk.dll`
> differencing VHDX parented to the immutable base `disk.vhdx` for
> `windows-hyperv`). The published image generation MUST NOT be modified.

> [spec:ars:req:arrowslit.images.extraction-confinement]
> Windows container layer conversion MUST treat every archive entry and its
> metadata as untrusted. Creating a regular file, directory or hard link MUST
> NOT follow a symbolic link, junction, mount point or other reparse point in
> that entry or any parent component. A link target, reparse payload or
> duplicate path MUST NOT cause a read, write, link or metadata change outside
> the layer's staging directory. Windows verification MUST include adversarial
> archives with absolute and relative links, reparse metadata, parent links and
> a link followed by a regular file at the same path.

## Executor and confinement

> [spec:ars:req:arrowslit.executor.config]
> Arrowslit MUST accept one JSON boot configuration file describing the mode
> (`windows-container` or `windows-hyperv`), VM GUID, vCPU count, memory size,
> storage paths, optional HNS endpoint ID, optional cache and volume VHDXs, and
> optional snapshot restore state. Malformed or incomplete configurations MUST
> be refused before creating an HCS compute system.

> [spec:ars:req:arrowslit.executor.config-stdin]
> A `windows-container` boot's configuration carries the workload's
> environment, so it MUST reach Arrowslit as the first line of Arrowslit's
> stdin and MUST NOT be written to a file, on a Windows host and inside a
> windows-kvm UVM alike.

> [spec:ars:req:arrowslit.container.files]
> In `windows-container` mode, the `files` of a slot boot or on-demand run,
> whether configured or inline, MUST be in place inside the container before
> its process starts.

> [spec:ars:req:arrowslit.executor.process]
> One Arrowslit execution MUST create, start, and supervise one HCS compute
> system (`Container` with `HvRuntime` or `VirtualMachine`), returning exit
> status 0 when the guest shuts down or drains cleanly and nonzero on failure.

> [spec:ars:req:arrowslit.confinement.identity+1]
> Every Windows boot MUST execute inside its own Hyper-V hardware partition
> under a per-VM virtual account (`NT VIRTUAL MACHINE\<id>`): the boot's own
> VM ID for a VM, or the account HCS assigns to a container's utility VM when
> it creates the container. Arsonist MUST keep its state directory, and its
> configuration directory at the default path, under a protected DACL
> granting only `SYSTEM` and Administrators, and MUST refuse to use either
> while it grants anyone else. It MUST give the boot directory, differencing
> or sandbox VHDX, cache disk and attached volume disks a protected DACL
> granting access only to Arsonist and that boot's VM account, so that
> sibling VMs and unprivileged local users cannot open them. The one
> exception is a container's sandbox VHDX while HCS creates the container,
> when HCS requires that any VM worker may open it; Arsonist MUST remove that
> access as soon as creation returns.

## Guest bootstrap and signing

> [spec:ars:req:arrowslit.guest.protocol]
> For `windows-hyperv`, the guest image MUST run `arsonist windows-guest` as a
> Windows service listening over `AF_HYPERV` (`HV_GUID_VSOCK_TEMPLATE`) so
> host-guest control, stdio, SSH agent, and bridge channels work without any
> guest IP network. For `windows-container`, Arrowslit MUST launch the guest
> workload via `HcsCreateProcess` (with `AF_HYPERV` relays when SSH signing or
> bridges are enabled).

> [spec:ars:req:arrowslit.guest.job]
> Guest execution MUST run the boot's configured command with the image's,
> runner's, pool's, `env_files`, `prepare` hook, and Arsonist's environment,
> write `$ARSONIST_VM_INFO` (`vm.json`), materialize configured files and cache
> or volume mounts, report workload start and exact exit code to the host, and
> deliver graceful termination on drain before terminating the workload's
> Windows Job Object.

> [spec:ars:req:arrowslit.isolation.signing]
> OpenBao transit keys and AppRole credentials MUST remain on the host. When
> `[ssh_agent]` is configured, the guest MUST expose an SSH agent named pipe
> (`\\.\pipe\openssh-ssh-agent`) backed by an `AF_HYPERV` relay to the host's
> `bao-ssh-agent` scoped to that boot's lifetime and revoked on disposal.

## Network isolation

> [spec:ars:req:arrowslit.isolation.network]
> Windows runs MUST enforce all three Arsonist network modes outside the guest:
> `none` (no HNS endpoint or synthetic NIC attached; `AF_HYPERV` and HCS
> channels continue working), `egress` (HNS NAT endpoint with VFP outbound ACLs
> denying host addresses, the slot subnet, loopback, link-local, and broadcast
> while permitting internet egress), and `allowlist` (default-deny outbound VFP
> ACL permitting only explicitly listed IPv4 CIDRs and host-resolved hostnames
> while retaining all host/slot/loopback/broadcast denials).

## Freshness, cache and lifecycle

> [spec:ars:req:arrowslit.isolation.freshness]
> A Windows job MUST NOT observe state written by an earlier boot except on an
> explicitly configured slot cache or named volume: each boot uses a fresh boot
> directory and writable CoW layer/differencing disk removed on disposal.

> [spec:ars:req:arrowslit.isolation.cache]
> Each static slot MAY hold a persistent NTFS VHDX cache disk persisted across
> boots and recreated on size change, image change, `arsonist slot
> reset-cache`, or emptied by the guest once usage reaches `reset_usage`.

> [spec:ars:req:arrowslit.lifecycle.drain]
> A first stop request MUST drain a running guest job so it can finish cleanly;
> a boot whose job has not started yet MUST be powered off immediately. A
> second stop request MUST terminate the compute system without waiting. A stop
> before launch MUST prevent launch.

> [spec:ars:req:arrowslit.lifecycle.recovery]
> A boot whose HCS compute system fails, whose guest channel disconnects
> unexpectedly, or whose guest workload does not start within five minutes of
> power-on MUST be terminated and disposed of, and the slot supervisor MUST
> retry with backoff from a clean boot directory.

> [spec:ars:req:arrowslit.lifecycle.dispose]
> Disposing of a Windows boot MUST gracefully shut down and terminate the HCS
> compute system (forcing termination after 30 seconds), delete its HNS
> endpoint, close `AF_HYPERV` and SSH relays, release volume locks, and remove
> the boot directory. A failed disposal MUST stop the slot.

## On-demand sandboxes

> [spec:ars:req:arrowslit.sandbox.daemon]
> On Windows, `arsonist serve` MUST expose the Arsonist HTTP/NDJSON and framed
> stdio API over a named pipe (default `\\.\pipe\arsonist`) protected by an
> explicit SDDL security descriptor restricting client access to configured
> Windows SIDs or local groups. `arsonist run`, `arsonist sandbox`, and
> `arsonist volume` MUST support the named pipe transport and direct execution.

> [spec:ars:req:arrowslit.sandbox.io]
> Windows on-demand runs MUST support full-duplex framed stdio (`Stdin`,
> `StdinEof`, `Stdout`, `Stderr`, `Exit`) with bounded backpressure, scoped
> host-service bridges over `AF_HYPERV` restricted to the host's bridge
> allowlist and revoked on exit, and named NTFS VHDX volumes under
> `<state_dir>\volumes\` guarded by exclusive Windows file locks
> (`CreateFileW` share mode `0`).

## Warm snapshots

> [spec:ars:req:arrowslit.snapshot]
> To avoid paying a cold Windows boot on every run, Arsonist MAY warm and
> restore host-local saved states (`HcsSaveComputeSystem` / `RestoreState` for
> `windows-hyperv`; cloneable UVM templates for `windows-container`) keyed by
> image digest, CPU count, memory size, MAC address, Arsonist version, and host
> Windows build. Snapshots MUST be captured pre-job with zero cache or tenant
> volumes attached; restored boots MUST use fresh differencing/sandbox disks,
> hot-attach cache and tenant VHDX volumes over virtual SCSI after resume, and
> inject fresh host entropy before starting the workload. Any save or restore
> failure MUST discard the snapshot and fall back cleanly to a cold boot.

## Verification

Unit tests and cross-platform schema/policy tests run on Linux, macOS, and
Windows without elevated privileges (`cargo test --workspace`). Full live
confinement, isolation, lifecycle, sandbox, and snapshot verification requires
a Windows x86_64 host with Hyper-V enabled running the `windows-vm-tests`
feature (`src/windows/vm_tests.rs`).
