# Crabapple: macOS guests

Arsonist runs macOS guests on Apple silicon Macs as it runs Linux guests
under Firecracker: one VM per job, booted from an image, thrown away after.
Crabapple is the Firecracker of it, a process that boots one VM with
Virtualization.framework. The [design](../design/crabapple.md) says how.

## Ownership and host integration

> [spec:ars:req:crabapple.boundary]
> Arsonist MUST own pools, the slot loop, images, the guest's network, its
> job, its cache and its ssh agent. Crabapple MUST only boot the one VM it
> is given, from files Arsonist prepared, and MUST NOT fetch images,
> schedule, or hold credentials.

> [spec:ars:req:crabapple.host.platform+1]
> The macOS backend MUST run on Apple silicon Macs and boot macOS
> (`darwin/arm64`, the default) or Linux (`linux/arm64`) guests. Arsonist
> MUST select it explicitly with `backend = "crabapple"` and refuse a
> backend or guest platform this host cannot run. Linux configs and
> Firecracker behavior MUST be unchanged.

> [spec:ars:req:crabapple.host.compatibility]
> Crabapple MUST refuse an image whose hardware model this Mac cannot run,
> and have the framework validate the whole VM configuration before booting,
> reporting either failure as the boot's error.

> [spec:ars:req:crabapple.host.service]
> `arsonist install` MUST run each configured slot, and the image updater, as
> a launchd daemon, as systemd units do on Linux: started at boot, restarted
> after a failure or an upgrade, not after a stop, never killed while a job
> drains. It MUST be repeatable, leave running slots running, and stop and
> remove slots no longer configured once their job is done.

## Images

> [spec:ars:req:crabapple.images.bundle]
> A macOS image MUST be a darwin/arm64 OCI image whose layers hold
> `/disk.img`, `/nvram.bin` and `/macos.json`, the last giving the VM's
> serialized hardware model. Arsonist MUST convert and publish its versions
> as it does Linux images, without holding a disk's zero runs on the host.

> [spec:ars:req:crabapple.images.clone]
> Each boot MUST run on its own clone of the image's disk and auxiliary
> storage, writable only by the slot, with a new machine identifier. The
> published image MUST NOT change.

> [spec:ars:req:crabapple.images.prepare+1]
> `images prepare-macos` MUST make a directory that `images import` takes
> from a stopped Tart VM's directory, leaving the VM unchanged: clones of its
> disk and auxiliary storage, and `macos.json` from the hardware model in its
> `config.json`. On the clone's Data volume it MUST install this `arsonist`
> binary and a launch agent that runs it as `arsonist macos-guest` when the
> given user logs in, then each requested host file or directory at its guest
> path under `/Users`, `/Applications`, `/Library`, `/opt` or `/usr/local`,
> owned as the directory it lands in, without following a symlink on the
> image. It MUST refuse a VM that is not macOS or is running, a user without a
> home on the image, and an output directory that exists, and MUST remove the
> output directory if preparation fails, unless the clone is still attached.
> It MUST warn when the image does not log the user in automatically, since
> the launch agent only runs at login.

> [spec:ars:req:crabapple.images.prepare.mount]
> Preparation MUST attach the clone without mounting it and mount only the
> Data volume of an APFS container on that attachment, refusing a mount
> without ownership enabled. It MUST unmount and detach the clone on every
> path, success or failure.

> [spec:ars:req:crabapple.snapshot]
> To avoid paying a cold macOS boot on every job or sandbox run, Arsonist
> MAY warm and restore a host-local `VZVirtualMachine` snapshot inside the
> slot user's App Sandbox container, keyed by image digest, CPU count,
> memory size, MAC address, Arsonist version and host macOS build. The
> snapshot MUST be taken before any job runs and with zero attached cache
> or tenant volumes; each restored boot MUST run on fresh APFS clones of
> the snapshotted disk and auxiliary storage and hot-attach any cache or
> tenant volumes over USB after resume. If save or restore is unsupported
> or fails, Arsonist MUST discard the snapshot and fall back cleanly to a
> cold boot.

## Executor

> [spec:ars:req:crabapple.executor.process]
> One Crabapple process MUST boot one VM, headless, and exit when it stops:
> 0 when the guest powers off or SIGTERM pulls the plug, nonzero on failure.

> [spec:ars:req:crabapple.executor.config]
> Crabapple MUST take its VM from one JSON file Arsonist writes in the boot
> directory: CPUs, memory, hardware model, MAC address, the disk, auxiliary
> storage and optional cache disk. The guest's network MUST be the connected
> Unix datagram socket on descriptor 3, its only network device. A
> malformed config MUST be refused before booting.

## Guest

> [spec:ars:req:crabapple.guest.protocol]
> A guest image MUST run `arsonist macos-guest` at login. It MUST listen on
> its control port, and the host MUST connect to it from the gateway, since
> macOS keeps a launch agent from connecting to its local network, and send
> the job: one JSON line, then the job's files as a tar. The host MUST make
> one control connection per boot and answer nothing at the gateway but DHCP
> and ARP.

> [spec:ars:req:crabapple.guest.job+1]
> The guest MUST run the boot's configured command with the image's,
> runner's, pool's, `env_files`, `prepare` hook and Arsonist's environment,
> configured files and cache. It MUST tell the host when the process runs
> and when it has exited, after which the host powers the VM off. A drain
> from the host MUST reach the process as SIGTERM, which lets the job
> finish first.

## Confinement and isolation

> [spec:ars:req:crabapple.confinement.identity]
> Crabapple MUST run as the slot's unprivileged user, in the App Sandbox,
> signed with the sandbox and virtualization entitlements only. It MUST
> refuse to boot when it is not sandboxed.

> [spec:ars:req:crabapple.confinement.resources]
> Crabapple MUST start with an empty environment but `HOME` and `USER`, no
> descriptors but stdio and the guest's network, and no entitlement to open
> sockets or files outside its container. The guest's devices run in Apple's
> Virtualization helper, which neither Arsonist nor Crabapple confines; a
> host that must keep Apple's own VM networking from it turns that off
> host-wide.

> [spec:ars:req:crabapple.isolation.network]
> The guest's only network MUST be Arsonist's: its DHCP server, and its
> gateway forwarding the guest's IPv4 TCP and UDP out through the uplink as
> host sockets bound to it. Frames not from the guest's MAC and address,
> other protocols, and connections to the host's addresses, other slots,
> broadcast and loopback MUST be dropped.

> [spec:ars:req:crabapple.isolation.freshness]
> A job MUST NOT see anything an earlier boot wrote, except in the cache:
> each boot clones the image afresh, and its directory is removed after.

> [spec:ars:req:crabapple.isolation.signing]
> The ssh agent's key and OpenBao login MUST stay in Arsonist on the host.
> For each client of the guest's agent socket, the guest MUST ask over its
> control connection, and the host MUST connect to the guest's agent port
> and carry that connection to its agent, for the life of the boot.

> [spec:ars:req:crabapple.isolation.cache]
> A slot's cache MUST be its own APFS disk, persisting across its boots
> and made afresh under the Linux cache policy: on a size or image change,
> on `arsonist slot reset-cache`, and, emptied by the guest, once it is
> `reset_usage` full. Jobs sharing a cache trust each other: its contents
> are whatever earlier jobs left.

## Ending a boot

> [spec:ars:req:crabapple.lifecycle.drain]
> The first stop MUST let the running job finish, by draining the guest's
> agent; a guest without its job yet is powered off. A second stop MUST
> power the VM off without waiting. A stop before launch MUST prevent it.

> [spec:ars:req:crabapple.lifecycle.recovery]
> A boot whose VM fails, whose guest hangs up, or whose agent is not running
> within five minutes of power-on MUST be powered off and disposed of, and
> the slot MUST retry with backoff. The next boot MUST start from a fresh
> boot directory whatever the last one left.

> [spec:ars:req:crabapple.lifecycle.dispose]
> Disposing of a boot MUST stop Crabapple, killing it if it has not exited
> 30 seconds after SIGTERM, end the guest's network and ssh agent, and
> remove the boot directory. A failed disposal MUST stop the slot.

## Verification

Tests run as the current user: nothing asks for an administrator, runs as
root, makes accounts or installs services. The `crabapple.confinement.*`,
`crabapple.isolation.*` and `crabapple.lifecycle.*` rules need `/test/e2e`
tests that boot real macOS guests, which `src/apple/vm_tests.rs` does with
the `macos-vm-tests` feature. A rule without one is not verified.
