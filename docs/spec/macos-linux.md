# Linux guests and stacks on macOS

Arsonist runs `linux/arm64` guests on Apple silicon Macs through Crabapple
(`Virtualization.framework`), reusing the Linux OCI image conversion,
`arsonist-init`, initramfs, and stack file format behind Arsonist's own
userspace network link and router. See
[macos-linux-guests.md](../../plan/decisions/macos-linux-guests.md) for the
decision and empirical probe evidence.

## Guest platform selection

> [spec:ars:def:macos-linux.platform.matrix]
> Host `backend` selects the executor and its host requirement; guest
> `platform` selects the OCI target OS and architecture (`os/arch`).
> `firecracker` supports `linux/<host_arch>` (`linux/amd64` on `x86_64`,
> defaulting to `linux/<host_arch>`); `crabapple` supports `darwin/arm64`
> (default) and `linux/arm64`; `windows-container`, `windows-hyperv` and
> `windows-kvm` support `windows/amd64` (default). An optional top-level
> `platform` sets the config default, `[pools.<name>] platform` and
> `[sandbox] platform` override it for their scope, a sandbox run request
> MAY select any platform supported by the configured backend, and `[stacks]`
> always targets `linux/<host_arch>`.

> [spec:ars:req:macos-linux.platform.validation]
> Configuration and request validation MUST dispatch guest path syntax,
> vCPU and memory bounds, OCI `ENTRYPOINT`/`CMD` fallback, Linux kernel
> resolution and volume filesystem format on `(backend, platform)` rather
> than host OS or backend alone. On `crabapple`, `linux/arm64` guests MUST
> allow 1 or more vCPUs (up to the host's supported limit) and at least
> 128 MiB of memory, while `darwin/arm64` guests retain their 2-vCPU and
> 4 GiB minimums. Any unsupported `(backend, platform)` pair MUST be
> refused at config load or request admission.

## Multi-arch Linux guest kernel

> [spec:ars:req:macos-linux.kernel.arm64]
> `kernel/Dockerfile` and the kernel release workflow MUST build and publish
> a multi-arch OCI index carrying `linux/amd64` (`/vmlinux`) and
> `linux/arm64` (`/Image`). The `arm64` kernel configuration MUST enable
> `CONFIG_PCI_HOST_GENERIC`, `CONFIG_VIRTIO_PCI`, `CONFIG_HVC_DRIVER`,
> `CONFIG_VIRTIO_CONSOLE`, `CONFIG_VIRTIO_VSOCKETS`, `CONFIG_BLK_DEV_INITRD`,
> `CONFIG_DEVTMPFS`, `CONFIG_TMPFS`, `CONFIG_OVERLAY_FS`, `CONFIG_EXT4_FS`,
> `CONFIG_EROFS_FS`, `CONFIG_EROFS_FS_XATTR`, `CONFIG_EROFS_FS_POSIX_ACL`,
> `CONFIG_EROFS_FS_SECURITY`, `CONFIG_EROFS_FS_ZIP`, `CONFIG_VIRTIO_BLK`,
> `CONFIG_VIRTIO_NET`, `CONFIG_IP_PNP` and `CONFIG_CGROUPS`, while keeping
> x86-only `i8042` options in the `x86_64` config fragment so `olddefconfig`
> verification passes on both architectures.

## Guest init for arm64 and Virtualization.framework

> [spec:ars:req:macos-linux.guest-init.poweroff]
> `GuestConfig` MUST carry a `power_off` option (defaulting to false for
> Firecracker compatibility). When `power_off` is true, `arsonist-init` MUST
> terminate the guest with `reboot(RB_POWER_OFF)` instead of `RB_AUTOBOOT`,
> so `VZVirtualMachine` transitions cleanly to `Stopped` rather than
> rebooting.

> [spec:ars:req:macos-linux.guest-init.vsock-drain]
> `arsonist-init` MUST accept a graceful drain signal over `AF_VSOCK`
> (without requiring x86 i8042 Ctrl-Alt-Del), delivering one `SIGTERM` to
> the running guest process on the first drain request and ignoring
> subsequent drain requests while the process finishes, matching the
> Firecracker drain contract.

> [spec:ars:req:macos-linux.guest-init.aarch64-bundle]
> macOS builds and releases MUST support embedding and installing a static
> `aarch64-unknown-linux-musl` `arsonist-init` binary speaking the host's
> `BOOT_PROTOCOL_VERSION`, verified against `e_machine == EM_AARCH64` with
> no `PT_INTERP`.

## Host images, EROFS and ext4 on macOS

> [spec:ars:req:macos-linux.images.store-keying]
> Converted image and kernel generations MUST record their target `platform`
> in `image.json` and verify it on load. Store keying MUST prevent two
> platforms of the same canonical reference (including an index-digest-pinned
> stack reference) from colliding in the image or kernel store while
> preserving existing single-platform Linux store layouts.

> [spec:ars:req:macos-linux.images.host-tools]
> On macOS, Linux image conversion and ext4 disk creation, checking and
> usage inspection MUST discover `mkfs.erofs`, `fsck.erofs`, `mkfs.ext4`,
> `e2fsck` and `dumpe2fs` from optional configuration overrides, `PATH`, and
> standard Homebrew paths (`/opt/homebrew/bin` and
> `/opt/homebrew/opt/e2fsprogs/sbin`), failing with an actionable error when
> a required tool is absent. Ephemeral `scratch.ext4` disks MAY be created
> by APFS-cloning a cached sparse pre-formatted ext4 template per size.

## Crabapple Linux executor

> [spec:ars:req:macos-linux.executor.linux-config]
> `crabapple::Config` MUST support a tagged Linux guest configuration
> alongside macOS guests. For Linux guests, Crabapple MUST configure
> `VZGenericPlatformConfiguration`, `VZLinuxBootLoader` (kernel `Image`,
> initramfs, and command line using `console=hvc0` without `pci=off`),
> `VZVirtioBlockDeviceConfiguration` for the read-only EROFS rootfs,
> writable scratch disk and optional cache and volume disks,
> `VZVirtioEntropyDeviceConfiguration`,
> `VZVirtioConsoleDeviceSerialPortConfiguration` writing to inherited
> descriptor 5, `VZVirtioSocketDeviceConfiguration`, and an optional
> `VZVirtioNetworkDeviceConfiguration` on inherited descriptor 3 when
> networking is enabled.

> [spec:ars:req:macos-linux.executor.vsock-fd+1]
> Crabapple MUST retain its two-entitlement App Sandbox
> (`com.apple.security.app-sandbox` and `com.apple.security.virtualization`
> only) and MUST NOT read or parse guest vsock payload bytes. For each
> guest-initiated connection accepted by `VZVirtioSocketListener` on a
> configured port, and each host-requested `connectToPort:`, Crabapple MUST
> pass the connection's file descriptor and port to Arsonist over inherited
> descriptor 4 via `SCM_RIGHTS`. When the configuration asks for
> acknowledgements, Arsonist MUST acknowledge each descriptor it receives
> there as soon as it has received it, and Crabapple MUST hold the
> `VZVirtioSocketConnection` until its acknowledgement and release it then.
> A descriptor thus never closes in flight, which on macOS can deliver a
> socket that reads EOF at once, and closing it in Arsonist delivers EOF to
> the guest. Without that request, Crabapple MUST release each connection
> immediately after `sendmsg`.

## Apple link egress hardening

> [spec:ars:req:macos-linux.link.destination-isolation]
> Apple `Link` egress policy MUST deny RFC1918 private networks, shared
> address space (`100.64.0.0/10`), special-purpose ranges and directly
> connected uplink networks in `egress` mode, matching Linux's
> `DeniedDestinations` isolation boundary. `allowlist` mode MAY reach
> explicitly permitted private destinations while retaining host, loopback,
> link-local, multicast, broadcast and guest-subnet denials.

## Single-VM Linux runtime on Crabapple

> [spec:ars:req:macos-linux.runtime.boot]
> On `crabapple` with `platform = "linux/arm64"`, Arsonist MUST execute
> single-VM sandbox runs and slots using the same `GuestConfig` initramfs,
> `arsonist-init`, EROFS rootfs, ext4 scratch/cache/volumes and vsock
> stdio, SSH agent, bridge and drain channels as Firecracker. Arsonist MUST
> stage boot files into the Crabapple App Sandbox container, unlink the
> private initramfs once the VM starts, relay `hvc0` console lines safely,
> omit the NIC and `Link` for `network = "none"` runs, and dispose of all
> VM, link and container boot state on exit.

## Multi-VM stacks on macOS

> [spec:ars:req:macos-linux.stack-router.policy]
> On macOS, a shared userspace stack router MUST hold each running stack
> unit's `UnixDatagram` NIC endpoint and enforce the policy computed by
> `stack::network::unit_rules`: per-unit MAC and IPv4 source anti-spoofing,
> stateful L3/L4 forwarding between unit endpoints along declared `links`,
> host TCP readiness probing, hardened `egress` proxying (with flow capacity
> sufficient for multi-service stacks) and dropping all other inter-unit,
> IPv6 and host-bound traffic.

> [spec:ars:req:macos-linux.stack-router.publish]
> The macOS stack router MUST serve `tcp` and `udp` `publish` entries via
> host listeners forwarding to the target unit's link, and MUST serve `tls`
> `publish` entries using `client_hello` and `tls_routes` SNI routing
> without terminating TLS.

> [spec:ars:req:macos-linux.stacks.supervisor]
> On macOS, Arsonist MUST run stacks under a single stack supervisor process
> embedding the userspace stack router, managing unit `after` dependencies,
> readiness (`tcp` and vsock `command`), restart backoff, per-unit logs,
> volume locks and Crabapple child lifecycles. It MUST work unprivileged
> under the current user's App Sandbox container for local development and
> drop Crabapple children to per-unit `stacks.uid_base + block` accounts
> when run as root.
