# Linux job runtime

## Boot artifacts and machine configuration

> [spec:ars:req:runtime.boot.static-init+2]
> The guest init is the separate `arsonist-init` program, at `kernel.init`
> (or `firecracker.init` for compatibility) when set and beside the arsonist
> executable otherwise. Before booting it, the host MUST check that it is a
> 64-bit little-endian ELF whose `e_machine` matches the guest architecture
> (`EM_X86_64` for `linux/amd64`, `EM_AARCH64` for `linux/arm64`), with no
> `PT_INTERP` program header and whose boot protocol version equals the
> host's, and MUST refuse the boot otherwise. The initramfs carries it as
> `/init`.

> [spec:ars:req:runtime.boot.init-scope]
> `arsonist-init` MUST share only the boot protocol with arsonist, and MUST NOT
> link iroh, a TLS library or the registry client.

> [spec:ars:req:runtime.boot]
> For each boot, Arsonist MUST write an uncompressed initramfs containing executable `/init`,
> a mode-0600 console character device with major 5 and minor 1, and a
> mode-0700 `/arsonist` directory. Its mode-0600 `config.json` holds the
> boot's guest configuration. Entry `i` under `/arsonist/files` supplies
> the host content for guest destination `i` in that configuration.

> [spec:ars:syn:runtime.boot.newc]
> Archive entries use the `070701` newc header and a NUL-terminated name.
> Each file body starts on a four-byte boundary and zero padding aligns the
> next header to four bytes. Entries have UID and GID zero. An empty
> `TRAILER!!!` entry ends the archive.

> [spec:ars:req:runtime.boot.host-files]
> When copying a host directory into the archive, the writer MUST visit its
> children in filename order, preserve file and directory permission bits,
> and store each symbolic link's target as link data. An unsupported file
> type is skipped with a warning. A non-UTF-8 child name fails the copy.

> [spec:ars:req:runtime.boot.firecracker-release]
> The kernel's base Firecracker configuration and the host installer MUST
> use the same Firecracker release version. On download, the installer MUST
> check the pinned SHA-256 of the x86_64 archive before installing the
> `firecracker` and `jailer` executables.

> [spec:ars:def:runtime.boot.machine]
> A slot's Firecracker machine uses the pool's vCPU and MiB memory settings,
> disabled SMT, an entropy device and one `eth0` on the slot's TAP with the
> slot's MAC. Its disks are a read-only image, writable scratch with
> `Unsafe` caching, and writable cache with `Writeback` caching. Guest init
> selects the root filesystem, so every drive has `is_root_device` set to false.

> [spec:ars:req:runtime.boot.discard]
> With the Sync I/O engine, Arsonist MUST enable discard on both writable
> Firecracker drives and request discard when mounting their ext4 filesystems.
> With Async, it MUST omit both the drive option and the mount option.

> [spec:ars:syn:runtime.boot.kernel-command-line]
> The Firecracker command line starts with `console=ttyS0 reboot=k panic=1 pci=off`.
> It configures the i8042 keyboard with `i8042.noaux i8042.nomux i8042.dumbkbd`
> and allows ACPI discovery for Ctrl-Alt-Del. The static network argument is
> `ip=<guest>::<gateway>:<mask>:<hostname>:eth0:off:<dns0>:<dns1>`.
> Missing DNS entries are empty fields. Configured extra kernel arguments come last.

## Guest init

> [spec:ars:req:runtime.guest.drive-discovery]
> Init MUST identify the image by its EROFS superblock and the two writable
> drives by the ext4 labels `arsonist-scratch` and `arsonist-cache`. It
> scans virtio block devices irrespective of their attachment order and
> fails startup if any required drive is still missing after ten seconds.

> [spec:ars:req:runtime.guest.root]
> Init MUST mount the image read-only beneath an overlay whose upper and
> work directories live on scratch. It MUST move the device, proc and sysfs
> mounts into the new root, place `/run` on tmpfs, and make the switched
> root recursively shared. The running guest has cgroup v2, devpts and a
> tmpfs at `/dev/shm`.

> [spec:ars:sem:runtime.guest.bindings]
> Each configured cache path is a bind mount from the corresponding relative
> path on the slot's cache disk. Init copies the numbered host files and
> directories from the initramfs into `/run/arsonist/files` and bind-mounts
> each at its configured destination after mounting the cache paths.

> [spec:ars:def:runtime.guest.identity]
> The guest uses the configured hostname for the kernel hostname,
> `/etc/hostname`, and the `127.0.1.1` hosts entry. Its resolver file
> lists one nameserver per configured DNS address in order.
> The mode-0644 `/run/arsonist/vm.json` records the slot, host, pinned
> image and kernel references, and Arsonist version.

> [spec:ars:req:runtime.guest]
> Unless it observes a stop request during Docker startup, init MUST start
> the configured agent with its complete argument list,
> working directory `/`, and an environment built from the default PATH,
> HOME and HOSTNAME followed by the ordered boot settings. If `dockerd`
> is on PATH, init MUST first wait up to 60 seconds for its Unix socket
> and fail startup if the daemon exits during that wait or fails to become ready.
> A stop observed while waiting for Docker MUST wind down without launching
> the agent.

> [spec:ars:req:runtime.guest.docker-storage]
> Before init starts the image's `dockerd`, it MUST bind a directory of the
> scratch disk's own filesystem at `/var/lib/docker` if that directory is
> empty or missing and on the root overlay, where Docker cannot use its
> overlay2 driver. A cache path, a volume or a host file configured there
> MUST stay in place, and so MUST anything the image ships in it. If the
> directory cannot be bound, init MUST warn and start `dockerd` all the same.

> [spec:ars:req:runtime.guest.oci-config]
> When the boot carries an OCI `working_dir`, init MUST run the guest command
> in that directory instead of `/`. When the boot carries an OCI `user`, init
> MUST resolve numeric or named `user[:group]` against the switched root's
> `/etc/passwd` and `/etc/group`, set the process's primary GID, supplementary
> groups and UID before exec, and default `HOME` to that user's home directory
> unless overridden by explicit environment entries. When no host or prepare
> command is configured, the slot MUST fall back to the image's OCI
> `entrypoint` followed by `cmd`, and fail preparation if that is still empty.

> [spec:ars:req:runtime.guest.drain]
> Init MUST route Ctrl-Alt-Del to itself as SIGINT. While the agent runs,
> the first SIGINT or SIGTERM MUST deliver one SIGTERM to the agent.
> Further drain requests MUST allow the same job to finish. Child processes
> launched by init MUST start with an empty signal mask.

> [spec:ars:sem:runtime.guest.reset]
> Init reaps exited children, including orphans. When the agent exits,
> init asks a running Docker daemon to stop, sends TERM and then KILL to
> remaining processes, syncs and attempts to remount the cache read-only.
> It resets the VM. A reported startup or job error or a caught panic
> delays the reset by 60 seconds.

> [spec:ars:req:runtime.guest.ssh-agent]
> When host-backed SSH signing is enabled, the guest MUST expose
> `/run/arsonist/ssh-agent.sock` and forward each connection in both
> directions to host vsock port 1022. The Firecracker guest CID is 3 and
> the host listens at `v.sock_1022` inside the slot jail. With signing
> disabled, the VM configuration MUST omit the vsock device.
> This feature MUST keep its AppRole secret ID and OpenBao client token on
> the host; its guest configuration supplies only access to the signing
> socket. Independently configured guest environment entries and shared
> files remain explicit operator inputs.

## Slot supervision

> [spec:ars:sem:runtime.slots.hostname+1]
> The guest and runner share a name derived from the first host
> DNS label and the slot name, joined by a hyphen. Arsonist lowercases the
> host label, replaces characters outside ASCII letters, digits and hyphens
> with hyphens, and shortens the host portion to leave room for the slot in
> a 63-byte label. It trims trailing hyphens from the resulting host portion.

> [spec:ars:req:runtime.slots+1]
> Before preparing each boot, the slot MUST read every configured `env_files`
> entry fresh from the host, trim surrounding whitespace and fail preparation
> if any file is unreadable or empty. It MUST assemble the guest environment
> in order: image entries, `ARSONIST_HOST`, `ARSONIST_SLOT`, `ARSONIST_POOL`
> and `ARSONIST_HOSTNAME`, `[runner].env`, pool `env`, `[runner].env_files`,
> pool `env_files`, optional `prepare` hook `env`, and `SSH_AUTH_SOCK` when
> enabled. The guest command MUST resolve in order from the `prepare` hook,
> pool `command`, `[runner].command`, or the image's OCI `entrypoint`/`cmd`,
> and fail preparation if empty. The guest receives the selected image and
> kernel references.

> [spec:ars:req:runtime.slots.prepare]
> When a pool or `[runner]` configures a nonempty `prepare` command (and the
> pool does not clear it with `prepare = []`), the slot MUST execute that
> command on the host during boot preparation with a 60-second timeout,
> passing one JSON object (`slot`, `pool`, `host`, `hostname`, `image`) on
> stdin and reading one JSON object (`command`, `env`, rejecting unknown
> fields) from stdout. A nonzero exit, timeout, or malformed JSON MUST fail
> boot preparation without launching a VM.

> [spec:ars:req:runtime.slots.jail]
> A boot MUST hard-link the selected kernel, read-only image and slot cache
> into the jail and create a fresh scratch disk. The jailer MUST run
> Firecracker with the slot's UID and matching GID. The host copy of the
> initramfs MUST have mode 0400 and belong to that UID. When present, the
> host signing socket MUST belong to the same UID and have mode 0600.

> [spec:ars:sem:runtime.slots.cache]
> Each slot has a persistent ext4 cache. Preparation recreates it if missing,
> resized, or recorded against a different pinned image when image-change
> reset is enabled. Otherwise it runs a preen check, accepts exit codes
> 0, 1 and 2, and recreates the cache for 4 or 8. After a successful check
> it recreates the cache when the used block fraction reaches or exceeds
> the configured threshold. Manual reset unlinks the stored disk and also
> succeeds when the disk is already absent.

> [spec:ars:sem:runtime.slots.reload]
> Before selecting a slot for its next boot, the supervisor checks for a
> replacement executable and exits if the on-disk device or inode changed.
> It reloads configuration, keeping the last successfully read configuration
> on a reload error. A slot absent from the configuration waits 30 seconds
> before the next selection attempt.

> [spec:ars:req:runtime.slots.ready-artifacts]
> A slot MUST wait for both the current kernel and its pool's current image
> before preparing a boot. While either is missing, it polls the selected
> locations every 30 seconds. A stop request can interrupt the wait.

> [spec:ars:sem:runtime.slots.retry]
> A failed boot preparation or an unsuccessful Firecracker exit triggers a
> five-second initial retry delay. Consecutive failures double the delay up
> to 300 seconds. A successful child exit restores the five-second delay.
> On the normal supervision return path the slot drops its signing listener,
> attempts to remove the jail and takes down the TAP before the next boot.

> [spec:ars:req:runtime.slots.console-priority]
> Guest console output reaches the journal of the slot or sandbox daemon
> unit as data: a guest MUST NOT be able to choose the priority of what it
> prints, so that it cannot raise emergency messages that journald
> broadcasts to every terminal.

> [spec:ars:req:runtime.slots.stop]
> A stop request observed before launch MUST suppress the new VM. While the
> child runs, the first SIGTERM or SIGINT MUST request Ctrl-Alt-Del through
> the Firecracker API. The supervisor repeats the request on ten-second
> timeouts while draining. A second stop signal MUST request an immediate
> kill of the VM process.
