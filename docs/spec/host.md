# Linux host

## Pools and slots

> [spec:ars:req:host.config+1]
> A minimal pool configuration MUST inherit the host defaults, including
> `/var/lib/arsonist` for state, UID base 900000, and a 64 GiB scratch disk
> and 200 GiB cache disk per slot. An optional `[runner]` table supplies the
> default guest `command`, `env`, `env_files` and host `prepare` hook; every
> pool MUST resolve a nonempty `command` or a host `prepare` hook, unless
> the pool runs on Linux where the image's OCI `ENTRYPOINT`/`CMD` may supply
> the command at boot.

> [spec:ars:syn:host.config.pool-table+3]
> A host configuration contains at least one TOML table named `[pools.<name>]`,
> unless it has a `[stacks]` or `[sandbox]` table. Each name consists of one or more groups of
> lowercase ASCII letters or digits, joined by single hyphens, with a maximum
> length of 32 bytes. Each pool supplies `image`, `count` and `memory`, and may
> override `[runner]` with `command`, `env`, `env_files` and `prepare`. Unknown
> pool fields are errors.

> [spec:ars:def:host.config.slot-identity]
> A slot has a name of the form `<pool>-<n>`, where `n` runs from one through
> the pool's count. Its index starts at zero and increases across all pools in
> configuration order. Its host UID is `uid_base + index`. A pool with count
> zero contributes no slots.

> [spec:ars:req:host.config.uid-accounts]
> No VM process may run as root: UID 0 MUST NOT be the UID of a slot, sandbox
> run or stack unit, on any backend. On Linux, loading the configuration MUST
> also fail when such a UID names an account in the host's user database.

> [spec:ars:req:host.config.capacity]
> Loading the configuration MUST fail if the subnet has fewer /30 blocks than
> configured slots or if the last slot's UID would exceed the unsigned 32-bit range.

> [spec:ars:req:host.config.vm-size]
> A Linux pool MUST have at least 128 MiB of memory. Its vCPU count MUST be one
> or an even number from two through 32. An omitted count uses the host's
> available parallelism, capped at 32 and rounded down to an even count above
> one. A host reporting one available CPU yields one vCPU.

> [spec:ars:syn:host.config.guest-path]
> Cache paths and the guest destinations of shared files begin with a slash.
> The literal path `/` and paths containing a component equal to `.` or `..`
> are invalid.

> [spec:ars:def:host.config.ssh-agent]
> The optional `[ssh_agent]` table selects one OpenBao address and transit
> key for guests. Its default mounts are `approle` for login and `transit`
> for signing. The default AppRole file is `/etc/arsonist/openbao-approle.json`.
> Omitting the table disables the guest SSH agent.

## Slot networking

> [spec:ars:req:host.network]
> Setting up a slot link MUST replace an existing tap of the same name,
> assign ownership of the new tap to the slot UID, assign the host's /30
> address to it and bring the link up. Removing an absent tap is a no-op.

> [spec:ars:def:host.network.slot-link]
> A slot link occupies the /30 block at the slot's zero-based index in an
> aligned IPv4 subnet with prefix length 8 through 30. Within each block the
> host uses the first usable address and the guest uses the second. The host
> tap is `arsonist<index>`. The guest MAC starts with octets `06:00` and ends
> with the four guest IPv4 octets in network order.

> [spec:ars:req:host.network.forwarding]
> The host's IPv4 forwarding rules MUST restrict traffic from a slot tap to
> the selected uplink and masquerade the configured subnet on that uplink.
> Forwarded traffic toward a tap MUST come from that uplink and belong to an
> established or related connection. The host input chain MUST drop traffic
> from a tap unless it belongs to an established or related connection.

> [spec:ars:req:host.network.source-check]
> The forwarding rules MUST drop traffic from a slot or sandbox run's tap
> whose IPv4 source is not the guest address of that tap's block, so that a
> guest cannot send packets out of the uplink under another source.

> [spec:ars:req:host.network.destination-isolation]
> Traffic entering from a slot or sandbox run's tap MUST NOT reach any host
> address over IPv4 or IPv6, including automatically configured link-local
> addresses. Loopback, link-local, multicast, broadcast and the configured
> guest subnet MUST remain unreachable. `egress` mode MUST forward only public
> unicast IPv4 destinations through the selected uplink and MUST deny private
> or directly connected uplink networks. `allowlist` mode MAY additionally
> reach an explicitly allowed private destination, but MUST retain the host and
> special-address denials. IPv6 MUST either be disabled on both ends of a tap
> or filtered to the same isolation boundary.

> [spec:ars:req:host.network.stack-taps+1]
> As the one exception to the restrictions on slot traffic, the slot rules
> MUST NOT drop a connection from a slot or sandbox run's tap whose
> destination the stack table translated to a stack unit's `arsvc` tap, nor
> that connection's replies. They MUST drop every other packet between a
> slot or sandbox run's tap and an `arsvc` tap, so that no slot reaches a
> unit's guest address directly, even while the stack table is absent.

> [spec:ars:sem:host.network.uplink]
> An explicit `network.uplink` selects the named interface. Otherwise the host
> takes the device from the first default IPv4 route that supplies one.
> Network setup fails when neither source supplies an uplink.

> [spec:ars:req:host.network.rule-lifecycle]
> Network setup MUST enable IPv4 forwarding and replace the `ip arsonist` nftables
> table. When Docker's `DOCKER-USER` chain exists, setup MUST insert missing
> allowances for traffic from slot taps and established or related traffic to
> them. Teardown MUST remove the table and all matching allowances from that chain.

> [spec:ars:sem:host.network.host-resolvers]
> Host resolver discovery tries `/run/systemd/resolve/resolv.conf` before
> `/etc/resolv.conf`. It returns the first two eligible IPv4 nameservers, or
> the sole eligible one, from the first file that supplies any. It skips
> loopback, link-local and shared address space (`100.64.0.0/10`). Discovery
> fails when neither file supplies a usable address.

## Setup and systemd services

> [spec:ars:req:host.operations]
> `arsonist status` MUST report the current kernel and the image for each pool,
> identifying artifacts that still need conversion. For every configured slot,
> it MUST report the systemd state and cache usage, indicating an absent or
> unreadable cache disk when usage is unavailable.

> [spec:ars:req:host.operations.setup]
> `arsonist setup` MUST check for an x86_64 Linux host and `/dev/kvm` before
> installing host dependencies. On successful setup it MUST preserve an existing
> config file and write the bundled example when the file is absent.

> [spec:ars:def:host.operations.slot-unit]
> Each Linux slot runs as a systemd instance of `arsonist@.service`. Its start
> command runs the installed executable with the host's config and `slot run %i`.
> The template requires the network service and starts after it. It uses
> `Restart=always`, a ten-second restart delay, `KillMode=mixed` and an unlimited
> stop timeout so a job can finish during shutdown.

> [spec:ars:sem:host.operations.image-timer]
> The systemd timer schedules its first image check one minute after boot and
> subsequent checks five minutes after the image service becomes inactive.
> The oneshot service runs `arsonist images update` with the host's config.

> [spec:ars:req:host.operations.reconcile]
> `arsonist install` MUST reload the generated units, enable and start host
> networking and the image timer, and queue an image update. It MUST request
> an asynchronous disable and stop for each previously enabled slot removed
> from the config, and an asynchronous start when enabling each configured slot.

> [spec:ars:req:host.operations.registry-login]
> Registry login MUST read the password from standard input, strip trailing
> carriage returns and newlines, and reject an empty result. It MUST merge the
> credential with the recognized registry credentials and serialize an
> `auths`-only Docker-format file. It MUST write a sibling temporary file
> with creation mode `0600` and rename it over the destination. Unsupported
> fields from an existing Docker configuration are not retained.

> [spec:ars:req:host.operations.auth-file]
> Registry login and image export MUST use the `images.auth_file` of the
> configuration they are given. They MAY use the default credentials file
> only when the configuration path is the default and no file exists
> there; any other configuration that does not load MUST be an error.
