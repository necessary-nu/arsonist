# Crabapple design and implementation order

Crabapple is a small Apple VM executor used by Arsonist for disposable macOS
CI guests. It uses Virtualization.framework on Apple silicon. It does not
attempt Firecracker API compatibility or reproduce Linux's guest boot path.
The [requirements](../spec/crabapple.md) describe the observable contract.
The executor and confinement probe use Rust with `objc2` bindings to Apple's
Objective-C framework APIs. Signing and an application bundle are required;
a separate language runtime or bridge is not.

## Responsibilities

| Concern | Arsonist | Crabapple |
| --- | --- | --- |
| Images | Provision, validate, publish and pin generations; create per-boot resources | Open the supplied boot resources |
| Compatibility | Supported host/guest policy and image selection | Framework validation of the concrete VM configuration |
| Job lifecycle | Slot ownership, retries, readiness, drain, cleanup and recovery; Buildkite dispatches jobs | One VM's start, stop, state and terminal result |
| Networking | Address allocation, egress policy and isolation enforcement | Attach the supplied endpoint |
| Credentials | Guest bootstrap grants and the OpenBao signing broker | Carry only the explicitly assigned guest channel |
| Host containment | Prepare identities, grants, launch and supervision | Operate under the established policy |
| macOS guest | Provision and configure its bootstrap component | Expose the VM devices required by that component |

```mermaid
flowchart LR
    A[Arsonist slot supervisor] --> I[Prepared macOS boot resources]
    A --> N[Arsonist network enforcement]
    A --> B[Host credential broker]
    A --> C[Confined Crabapple process]
    I --> C
    N --> C
    C --> V[Virtualization.framework macOS VM]
    V --> G[macOS guest bootstrap and one CI job]
```

The existing registry, generation publication, slot policy and signing code
are reuse candidates. Linux-specific operations move behind platform
interfaces: image conversion, network setup, service management, VM launch,
guest bootstrap and cache filesystem handling. Preserve Firecracker's
observable behavior as those seams are introduced. A new macOS guest
bootstrap is needed; Linux PID 1 and initramfs are not portable mechanisms.

## macOS image distribution

The image updater selects `darwin/arm64` for Crabapple pools and retains
`linux/amd64` for Firecracker. It uses the existing OCI registry authentication,
manifest and blob digest checks, and layer precedence rules. Platform fields
follow the [OCI image configuration](https://github.com/opencontainers/image-spec/blob/main/config.md).

A macOS image's flattened layers contain three regular files:

- `/disk.img`: the provisioned, bootable raw macOS disk, including the managed
  guest bootstrap and Buildkite agent.
- `/nvram.bin`: the matching auxiliary-storage template.
- `/macos.json`: an object with `format_version: 1`, `hardware_model` containing
  the base64 serialized framework hardware model, and `minimum_host_version`
  containing `major.minor[.patch]`. Unknown fields are rejected. Machine
  identifiers and reusable bootstrap authority do not belong in this bundle.

Use ordinary tar files, optionally compressed with gzip or zstd. GNU sparse
tar entries are unsupported by the shared layer reader; disk extraction
creates sparse output for zero-filled regions of ordinary file entries.
Image config `Env` entries become the image's guest environment defaults.

Publication stages the complete bundle, checks the metadata and host/model
compatibility, writes the pinned registry reference to `image.json`, and makes
the disk, auxiliary storage and manifest read-only before atomically switching
`current`. Failed validation leaves the previous generation selected. The
macOS updater does not fetch a Linux kernel or run filesystem conversion.
Guest bootstrap readiness still has to succeed before the slot can run CI;
publication is not evidence that a guest has completed its bootstrap.

`arsonist images export IMAGE --platform darwin/arm64` exports the flattened
bundle for inspection. Export retains `linux/amd64` as its default.

## Guest bootstrap validation

`arsonist macos-guest --state-dir PATH` runs as an unprivileged user inside
the guest. It discovers its address and DHCP router on `en0` by default;
`--interface` selects another interface, and `--address` and `--gateway`
supply explicit IPv4 addresses. The guest listens on its assigned address,
accepts Arsonist's connection from the private gateway, and closes the listener.
Arsonist initiates the TCP connection over that boot's private NIC and retries
only until a connection is established. It never reconnects a lost session.
This direction avoids macOS local-network approval for an outgoing guest
connection: [Apple's networking rules](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy#Local-network-operations)
permit listening for and accepting TCP connections without that approval.
The private NIC endpoint binding remains the authentication boundary; an IP
address or boot ID alone does not authenticate an arbitrary peer. The
bootstrap consumes its private state directory before accepting credentials
and refuses a second launch from that directory. Publish images before this
state has been consumed. The Buildkite startup hook requires the registered
agent IDs available in Buildkite 3.130 and later. Completion reports the agent's
exit status; Buildkite owns the job result.

In Buildkite 3.130, `--reflect-exit-status` propagates the job status when
`--acquire-job` is used. A polling agent can exit successfully after reporting
a failed job to Buildkite; Arsonist's completion event does not replace that
job result.

The opt-in native real-agent test runs the bootstrap CLI against a local
Buildkite API fixture. It checks registration, readiness, configured files and
environment, successful and failed jobs, refusal of a second dispatched job,
drain while idle and while running, acquisition-mode exit status, disconnect,
and refusal to restart a consumed boot. Run it as the current unprivileged user:

```sh
CRABAPPLE_TEST_BUILDKITE_AGENT=/absolute/path/to/buildkite-agent \
  cargo test --locked --offline --features macos-vm-tests \
  --test apple_guest real_agent_runs_one_job_and_drains -- --nocapture
```

This test passed with the official ARM64 Buildkite 3.130.0 binary on macOS
27.2. It exercises the real agent and job subprocess on the current host;
the service is a fixture. A Buildkite-dispatched job inside a fresh macOS VM
and real CI pool acceptance remain separate requirements.

Configured `files` use Arsonist's existing CPIO tree writer. The host reads
their contents only after the private guest endpoint completes boot binding,
then streams the pinned archive in bounded chunks. The guest validates the
complete archive in private staging before replacing the configured targets
and starting the agent. Regular files, directories, executable permissions and
symlinks are preserved; relative symlink targets resolve at the configured
destination. Extraction never follows an archive symlink. Invalid paths,
overlapping destinations, set-ID permissions and unsupported objects fail
bootstrap. Targets must be writable by the guest user and on the bootstrap
state filesystem, and cannot replace the bootstrap executable or its state.
Interrupted delivery leaves the boot consumed and does not launch an agent.

When `ssh_agent` is configured, the guest creates a mode-`0600` Unix socket
inside its private bootstrap state and supplies it as `SSH_AUTH_SOCK` to the
agent. SSH requests travel over the same boot-bound control connection after
cache admission and input delivery. Arsonist dispatches them through the
existing OpenBao broker; the job configuration carries only an enable flag.
OpenBao credentials and the host broker's configuration stay on the host.
The executor receives no additional listener or signing authority.

Each boot admits at most 16 signing connections, with monotonically assigned
connection IDs, one outstanding request per connection, a 32-KiB SSH message
limit and a 30-second request deadline. Closing a connection revokes its
established broker socket. Completion, protocol or runtime failure, VM stop,
disposal and observed ownership loss revoke every grant and discard queued
control replies. Graceful drain retains signing while the job finishes.
The supervisor checks the ownership record's identity, permissions and exact
boot binding before servicing the guest; a removed, replaced or modified
record cannot authorize further polling. An OpenBao request already executing
may finish after revocation, but its result cannot reach a revoked channel.

Native tests cover signature verification, concurrent channels, framing limits,
stale connection IDs, revocation and ownership-record changes. The opt-in
`apple_signing` VM test runs macOS `ssh-add` and `ssh-keygen` against the real
guest socket and host session using an in-memory host key store.

The signing VM test passed with a macOS 26.3 guest on macOS 27.2, running at
UID 501. It verified the signature inside the guest, rejected polling after
completion, stopped and reaped the executor, removed the private boot, and
checked that the source disk and NVRAM fingerprints were unchanged.

The recovery test uses a disposable, loopback-only OpenBao server and the
production `AppleRuntime`, including its AppRole configuration. A Rust guest
probe opens one SSH connection and repeatedly signs and verifies messages on
it. Successive VMs exercise forced stop, ownership loss, graceful drain, and normal
completion after replacement. Changing the ownership record revokes the live
session; restoring its exact bytes cannot revive it. The OpenBao audit log
confirms that revoked sessions stop requesting signatures. Between boots the
test rotates the key, verifies new boot identities, rejects competing slot
ownership, checks disposal, and confirms that the image template is unchanged.
This passed at UID/eUID 501 with OpenBao 2.7.2 and macOS 26.3 guests on macOS
27.2. The executor confinement counterexample and dedicated-account/system
service acceptance remain unresolved.

```sh
cargo build --locked --offline --example macos_signing_probe
CRABAPPLE_TEST_OPENBAO=/absolute/path/to/bao \
CRABAPPLE_TEST_SIGNING_PROBE="$PWD/target/debug/examples/macos_signing_probe" \
CRABAPPLE_EXECUTABLE=/absolute/path/to/Crabapple.app/Contents/MacOS/crabapple \
CRABAPPLE_TEST_GUEST_IMAGE=/absolute/path/to/provisioned-guest-fixture \
CRABAPPLE_TEST_GUEST_HOME=/Users/admin \
  cargo test --locked --offline --features macos-vm-tests --test apple_signing \
  live_grants_end_before_a_replacement_boot -- --nocapture
```

Terminal lifecycle paths drop the assigned network endpoint and its native
egress sockets together with the signing grants, before waiting for VM
termination. Graceful drain keeps these channels available until the agent
completes. The separate executor control connection remains available to
request and observe shutdown. A failed launch or polling error also revokes
the boot's communication grants.

Cleanup retains the executor handle when its exit wait times out, allowing a
later disposal attempt to reap the same child. Successful private-directory
removal is remembered so retrying it does not fail merely because the path is
gone; a moved directory or replacement at that path is still rejected.
Ownership release separately tracks unlinking and directory synchronization,
so retrying a failed synchronization cannot unlink a replacement owner's record.
Slot ownership also holds a nonblocking file lock. A restarted supervisor
cannot reconcile a live owner, and it never treats a missing PID as proof of
VM termination. After observing the stopped VM and successfully reaping its
executor, disposal persists a cleanup record before returning the cache or
removing private boot state. Pre-launch disposal can create the same record
without an executor having been started.

The record binds the boot directory, its parent, cache generation, disk and
lease to their filesystem identities, including creation times. Reconciliation
resumes cache return before preparing another generation, checks ownership and
permissions again, and persists removal intent before deleting private state.
It handles interruption before or after cache rename, lease unlink and private
directory removal. Conflicting or replaced resources remain untouched and the
slot stays unavailable. Existing records without termination evidence,
malformed records and identity changes remain quarantined.

The `apple_recovery` VM test interrupts disposal with a conflicting cache file,
kills the supervising process after its termination checkpoint, and exercises
reconciliation from a replacement supervisor. The guest writes retained cache
state in the first boot and reads it from a fresh second boot. This does not
establish confinement of Apple's helpers or cleanup of sandbox-container
residue; those requirements remain open.

The same suite also kills a supervisor while its guest agent is ready and
kills an executor before the supervisor can observe a stopped VM. Both cases
must preserve the original ownership record, private boot and cache lease;
repeated replacement attempts fail with unproven termination. These tests
intentionally retain their quarantine directories, printed in the test log.
Executor or supervisor process disappearance does not authorize their removal.

The executor can attach an explicitly requested `cache.img` alongside the boot
disk. Both images must be private, nonempty regular files under the prepared
boot directory, with no symlinks or hard links. Arsonist's cache creator builds
a new raw APFS image, mounts only that newly created filesystem to seed a
sticky, guest-writable `data` directory, records its volume UUID and detaches
it before handoff. Guest UIDs are independent of host slot UIDs. The containing
image remains mode `0600` in a private host directory; access inside a cache
is shared trust between the jobs that retain it. Used cache filesystems are
never mounted by this creation path.

After boot binding, the host requests cache inspection before reading the CI
token or configured file sources. The guest checks the assigned volume UUID,
APFS type, writability and separation from its private root, then reports its
filesystem capacity and used bytes. Arsonist validates the report's identity
and bounds and applies the same fullness threshold as Linux. An unusable or
overfull cache requests replacement without job configuration or agent startup.
Malformed, replayed and wrong-boot reports cannot request replacement. This
checks mounted-volume availability and usage; it does not perform an exhaustive
filesystem verification or repair. The guest report grants no host resource
authority.

After admission, the guest maps configured cache paths into that volume's
`data` tree. Existing image contents at those paths move to private bootstrap
storage; symlinks expose only the configured cache directories. Path traversal,
symlink redirection, overlapping destinations and replacement of bootstrap
state or its executable fail before agent startup. Cache and configured-file
destinations cannot overlap. Cache data is flushed before completion.

Arsonist's cache lease records the boot and image inode durably before moving
the disk into that boot's directory. It permits one owner and retains the
record if handoff fails or its owner disappears. Reclaim requires confirmed VM
termination and revoked executor/helper disk access, checks the pinned image
and directories, and moves the image back without replacing an existing file.
Only then does it remove the lease record. A conflicting destination can be
resolved and reclaim retried; changed identities remain quarantined. Handoff
requires the store and boot directory to reside on the same filesystem.

Configured pool caches use a supervisor-owned store under
`state_dir/macos-cache/<slot>`. The supervisor prepares or reuses its APFS
generation, supplies its UUID for guest admission, leases the disk to the boot,
and reclaims it before disposing private boot state. Image and size changes
use the shared cache policy. Guest admission failures create a durable reset
request before stopping the VM. `arsonist slot reset-cache <slot>` also records
a request, including while a job is active; replacement happens at the next
safe preparation.

Each reset request has a unique file, so a request arriving during preparation
remains pending for the following boot. Publication records the old and new
directory identities before replacing the current generation. A restart can
finish a journaled swap and cleanup, including interrupted request consumption.
The store refuses unresolved leases, changed resources and unfinished creation
without a publication journal. Those cases require reconciliation; they do not
authorize destroying an uncertain boot or an attached image. Store locks and
lease records have separate lifetimes: a process exit releases the lock but
retains the unresolved lease.

The opt-in fixture creates a
512 MiB cache, writes through a configured cache path in one guest and reads
the retained value through the same path in another fresh guest. This requires
the host's `diskutil image` command and checks cache identity by volume UUID.

The opt-in `apple_bootstrap` test requires a separate disposable fixture image.
Clone the disk and NVRAM of an idle prepared image, retaining its `config.json`.
Mount only that clone's Data volume with ownership enabled. The existing guest
account must share the invoking user's UID and already have automatic login;
the fixture does not create accounts or install a system service. Prepare its
user LaunchAgent and synthetic agent with:

```sh
cargo build --locked
cargo run --locked --example macos_guest_fixture -- \
  "$PWD/target/debug/arsonist" /absolute/clone-data-mount /Users/admin
```

Detach the image before running:

```sh
CRABAPPLE_EXECUTABLE=/path/to/Crabapple.app/Contents/MacOS/crabapple \
CRABAPPLE_TEST_GUEST_IMAGE=/path/to/detached-fixture-image \
CRABAPPLE_TEST_GUEST_HOME=/Users/admin \
cargo test --locked --features macos-vm-tests --test apple_bootstrap -- --nocapture
```

The test delivers a configured file tree and checks its contents, executable
permission and symlink inside the guest before reporting readiness. It requires
readiness and completion over the actual guest network, drains each fixture
agent twice to check idempotence, and checks source
image preservation. A private root marker must be absent in each fresh guest,
while the second guest must read the first guest's cache marker through its
configured path on the separate cache filesystem. Failed guest assertions
retain the stopped private disk for diagnosis. Two further fresh guests exercise
a low fullness threshold and a missing assigned volume. Both must request a
reset before credentials are read; their token-file paths deliberately do not
exist. The test stops and reaps all four VMs and returns each cache lease before
disposal. It also exercises five boots through the actual slot runtime: a
successful job, fullness rejection and automatic replacement, then a manual
reset during an active boot and replacement at the following boot. These controlled
agents complete after readiness, verify cache write/read through the configured
path, and check lease return and slot ownership release. This fixture is not the real Buildkite
agent or proof of a working CI job.

The verified bootstrap matrix currently contains macOS 27.2 (26B123) hosting
macOS 26.3 (25D125). Additional guest versions require the real-guest transport
test; image metadata and framework configuration validation alone do not
establish bootstrap support. A guest with a fresh machine identity passes
readiness, drain, completion and disposal as UID 501. The
fixture must be written with filesystem ownership enabled; its preparer rejects
ownership-disabled mounts and the host Data volume. Guest-initiated TCP was
blocked by macOS local-network privacy, which is why the host now initiates
the connection. Configured file delivery also passes with a 100 KB payload,
an executable and a relative symlink. The first transfer exposed a full Unix
datagram receive buffer; the host now retains queued frames and retries when
the peer can receive them. A native regression verifies ordered delivery after
congestion and still rejects a disconnected peer. Two successive fresh guests
also pass cache write/read, cache UUID binding, private-root marker absence,
readiness, drain and disposal. A blank cache initially failed because macOS
mounted its root-owned filesystem with ownership enabled; seeding the writable
data directory fixed this without changing the guest's UID. Real Buildkite
execution, complete cache policy and system-service behavior remain unverified
by this controlled-agent fixture.

## Egress socket boundary

The macOS uplink connector uses the existing `network.uplink` and
`network.subnet` configuration. An unset uplink selects the default IPv4
route's interface once. Each connection checks that the same interface still
exists and has an active IPv4 address, and reads all host IPv4 addresses before
admitting the destination. Host addresses, interface broadcasts, the complete
guest subnet, loopback, link-local, multicast and reserved address ranges are
denied. Private unicast destinations remain eligible through the chosen uplink.

The connector creates only TCP and UDP IPv4 sockets. It sets and reads back
`IP_BOUND_IF` before connecting, with no unbound fallback. Apple's
[IPv4 socket implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_output.c)
defines this option as restricting outgoing traffic to the selected interface.
Descriptors are nonblocking and close on exec. The forwarding loop checks TCP
connection completion before transferring data. UDP uses a connected socket, so
responses must come from the flow's destination.

The slot runtime connects its private NIC to this TCP forwarding path before
starting the VM. New flows require a valid SYN from the assigned guest IP and
MAC, valid IP and TCP checksums, and an admitted destination. IPv4 options,
fragments, spoofed addresses and IPv6 are rejected. The forwarder permits up
to 128 TCP flows per boot, with 64 KiB buffers in each direction and 30-second
connection and guest-handshake deadlines. It preserves backpressure and both
directions of TCP half-close, and retains closing tuples until the network
stack finishes them. ARP replies are limited to the private gateway; accepting
proxied IP destinations must not make the stack claim the guest's own address.

Native tests exercise bound TCP and UDP sockets on loopback without privilege,
including rejection of datagrams from another peer and invalid interface
bindings. A simulated guest exchanges 250 KB requests and 200 KB responses
with native TCP peers, closing either direction first; further cases check
concurrent streams, limits, timeout cleanup, malformed packets and gateway-only
ARP replies.

UDP forwarding retains at most 128 connected flows, expires idle flows after
60 seconds, and evicts the least recently used flow when a new one needs space.
This keeps macOS startup traffic from starving later DNS requests. Replies
are accepted only from each flow's destination. Host
interface addresses are refreshed during polling; destinations that become
forbidden lose their UDP flow and pending reply. The outgoing frame queue is
bounded, with at most one additional reply waiting for space. Replies up to
65,507 bytes are emitted in IPv4 fragments that fit the private NIC's MTU.
Guest-originated fragments and IPv4 options remain unsupported and are denied.
Native tests cover complete datagrams, empty replies, unrelated peers, maximum
size replies, congestion, limits, expiry and policy revocation.

DHCP advertises one to three resolvers from `network.dns`. When it is empty,
Arsonist reads DHCP resolvers from the selected uplink; if DHCP supplies none,
it uses the existing host resolver discovery. Resolver addresses must pass the
same egress policy as other destinations. No host resolver proxy or alternate
uplink is introduced. Duplicate resolvers are removed; invalid or excessive
resolver configuration fails before boot.

The opt-in `apple_network` test uses the same detached guest fixture as
`apple_bootstrap`. It performs a DNS lookup and HTTPS request to
`one.one.one.one` inside one fresh guest. A host listener is first checked
locally, then must receive no connection from that guest. Agent readiness is
reported only after those checks pass. Use the same `CRABAPPLE_*` fixture
variables and select `--test apple_network`. These tests do not establish the
executor's framework-helper confinement.

## Host commands and upgrades

On Apple silicon macOS, `arsonist setup` writes the native example from
`config.macos.example.toml`, keeping an existing configuration intact. The
operator supplies the signed Crabapple bundle, provisioned images, and existing
slot accounts. Setup does not build the executor or create those accounts.

`arsonist install --print` renders the image-updater and slot service
definitions. `arsonist install` reconciles them; `arsonist status` reports
image compatibility, loaded services, and log paths. System-domain definitions
use `/Library/LaunchDaemons`; current-user definitions use the account's
`Library/LaunchAgents` and `user/<uid>` background domain. System-domain
startup and dedicated-slot-account behavior have not been tested.

Pool configuration reloads between boots, preserving active boot inputs and
the last valid configuration. Atomically replace the Arsonist binary at its
installed path to upgrade: the current supervisor finishes disposal, exits,
and launchd starts the replacement. Changing service arguments or grants
requires draining and unloading the existing service first. Removing a slot
and running `install` requests graceful drain and waits for ownership release
before unloading its service.

The `network up` and `network down` commands manage Linux host networking.
Apple networking belongs to each boot's private endpoint. Linux firewall,
TAP, and ext4-cache operations reject macOS hosts; the Apple egress and cache
adapters are prepared by the macOS slot runtime.

## Confinement feasibility

The first planned deliverable is a written, reproducible result showing
whether the installed headless executor can boot a real macOS VM under the
proposed restrictions. The unprivileged Rust probe now demonstrates headless
macOS boot and bidirectional guest traffic with App Sandbox and virtualization
as its only entitlements. Its [recorded findings](../../plan/decisions/macos-confinement.md)
describe container-local image paths, descriptor inheritance and persistent
writable state. Separate slot users, service supervision and complete
framework-helper containment remain unverified. There is no assertion here that this reproduces the Linux
Firecracker/jailer stack's chroot, namespaces, seccomp and cgroup controls.

The experiment must boot and communicate successfully, then attempt the
forbidden actions under the same signed executable identity and restrictions.
It must establish how disk URLs and auxiliary storage are granted without
interactive file pickers; merely receiving a descriptor does not prove that
all framework APIs can use it. Document permitted system resources, file
access, process access, network access and writable sandbox/container state.
Do not silently expand privileges to make the experiment pass.

Apple documents virtualization permission independently from App Sandbox;
the virtualization entitlement can be present without enabling App Sandbox.
App Sandbox restricts resources through its own policy and entitlements.
These are separate parts of the design. See Apple's
[virtualization entitlement guide](https://developer.apple.com/documentation/virtualization/adding-the-virtualization-entitlement-to-your-project)
and [App Sandbox documentation](https://developer.apple.com/documentation/security/app-sandbox).

Arsonist checks the executor's signature through Security.framework before
launch. The template requires the `nu.necessary.arsonist.crabapple` signing identifier,
hardened runtime, and exactly the two entitlements above, both boolean true.
Additional entitlements are rejected, including network and library-validation
exceptions. The configured bundle is supplied by the operator; ad hoc signing
is supported, so this check does not authenticate a distributor certificate.

Each prepared boot gets a separate signed application identity:
`nu.necessary.arsonist.crabapple.<boot-id>`. Arsonist reserves a new bundle
directory under `/private/tmp/arsonist-executor-<boot-id>`, copies the template's
executable and signing resources, and verifies the copy against the inspected
template's code hash before changing its identifier and signing it ad hoc.
The supervisor owns this bundle; the slot account gets read and execute access.
The original template is unchanged. Existing bundles or containers for the
chosen identity refuse preparation.

Arsonist initializes the new sandbox by running the signed executor's help
command under the slot identity, with the same environment clearing, credential
drop and descriptor filtering as a VM launch. It then prepares disks inside that
identity's private container. The VM launcher requires the exact boot-specific
signing identifier as well as the existing entitlement and running-code checks.

The termination checkpoint records the container, application-script directory
and private bundle by filesystem identity. Cleanup returns configured caches
first, records removal intent, then removes all three resources. It can resume
after partial removal but refuses replacements, changed owners or changed
parents. A preparation or initialization failure retains uncertain resources;
existing ownership quarantine prevents slot reuse. Older cleanup records retain
their existing boot-directory cleanup behavior and cannot authorize deletion of
the former shared container.

Before sending boot configuration, Arsonist verifies that the child's real,
effective and saved UID/GID match its slot account and nonzero primary group,
and checks its running code against the inspected code
directory hash. This uses Apple's [dynamic code validation](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:)),
so replacing the executable path between inspection and launch cannot substitute
a different code identity. Package the native Apple silicon Cargo binary; a
universal binary whose executed slice differs from the inspected slice is
rejected. The executor receives an empty environment and starts in its private
boot directory.

A privileged supervisor replaces the child's supplementary groups with the
slot's primary group before setting its GID and UID. Every credential syscall
must succeed; a failed group drop aborts launch. A current-user supervisor sets
its own account's UID/GID and retains its existing supplementary groups.
The privileged transition remains unverified because validation runs only as
the current unprivileged user.

Only standard input/output/error and the assigned control/network sockets may
cross the executor's initial `exec`. Crabapple owns the inherited sockets,
validates them, and closes the originals before initializing the VM framework.
Its retained socket copies have close-on-exec set, preventing accidental
inheritance through a later helper `exec`. The real-VM test checks this using
kernel descriptor information and an intentionally inheritable host-file
canary. It also checks that a synthetic environment secret is present in the
host supervisor and absent in the executor, both directly and through a
temporary current-user launchd service.

Arsonist checks filesystem ACLs through open descriptors for image generations,
private boot directories and files, and supervisor ownership state. These
resources must have no ACL entries: an ACL can grant access despite restrictive
Unix mode bits. The filesystem must report extended-security support, and its
[attribute query](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getattrlist.2.html)
must establish an absent or empty ACL. Failed or unsupported queries, nonempty
ACLs, and deferred ACL inheritance refuse preparation. Existing ACLs remain
available for the operator to inspect and correct.

These launch checks do not establish the remaining filesystem, helper-process
or cross-slot confinement properties. Those still require real access-denial
tests under the installed service's identity and grants. Dedicated-account and
system-domain behavior remains unverified by current-user tests.

A framework networking regression now exposes a concrete gap in this policy.
On macOS 27.2 (26B123), UID/eUID 501, the signed executor validated and started
a `VZNATNetworkDeviceAttachment` with exactly the two approved entitlements,
both directly and through the temporary user-domain service. Apple documents
that [NAT does not require the bridged-networking entitlement](https://developer.apple.com/documentation/virtualization/vznatnetworkdeviceattachment).
Direct socket denials therefore do not establish denial of framework-created
networking. The regression remains failing; the confinement requirements are
not satisfied and this backend is not ready for CI deployment.

Ordinary builds require a root Arsonist supervisor and separate unprivileged
slot accounts. The executor verifies the control socket's kernel peer UID
before reading its launch message. Image tooling and configuration inspection
remain available to ordinary users. The explicit `macos-vm-tests` host feature
and `vm-tests` executor feature allow current-user validation without the
production host-policy checks; these builds are not for CI deployment.

The host-side candidate persistently disables `system/com.apple.NetworkSharing`,
the service used by Apple's VM networking. This is a dedicated-host policy:
it affects other VM tools and Internet Sharing too. The explicit command
`arsonist network disable-apple-networking --print` describes it without making
changes. Without `--print`, the command requires root, records the current boot
UUID and macOS build in `/private/var/db/nu.necessary.arsonist/network-policy.json`,
then asks launchd to disable the service. It never requests administrator
authentication, disables SIP, unloads system services or restarts the machine.

The record and its directory must be root-owned, private and free of ACL
entries. Arsonist requires a different boot UUID, the same macOS build, an
explicit disabled-service entry and an unloaded service before preparing a
boot or spawning an executor. A disabled flag alone is insufficient: existing
services and VM network connections can survive it. Setup must be repeated
after a macOS update. A failed or interrupted setup cannot authorize a launch.

The executor also runs the diskless network check before constructing the job
VM. The assigned attachment must start successfully, and the NAT attachment
must be rejected at validation or fail to start in a terminal state. An
unexpected NAT success, timeout or failed positive control refuses the guest.
Both firmware VMs are stopped before continuing, and neither uses a job disk.
This replaces the unconditional compile-time refusal with host-state checks
and an attempted-operation check. There is no ordinary-build override.

The system-service change, reboot behavior and NAT denial on a configured
host remain explicitly unverified. Current-user tests cover policy records,
restart/build checks, launchd disable-versus-unload behavior using a disposable
user service, peer authentication, and rejection when NAT is available.
They do not establish the full helper boundary or complete confinement rules.

The network check uses diskless macOS firmware VMs, fresh auxiliary storage
and a file-handle attachment as its positive control. It stops each VM before
the next attempt and never attaches the operator's guest disk to NAT. A separate
socket pair keeps firmware traffic out of the real guest's DHCP assertions.
The observation establishes NAT configuration and startup, not external packet
delivery. The real macOS guest still boots using Arsonist's assigned endpoint.
Private boot state and the temporary service are disposed before the test
reports the confinement failure.

Two additional unprivileged experiments did not close the gap. A deny-only
profile applied before App Sandbox caused executable startup to trap; applying
one afterward with `sandbox_init` returned EPERM. A disposable executor signed
only for virtualization could start both diskless controls under a standalone
profile denying its `com.apple.NetworkSharing` Mach lookup. The installed VM
helper's own sandbox profile permits that lookup. A caller-only restriction
has not established a helper restriction. Resolving this boundary requires an
enforced mechanism and new attempted-operation evidence; changing the honest
executor's device allowlist alone cannot satisfy the compromised-executor rule.

## Apple-specific inputs

The hardware model, machine identifier and auxiliary storage are separate
parts of a Mac VM's platform state. The image pipeline must preserve a valid
combination. Each VM needs a distinct machine identifier and private auxiliary
storage; the exact clone procedure must be demonstrated on the supported
guest images. Apple describes this in
[VZMacPlatformConfiguration](https://developer.apple.com/documentation/virtualization/vzmacplatformconfiguration)
and its [macOS VM sample](https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon).

An Arsonist-supplied connected datagram socket is the initial network
attachment candidate. Apple's
[VZFileHandleNetworkDeviceAttachment](https://developer.apple.com/documentation/virtualization/vzfilehandlenetworkdeviceattachment)
provides a data-link attachment using that socket and does not require the
`com.apple.vm.networking` entitlement. This is a device connection; Arsonist
must still implement and test the macOS enforcement path.

## Decisions that remain open

- The supported macOS host/guest matrix and precise headless confinement grants.
- The guest bootstrap/control transport. Validate it for macOS guests;
  a generic virtio-socket API is not evidence that a selected guest supports it.
- The production Rust binding boundary, release signing and service packaging.
- Cache format, reset mechanics, cloning fallback, and accounting for disk use.
- Host-wide admission and resource enforcement. VM CPU and memory settings do
  not by themselves establish limits on executor overhead or framework helpers.

Boot identity is a protocol requirement from the start. A reusable slot name
or PID is insufficient for credentials, readiness and cleanup. It identifies
an operation; it does not authenticate its sender. Host-issued authority or
an equivalent trusted endpoint binding must authenticate the boot's channels.
Readiness is
separate from VM start; agent completion is separate from VM termination.

## Planned order

The dependency graph starts with confinement feasibility. That result enables
the platform adapter and minimal executor. Image and guest adapters build on
those seams; network and process confinement are then validated in the real
launch environment. Lifecycle recovery and cross-job isolation depend on all
those resources being present. Production slot integration depends on their
verified cleanup behavior. The graph in `plan/main.styx`, rather than this
prose, determines the current ready work.

Record startup-to-guest-ready latency, memory overhead, clone and cleanup
costs during hardware validation. No Firecracker-equivalent startup latency
or resource budget is promised without measurement.
