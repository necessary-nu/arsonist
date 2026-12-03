# Crabapple

Crabapple is Arsonist's Rust executor for one macOS VM on Apple silicon. It
consumes a prepared boot, runs headlessly through Virtualization.framework,
and exits when the VM stops or its controller disconnects. Arsonist owns image
provisioning, compatibility policy, networking, guest readiness and jobs.

This crate implements the executor. Arsonist's host adapter, slot deployment,
guest agent and production isolation/lifecycle integration remain separate
work in `plan/main.styx`.

Ordinary builds require a root Arsonist supervisor and unprivileged slot
accounts. Arsonist checks a persistent host policy that disables Apple's VM
networking service, requires a subsequent restart, and matches the current
macOS build. Before admitting the guest, Crabapple starts diskless firmware
controls: the assigned network attachment must work and Apple's separate NAT
attachment must fail. A failure of either check refuses the guest boot.

This host policy affects all Apple VM networking and Internet Sharing on a
dedicated CI host. Inspect it with `arsonist network disable-apple-networking
--print`. Its system-service setup and behavior after a restart remain
unverified; tests do not run as root. The full confinement and isolation
requirements remain unfinished. Explicit `vm-tests` executor builds and
`macos-vm-tests` Arsonist builds bypass the production host-policy checks for
current-user tests and are not suitable for CI deployment.

## Build and package

```sh
cargo build --manifest-path crates/crabapple/Cargo.toml --release --locked
sh crates/crabapple/package.sh crates/crabapple/target/release/crabapple /path/to/Crabapple.app
```

Packaging signs a background app with only the App Sandbox and virtualization
entitlements. A third argument selects a signing identity; the default is ad hoc
for local development. Arsonist treats this bundle as a template. For each boot,
it verifies a private copy against the template's code hash, signs it with a
boot-specific application identifier and initializes its sandbox under the slot
account. The running process must match that boot's signed identity. Private
containers, application-script directories and copied bundles are removed after
termination; configured caches are reclaimed separately. The operator's template
is retained unchanged. The executor process uses:

```text
Crabapple.app/Contents/MacOS/crabapple --control-fd FD --network-fd FD --supervisor-uid 0
```

Arsonist creates two private, connected Unix socket pairs: a stream for control
and a datagram pair carrying guest Ethernet frames. It passes only the executor
ends and closes unrelated descriptors before exec. Standard input and output
use `/dev/null`; standard error is a write-only pipe relayed by Arsonist. The
executor never receives Arsonist's own log descriptor. The control socket's kernel
peer UID must match `--supervisor-uid`; possession of the private endpoint is
the boot-scoped authority. Named sockets and listeners are rejected. Boot IDs
are correlation values, not credentials.

## Control protocol

Messages are newline-delimited JSON, at most 64 KiB before the newline. Within
30 seconds, send the initial configuration:

```json
{"version":1,"boot_id":"slot-1-boot-9","directory":"/absolute/private/boot","cpu_count":4,"memory_mib":8192,"hardware_model":"BASE64","machine_identifier":"BASE64","mac_address":"02:43:52:41:42:01"}
```

Platform fields are serialized Virtualization.framework values encoded in
standard base64. Arsonist supplies the per-boot machine identity and pins the
private directory throughout execution. It contains `disk.img` and `nvram.bin`,
both nonempty regular files with no hard links. Directory and files must belong
to the executor UID and permit no group/other access. Sandbox access to those
paths must already be established by the launcher. No additional device or
shared-directory requests are accepted.

After the `configured` event, send commands:

```json
{"version":1,"boot_id":"slot-1-boot-9","sequence":1,"action":"start"}
```

Actions are `start`, `status` and `stop`. Command sequences start at 1. Wrong
versions, boot IDs and out-of-order/replayed sequences are rejected without
consuming the expected sequence. A valid envelope consumes its sequence even
when its action is invalid for the current state, such as a second `start`.

Events have `version`, `boot_id`, an independent sequence starting at 1, `kind`
(`vm_state` or `command_rejected`), `state` and an optional error `message`.
States are `configured`, `starting`, `running`, `stopping`, `stopped` and `failed`.
`running` reports framework startup only: guest readiness and job completion
belong to Arsonist's guest protocol. `stop` forcibly powers off the VM; Arsonist
must drain the guest first when graceful job completion is required. A stop
before start exits successfully. Losing control stops the VM and exits with
failure. The process cannot accept a second launch configuration or reboot
into a new executor session.

Failures before accepting a launch close the channel and report the error on
stderr. The supervisor must observe process exit as well as protocol events.

## Validation

```sh
cargo test --manifest-path crates/crabapple/Cargo.toml --locked
cargo clippy --manifest-path crates/crabapple/Cargo.toml --locked --all-targets --features vm-tests -- -D warnings
```

The explicit VM test requires an idle prepared image directory containing
`disk.img`, `nvram.bin` and `config.json` with a base64 `hardwareModel`. It creates
private APFS clones in the signed app's container, boots macOS, checks guest
Ethernet traffic, rejects stale/replayed commands and symlinked disks, checks
stop and controller loss, verifies the source image is unchanged, and removes
the clones on success. Run as the current unprivileged user; no system services
or privileged setup are involved:

```sh
cargo build --manifest-path crates/crabapple/Cargo.toml --locked --features vm-tests
sh crates/crabapple/package.sh crates/crabapple/target/debug/crabapple /path/to/Crabapple.app
CRABAPPLE_EXECUTABLE=/path/to/Crabapple.app/Contents/MacOS/crabapple \
CRABAPPLE_TEST_IMAGE=/path/to/prepared-macos-image \
cargo test --manifest-path crates/crabapple/Cargo.toml --locked --features vm-tests --test macos_vm -- --nocapture
```
