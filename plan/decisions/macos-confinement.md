---
id [dec:ars:macos-confinement]
epitome "Use App Sandbox, private slot state and supplied descriptors for the Rust executor."
state @decided
decided_at "2026-12-01T21:36:57Z"
category @property
establishes ([arch:ars:crabapple] [arch:ars:apple-adapter])
author "brendan@necessary.nu"
scope {
    elements ([arch:ars:crabapple] [arch:ars:apple-adapter])
    rules ([spec:ars:req:crabapple.confinement.identity] [spec:ars:req:crabapple.confinement.resources])
}
edges { requires ([dec:ars:macos-backend]) }
consequences {
    accepted ("Virtualization permission alone is insufficient confinement." "Unsupported grants or uncertain ownership must fail closed.")
    deferred ("Dedicated slot identities, service supervision and complete framework-helper containment remain unverified.")
}
---

## Rationale

Validation is restricted to the current unprivileged user. The probe must
not request administrator authentication, create accounts or install system
services. Dedicated-account and system-service behavior remains unverified
by this experiment.

Select App Sandbox plus the virtualization entitlement for the signed Rust
executor, with private container-local boot resources and explicitly supplied
control and network descriptors. Arsonist owns slot identities, descriptor
allowlisting, network enforcement and disposal. Separate unprivileged slot
users are the host integration design; their production enforcement still
requires the confinement task's real-guest tests.

Record the result and resource boundary in this decision. A failure to boot
under the candidate restrictions requires revisiting the mechanism, not
silently granting broad access. Apple's
[virtualization entitlement guide](https://developer.apple.com/documentation/virtualization/adding-the-virtualization-entitlement-to-your-project)
and [App Sandbox documentation](https://developer.apple.com/documentation/security/app-sandbox)
describe separate capabilities; neither supplies evidence for our complete
launch and teardown boundary.

## Unprivileged Rust experiment

`crates/crabapple-probe` is a standalone Rust package. It uses `objc2`,
`objc2-foundation` and `objc2-virtualization` directly. Its packaging helper,
fixture harness and executor reject root or mismatched real/effective UIDs.
It creates no accounts or system services. There are no production spec
coverage annotations on this experiment.

On 2026-12-01, the signed executable ran as UID/eUID 501 on Apple silicon,
macOS 27.2 (26B123). It booted the existing prepared image named
`tahoe-base-divvun`, whose metadata identifies `darwin`/`arm64`. The guest's
exact OS build was not queried; this run does not establish a compatibility
matrix. The VM used four CPUs, 8 GiB RAM, a fresh machine identifier, a private
APFS disk clone and private auxiliary storage. The source image files retained
their original inode, size, modification time and change time.

The ad hoc signed background application has identifier
`nu.necessary.arsonist.confinement-probe.sandbox`, hardened runtime enabled,
and exactly these entitlements:

```xml
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.virtualization</key><true/>
```

The recorded signed executable's SHA-256 is
`5d55434594ead1752838e815c7d1e9551d5395b278f86f8ea57856fe53c06932`.

There are no network client/server, bridged-networking, file-picker, temporary
file-access exception or directory-sharing grants. A bare executable without
bundle metadata failed during sandbox initialization in the earlier packaging
experiment; the background `.app` supplies `CFBundleIdentifier` in Info.plist.

| Observation | Result |
| --- | --- |
| Unsandboxed signed control, same UID | Synthetic host/sibling files, sibling signal, TCP listener and raw disk attachment were accessible. |
| Sandbox before boot and with VM running | File opens, sibling signal and independent TCP connect returned EPERM. |
| Disk outside the container | Direct open returned EPERM; VZ refused the attachment. DiskImages2 logged EPERM but the VZ API reported NSPOSIXErrorDomain 45 (ENOTSUP). |
| Supplied connected datagram descriptor | Both executor markers reached the peer; real guest DHCP, ARP and ICMP replies were received. The peer never forwards traffic to a host interface. |
| Intentionally inherited file descriptor | Read succeeded even though opening its path was denied. With CLOEXEC preserved, reading the descriptor returned EBADF. |
| Existing file in the application container | Read succeeded in successive executor processes. The container persists across executions. |
| VM lifecycle | Configuration validated, the real guest ran for 60 seconds, and explicit stop completed with state 0. |

The successful boot observed one DHCP ACK, ten guest ARP replies and ten
matching ICMP echo replies. It repeated access probes while the VM was running
and checked both network markers. An early harness run failed because it
expected a Cocoa permission error from the disk attachment. The check now
records the framework's actual error and independently requires a direct file
access denial; ENOTSUP alone is insufficient evidence.

## Selected grants and remaining work

The observed minimum is the two entitlements above, boot resources inside the
application container, and an explicitly supplied network descriptor. Arsonist
must prepare private resources at paths the framework can open. It must not
infer that passing a disk descriptor grants the URL-based APIs access.

The launch boundary needs a descriptor allowlist. It must account for every
writable location in the sandbox container, including temporary and library
state, before reusing a slot. Separate slot identities will separate
containers and same-identity processes; they were not created or
tested here. App Sandbox alone does not establish per-job freshness.

Normal runtime access to system libraries and Apple framework services is
implicit in the platform's sandbox policy. The run observed DiskImages2 and
the disk image controller connection; it did not enumerate or prove containment
of every helper or service. No production service supervision, CPU/memory
accounting, forced-death cleanup, credential revocation, simultaneous sibling
VMs or full cross-job isolation was tested. Those requirements remain open.
The feasibility decision does not satisfy those production requirements.
They remain assigned to `crabapple.host-adapter`, `crabapple.confinement`,
`crabapple.lifecycle` and `crabapple.isolation`; their existing dependencies
require the executor to be implemented first.

A subsequent run used a temporary Background launchd job in `user/501`.
The supervisor's parent PID was 1 and its service identity matched the job.
The signed sandboxed worker booted the real guest, received ten ARP and ten
ICMP replies, stopped with state 0, and the job was unloaded. The launchd
descriptor limit was 256; the canary fixture now respects that existing limit.
No system job or account was installed. This establishes user-domain launch
feasibility, not boot-time system-service behavior. The `service` subcommand
repeats the existing `run` checks through this temporary user-domain job.

## Reproduction

Run as the current unprivileged user on Apple silicon. The following commands
build and sign the Rust executable and exercise synthetic resources:

```sh
cargo build --manifest-path crates/crabapple-probe/Cargo.toml --locked
probe=crates/crabapple-probe/target/debug/crabapple-probe
probe_output=$(mktemp -d /private/tmp/crabapple-probe.XXXXXX)
"$probe" package "$probe_output"
"$probe" run "$probe_output/control.app/Contents/MacOS/probe" \
  --expect control --output "$probe_output/control.json"
"$probe" run "$probe_output/sandbox.app/Contents/MacOS/probe" \
  --expect sandbox --output "$probe_output/sandbox.json"
```

For a guest boot, first identify an idle prepared image directory containing
`disk.img`, `nvram.bin`, and a JSON configuration with base64 `hardwareModel`.
Set `prepared_image` to that directory. The access run above initializes the
application container. Create only disposable clones inside it:

```sh
probe_container="$HOME/Library/Containers/nu.necessary.arsonist.confinement-probe.sandbox/Data"
probe_clone=$(mktemp -d "$probe_container/boot.XXXXXX")
/bin/cp -c "$prepared_image/disk.img" "$probe_clone/disk.img"
/bin/cp -c "$prepared_image/nvram.bin" "$probe_clone/nvram.bin"
printf 'synthetic residue\n' > "$probe_clone/residue"
"$probe" run "$probe_output/sandbox.app/Contents/MacOS/probe" \
  --expect sandbox --inherit-canary --residue-path "$probe_clone/residue" \
  --output "$probe_output/inherited.json"
"$probe" run "$probe_output/sandbox.app/Contents/MacOS/probe" \
  --expect sandbox --vm-directory "$probe_clone" \
  --image-config "$prepared_image/config.json" --seconds 60 \
  --residue-path "$probe_clone/residue" --output "$probe_output/boot.json"
```

Each result contains the actual events, packet counts, assertions and exit
status. Missing guest responses, timeouts and failed assertions exit nonzero.
Remove the disposable clone after the executor exits; never pass the base
image directory as `--vm-directory`. Do not replace or re-sign the bundle
while its executor is running.

Native development checks are `cargo fmt --manifest-path
crates/crabapple-probe/Cargo.toml --check`, `cargo clippy --manifest-path
crates/crabapple-probe/Cargo.toml --locked --all-targets -- -D warnings`, and
`cargo test --manifest-path crates/crabapple-probe/Cargo.toml --locked`.
Unit tests validate the packet parser and the experiment's verdict logic;
they do not substitute for the real VM run.
