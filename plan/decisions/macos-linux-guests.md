---
id [dec:ars:macos-linux-guests]
epitome "Arsonist will run Linux guests on macOS through Apple's Virtualization framework, so stacks run on developer Macs."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-10T07:43:57Z"
scope {
    elements ([arch:ars:crabapple] [arch:ars:apple-adapter] [arch:ars:stacks])
}
edges {
    requires ([dec:ars:stacks])
    related_to ([dec:ars:macos-backend])
}
alternatives (
    {option "Keep Docker or another container runtime for development on Macs.", rejected_because "No host runs Docker, and a developer's stack would then differ from the one production runs."}
    {option "Support stacks on Linux only.", rejected_because "Developers on Macs could not run an application's stack at all."}
)
consequences {
    accepted (
        "The Apple backend will boot Linux guests from the same converted images, init and stack files as Firecracker, behind Arsonist's own network link."
    )
    deferred (
        "Not scheduled. No plan nodes exist until the work is taken up; the macOS backend's own decision still excludes Linux guests until then."
    )
}
---

## Rationale

The stack decision makes one file run an application's services anywhere
Arsonist runs Linux guests. Today that is Linux hosts with `/dev/kvm`.
Developers on Macs would otherwise need a container runtime the rest of
the fleet has removed, and a second description of the same stack.

Virtualization.framework boots Linux guests as well as macOS ones, and
Crabapple already owns VM execution on Apple silicon. Adding Linux guests
there is the intended route. It is set aside until the Linux stack work
has landed.

## Evidence

On 2026-12-18, an ad hoc signed, sandboxed probe with only
`com.apple.security.app-sandbox` and `com.apple.security.virtualization`
booted an ARM64 Linux kernel (`VZGenericPlatformConfiguration` +
`VZLinuxBootLoader`) as an unprivileged user on macOS 27.2 (26B123):

| Observation | Result |
| --- | --- |
| Sandbox self-check + Linux boot | `TcpListener::bind` failed; VM booted to PID 1 in ~53–102 ms with `VZVirtioBlockDeviceConfiguration` and `VZVirtioConsoleDeviceSerialPortConfiguration` (`hvc0`) on inherited fd 5. |
| Guest-initiated `AF_VSOCK` → `SCM_RIGHTS` on fd 4 | `VZVirtioSocketListener` accepted `(CID 2, port 1023)` and passed `connection.fileDescriptor()` to the parent over inherited `UnixStream` fd 4. |
| `VZVirtioSocketConnection` lifetime after `SCM_RIGHTS` | Dropping `VZVirtioSocketConnection` immediately after `sendmsg` closed the child's fd (reused as fd 3 on the next accept) while keeping the kernel file description alive in the parent: bidirectional read/write succeeded after a 250 ms delay, guest close delivered EOF to the parent, and parent close delivered immediate EOF to the guest with no `DROP` control message required. |
| Host-initiated `connectToPort:` | `VZVirtioSocketDevice::connectToPort:completionHandler:` connected to guest port 1025 and passed the resulting fd to the parent via `SCM_RIGHTS` on fd 4; bidirectional drain request/ack succeeded. |
| Reboot vs. power-off | Kernel panic/reboot caused `VZVirtualMachine` to reboot in a loop; `reboot(LINUX_REBOOT_CMD_POWER_OFF)` cleanly transitioned `VZVirtualMachineState` to `Stopped` (exit 0). |
