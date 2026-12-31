---
id [dec:ars:stack-exec]
epitome "Interactive commands inside running stack microVMs run over a host-mediated PTY channel across the boot-private guest transport, gated by an explicit per-stack grant and requiring no guest SSH daemon."
state @decided
category @existence
author "brendan@necessary.nu"
decided_at "2026-12-30T22:18:00Z"
scope {
    elements ([arch:ars:stacks] [arch:ars:guest-init] [arch:ars:remote-control])
    rules (
        [spec:ars:req:stack.exec.grant]
        [spec:ars:req:stack.exec.pty]
        [spec:ars:req:stack.exec.lifecycle]
    )
}
edges {
    requires ([dec:ars:stacks] [dec:ars:guest-init])
}
alternatives (
    {option "Run sshd inside every service microVM for operator shell access.", rejected_because "Minimal OCI service images do not ship an SSH daemon, adding one widens guest attack surface, and distributing host/user SSH keys into images duplicates what the host already controls."}
    {option "Multiplex interactive terminal input onto the VM's serial console.", rejected_because "The serial console is a unidirectional line-framed feed into journald (`crates/arsonist-vm/src/console.rs`); sharing it with interactive input breaks log framing, cannot carry terminal resize signals, and cannot isolate concurrent exec sessions."}
)
consequences {
    accepted (
        "`arsonist-init` (Linux) and the macOS guest bootstrap expose a PTY exec service over the existing boot-private channel (`AF_VSOCK` on Linux, Link on macOS)."
        "Exec is denied by default and requires `allow_exec = true` on the host's `[stacks.allow.<name>]` grant; every session is audited in the host journal."
        "Disconnecting an exec caller sends SIGHUP/SIGTERM only to the exec process group, leaving the unit's main service undisturbed."
    )
    deferred (
        "Interactive exec into Windows Arrowslit guests."
        "Session recording beyond journal start/stop audit events."
    )
}
---

## Rationale

`[dec:ars:stacks]` deferred `docker compose exec`-style interactive access
until a clean mechanism was designed. Because Arsonist already owns
`arsonist-init` and a boot-private vsock/Link channel for every guest, carrying
framed PTY I/O and `SIGWINCH` resize events over that channel gives both
`arsonist stack exec` and remote consoles (such as `ndeploy`) reliable
interactive access into minimal distroless/OCI microVMs without requiring
network reachability or `sshd`.

See the [requirements](../../docs/spec/stacks.md#interactive-guest-exec).
