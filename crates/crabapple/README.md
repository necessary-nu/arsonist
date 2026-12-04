# Crabapple

Arsonist's macOS executor, its Firecracker: one process boots one macOS VM
with Virtualization.framework and exits when the VM stops. Arsonist does
everything else; see [the design](../../docs/design/crabapple.md).

```sh
crabapple <boot-dir>/vm.json   # boot it; SIGTERM powers it off
crabapple --init               # make this user's sandbox container, and exit
```

The VM is described by `vm.json` (`crabapple::Config`), and its network
card is the Unix datagram socket on fd 3, one Ethernet frame per datagram.

It must run signed as an app bundle, in the App Sandbox, or it refuses:

```sh
cargo build --release -p crabapple
sh crates/crabapple/package.sh target/release/crabapple /Applications/Crabapple.app
```

A third argument to `package.sh` picks a signing identity; the default is ad
hoc, which is fine on the Mac that signed it.
