# Developing Arsonist

Arsonist builds and runs unit tests natively on Linux, Apple silicon macOS, and Windows `x86_64`.

## Standard checks

```sh
# Format, clippy (all targets + macos-vm-tests), bundle lint, and workspace unit tests
nplan check

# Cross-check the Windows target from Linux/macOS (requires x86_64-pc-windows-msvc target)
cargo clippy --workspace --target x86_64-pc-windows-msvc --all-targets -- -D warnings
```

## Building static Linux guest init (`arsonist-init`)

Linux guests copy `crates/arsonist-init` directly into each VM's initramfs as `/init`, so it must be statically linked (`musl`).

```sh
# x86_64 Linux guest init
cargo build --locked -p arsonist-init --target x86_64-unknown-linux-musl

# arm64 Linux guest init (for Apple silicon macOS Linux guests)
cargo build --locked -p arsonist-init --target aarch64-unknown-linux-musl

# Embed arsonist-init into arsonist for `arsonist setup` (as release builds do)
ARSONIST_INIT=$PWD/target/x86_64-unknown-linux-musl/debug/arsonist-init \
  cargo build --locked -p arsonist

# Cross-compile static Linux binaries from macOS
cargo zigbuild --workspace --locked --target x86_64-unknown-linux-musl
```

## Booting Linux guests under QEMU (no KVM required)

```sh
docker buildx build --platform linux/amd64 --output type=local,dest=out kernel/
scripts/qemu-boot.sh out/vmlinux target/x86_64-unknown-linux-musl/debug/arsonist-init
```

For `linux/arm64` kernels, pass `--platform linux/arm64` (outputs `out/Image`).

## End-to-end & live VM test suites

### Linux Firecracker & stacks (requires root and `/dev/kvm`)

```sh
cargo build --release --locked --target x86_64-unknown-linux-musl -p arsonist -p arsonist-init

# Cicada-shaped stack + builder on real Firecracker (network-namespace confined unless --host)
sudo scripts/stack-acceptance.sh

# Zero-downtime overlap deploys on real Firecracker (confined netns)
sudo scripts/overlap-acceptance.sh \
  --arsonist target/debug/arsonist \
  --init target/x86_64-unknown-linux-musl/release/arsonist-init

# Stack firewall & publish proxy in unprivileged netns, plus real TLS SNI publishing
scripts/stack-netns-test.sh
sudo scripts/tls-publish-acceptance.sh
```

### Apple silicon macOS (`crabapple`, see `src/apple/vm_tests.rs`)

```sh
cargo build --workspace --bins --examples
sh crates/crabapple/package.sh target/debug/crabapple /private/tmp/Crabapple.app
cargo run --example macos_guest_fixture -- ~/.tart/vms/<vm> /private/tmp/arsonist-fixture admin

CRABAPPLE=/private/tmp/Crabapple.app/Contents/MacOS/crabapple \
  ARSONIST_FIXTURE=/private/tmp/arsonist-fixture \
  GUEST_HOME=/Users/admin \
  cargo test --features macos-vm-tests apple::vm_tests -- --test-threads 1 --nocapture
```

### Windows Hyper-V & containers (Windows `x86_64`, Administrator)

```powershell
cargo build --workspace --bins
cargo test --features windows-vm-tests windows::vm_tests -- --test-threads 1 --nocapture
```

### Windows KVM on Linux (Linux `x86_64`, root + `/dev/kvm`)

```sh
BIN=$(cargo test --lib --features windows-kvm-tests --no-run --message-format=json \
  | python3 -c 'import sys,json; [print(m["executable"]) for l in sys.stdin if (m:=json.loads(l)).get("executable") and m.get("target",{}).get("name")=="arsonist"]')
sudo "$BIN" windows_kvm::vm_tests --test-threads=1 --nocapture
```

### OpenBao SSH agent

```sh
crates/bao-ssh-agent/scripts/e2e.sh
```
