#!/usr/bin/env bash
# Builds the iroh relay server networks-acceptance.sh runs, as an ordinary
# user: iroh-relay from the necessary-nu iroh fork, at the revision
# Cargo.toml's [patch.crates-io] pins for iroh, with aws-lc-rs as its only
# crypto provider, the build that branch exists to allow. It refuses a
# build whose dependencies include ring.
#
#   scripts/networks-acceptance-relay.sh [DIR]
#
# DIR (target/acc-net) holds the fork's checkout and its own target
# directory; the binary is DIR/iroh-relay.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
dir=$(realpath -m "${1:-$repo/target/acc-net}")
[ "$(id -u)" != 0 ] || { echo "build the relay as an ordinary user, not root" >&2; exit 1; }

rev=$(sed -n 's/^iroh = { git = "https:\/\/github.com\/necessary-nu\/iroh", rev = "\([0-9a-f]*\)" }$/\1/p' "$repo/Cargo.toml")
[ -n "$rev" ] || { echo "no iroh revision in $repo/Cargo.toml's [patch.crates-io]" >&2; exit 1; }
features=(--no-default-features --features server,tls-aws-lc-rs)

mkdir -p "$dir"
if [ ! -d "$dir/iroh/.git" ]; then
    git clone --quiet --filter=blob:none --no-checkout https://github.com/necessary-nu/iroh "$dir/iroh"
fi
git -C "$dir/iroh" cat-file -e "$rev^{commit}" 2>/dev/null || git -C "$dir/iroh" fetch --quiet origin
git -C "$dir/iroh" checkout --quiet --detach "$rev"

cd "$dir/iroh"
rings=$(cargo tree --locked --target all -p iroh-relay "${features[@]}" -e normal,build -i ring 2>/dev/null || true)
if [ -n "$rings" ]; then
    printf 'iroh-relay at %s still depends on ring:\n%s\n' "$rev" "$rings" >&2
    exit 1
fi
# The fork's .cargo/config.toml links with clang and lld, which a host
# need not have; the toolchain's default linker does as well.
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc RUSTFLAGS=-Cstrip=symbols \
    cargo build --locked --release -p iroh-relay "${features[@]}" --target-dir "$dir/target"
install -m 0755 "$dir/target/release/iroh-relay" "$dir/iroh-relay"
echo "$rev" >"$dir/iroh-relay.rev"
echo "built $dir/iroh-relay from necessary-nu/iroh $rev, with aws-lc-rs and without ring"
