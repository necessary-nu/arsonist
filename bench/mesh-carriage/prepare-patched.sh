#!/usr/bin/env bash
# Copies noq and noq-proto 1.6.0 from the cargo registry to target/ with the
# changes patched/Cargo.toml describes, for the -patched variant.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
manifest() {
    (cd "$here" && cargo metadata --format-version 1 --locked) |
        python3 -I -c 'import json,sys; n=sys.argv[1]; print(next(p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"]==n and p["version"]=="1.6.0"))' "$1"
}
for crate in noq noq-proto; do
    dst="$here/target/$crate-patched"
    rm -rf "$dst"
    cp -r "$(dirname "$(manifest "$crate")")" "$dst"
    chmod -R u+w "$dst"
done
f="$here/target/noq-patched/src/connection.rs"
sed -i 's/^const MAX_TRANSMIT_DATAGRAMS: usize = 20;/const MAX_TRANSMIT_DATAGRAMS: usize = 128;/;
        s/^const MAX_TRANSMIT_SEGMENTS: NonZeroUsize = NonZeroUsize::new(10)/const MAX_TRANSMIT_SEGMENTS: NonZeroUsize = NonZeroUsize::new(64)/' "$f"
grep -q 'MAX_TRANSMIT_DATAGRAMS: usize = 128;' "$f"
grep -q 'MAX_TRANSMIT_SEGMENTS: NonZeroUsize = NonZeroUsize::new(64)' "$f"
f="$here/target/noq-proto-patched/src/connection/transmit_buf.rs"
sed -i 's/^            max_datagrams,$/            max_datagrams: max_datagrams.min(NonZeroUsize::new(65507 \/ mtu.max(1)).unwrap_or(NonZeroUsize::MIN)),/' "$f"
grep -q '65507 / mtu.max(1)' "$f"
f="$here/target/noq-proto-patched/src/config/mod.rs"
sed -i 's|max_udp_payload_size: (1500u32 - 28).into(), // Ethernet MTU minus IP + UDP headers|max_udp_payload_size: (9000u32 - 28).into(),|' "$f"
grep -q 'max_udp_payload_size: (9000u32 - 28).into(),' "$f"
