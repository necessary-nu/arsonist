#!/bin/sh
set -eu
test "$(id -u)" -ne 0 || { echo "Package Crabapple as an unprivileged user." >&2; exit 1; }
binary=${1:?usage: package.sh BINARY OUTPUT_APP [SIGNING_IDENTITY]}
bundle=${2:?usage: package.sh BINARY OUTPUT_APP [SIGNING_IDENTITY]}
identity=${3:--}
assets=$(CDPATH= cd -- "$(dirname -- "$0")/bundle" && pwd)
mkdir -p "$bundle/Contents/MacOS"
/bin/cp "$binary" "$bundle/Contents/MacOS/crabapple"
/bin/cp "$assets/Info.plist" "$bundle/Contents/Info.plist"
/usr/bin/codesign --force --sign "$identity" --options runtime \
  --entitlements "$assets/entitlements.plist" "$bundle"
/usr/bin/codesign --verify --strict "$bundle"
