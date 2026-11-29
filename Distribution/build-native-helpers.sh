#!/bin/bash
set -euo pipefail

if [[ $# != 1 || "$1" != /* ]]; then
  echo 'Usage: build-native-helpers.sh /absolute/helper-output-directory' >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cargo="$(command -v cargo)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-"$root/.artifacts/native-helpers"}"
export MACOSX_DEPLOYMENT_TARGET=14.0

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  "$cargo" build --locked --release --manifest-path "$root/NativeRDP/Cargo.toml" --target "$target"
  "$cargo" build --locked --release --manifest-path "$root/NativeFiles/Cargo.toml" --target "$target"
  "$cargo" build --locked --release --manifest-path "$root/NativeEngine/Cargo.toml" --target "$target" -p ruwac-cli
done

mkdir -p "$1"
work="$(mktemp -d "$1/.native-helpers.XXXXXXXX")"
trap 'rmdir "$work" 2>/dev/null || true' EXIT
for binary in ruwac-macos-rdp ruwac-macos-files ruwac; do
  /usr/bin/lipo -create "$CARGO_TARGET_DIR/aarch64-apple-darwin/release/$binary" \
    "$CARGO_TARGET_DIR/x86_64-apple-darwin/release/$binary" -output "$work/$binary"
  arches="$(/usr/bin/lipo -archs "$work/$binary")"
  [[ " $arches " == *" arm64 "* && " $arches " == *" x86_64 "* ]]
  chmod 755 "$work/$binary"
  mv "$work/$binary" "$1/$binary"
done
