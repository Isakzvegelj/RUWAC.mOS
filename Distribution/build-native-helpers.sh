#!/bin/bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || "$1" != /* || "${2:---universal}" != --universal && "${2:-}" != --native ]]; then
  echo 'Usage: build-native-helpers.sh /absolute/helper-output-directory [--native|--universal]' >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cargo="$(command -v cargo)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-"$root/.artifacts/native-helpers"}"
export MACOSX_DEPLOYMENT_TARGET=14.0

mode="${2:---universal}"
targets=(aarch64-apple-darwin x86_64-apple-darwin)
if [[ "$mode" == --native ]]; then
  target="$(rustc -vV | awk '/^host: / { print $2 }')"
  case "$target" in aarch64-apple-darwin|x86_64-apple-darwin) ;; *) exit 2 ;; esac
  targets=("$target")
fi
for target in "${targets[@]}"; do
  "$cargo" build --locked --release --manifest-path "$root/NativeRDP/Cargo.toml" --target "$target"
  "$cargo" build --locked --release --manifest-path "$root/NativeFiles/Cargo.toml" --target "$target"
  "$cargo" build --locked --release --manifest-path "$root/NativeEngine/Cargo.toml" --target "$target" -p ruwac-cli
done

mkdir -p "$1"
work="$(mktemp -d "$1/.native-helpers.XXXXXXXX")"
trap 'rmdir "$work" 2>/dev/null || true' EXIT
for binary in ruwac-macos-rdp ruwac-macos-files ruwac; do
  if [[ "$mode" == --native ]]; then
    cp "$CARGO_TARGET_DIR/${targets[0]}/release/$binary" "$work/$binary"
  else
    /usr/bin/lipo -create "$CARGO_TARGET_DIR/aarch64-apple-darwin/release/$binary" \
      "$CARGO_TARGET_DIR/x86_64-apple-darwin/release/$binary" -output "$work/$binary"
    arches="$(/usr/bin/lipo -archs "$work/$binary")"
    [[ " $arches " == *" arm64 "* && " $arches " == *" x86_64 "* ]]
  fi
  chmod 755 "$work/$binary"
  mv "$work/$binary" "$1/$binary"
done
