#!/usr/bin/env bash
# Build the loopback server with an absolute middle-button decoder for fixtures.
set -euo pipefail
umask 077

if [[ $# != 1 || "$1" != /* || ! -d "$1" ]]; then
    echo 'Usage: build-loopback-fixture.sh /absolute/existing/build-directory' >&2
    exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd -P)
work=$(mktemp -d "$1/rdp-loopback.XXXXXXXX")
host=$(rustc -vV | awk '/^host: / { print $2 }')
cargo metadata --offline --locked --format-version 1 --filter-platform "$host" \
    --manifest-path "$root/Cargo.toml" > "$work/packages.json"
dependency=$(python3 - "$work/packages.json" <<'PY'
import json
import pathlib
import sys

packages = json.loads(pathlib.Path(sys.argv[1]).read_text())["packages"]
matches = [pkg for pkg in packages if pkg["name"] == "ironrdp-server" and pkg["version"] == "0.13.0"]
if len(matches) != 1:
    raise SystemExit("Expected one pinned IronRDP 0.13.0 fixture server")
print(pathlib.Path(matches[0]["manifest_path"]).parent)
PY
)
mkdir "$work/source" "$work/ironrdp-server"
rsync -a --exclude target "$root/" "$work/source/"
rsync -a "$dependency/" "$work/ironrdp-server/"
patch -s -d "$work/ironrdp-server" -p1 < "$root/tests/ironrdp-server-middle-button.patch"
printf '\nironrdp-server = { path = "../ironrdp-server" }\n' >> "$work/source/Cargo.toml"

# Update the scratch lockfile only. The regular helper build uses its pinned lockfile.
CARGO_TARGET_DIR="$work/target" cargo build --offline --release --example rdp-fixture \
    --manifest-path "$work/source/Cargo.toml" >&2
test -x "$work/target/release/examples/rdp-fixture"
printf '%s\n' "$work/target/release/examples/rdp-fixture"
