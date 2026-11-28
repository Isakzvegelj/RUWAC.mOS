#!/bin/bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: package-app.sh /path/to/RUWAC.app /path/to/output [--distribution]' >&2
  exit 2
fi

app="$1"
output="$2"
mode="${3:---development}"
case "$mode" in --development|--distribution) ;; *) exit 2 ;; esac

[[ -d "$app" && "$(basename "$app")" == RUWAC.app ]]
version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
/usr/bin/codesign --verify --deep --strict "$app"

suffix="-development"
if [[ "$mode" == --distribution ]]; then
  /usr/bin/codesign -dv --verbose=4 "$app" 2>&1 | /usr/bin/grep '^Authority=Developer ID Application:' >/dev/null
  /usr/bin/xcrun stapler validate "$app"
  /usr/sbin/spctl --assess --type execute "$app"
  suffix=""
fi

mkdir -p "$output"
output="$(cd "$output" && pwd -P)"
archive="RUWAC-macOS-$version$suffix.zip"
tmp="$(mktemp -d "$output/.package.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
/usr/bin/ditto -c -k --keepParent --sequesterRsrc "$app" "$tmp/$archive"
(cd "$tmp" && /usr/bin/shasum -a 256 "$archive" > "$archive.sha256")
mv "$tmp/$archive" "$tmp/$archive.sha256" "$output/"
printf '%s\n' "$output/$archive" "$output/$archive.sha256"
