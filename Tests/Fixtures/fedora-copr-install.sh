#!/bin/bash
# Live RPM transaction in a disposable Fedora 44 Docker job.
set -euo pipefail

[[ ${RUWAC_DISPOSABLE_FEDORA:-} == 1 && -f /.dockerenv && $(id -u) == 0 ]]
[[ $# == 3 && $2 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && ( $3 == cli || $3 == desktop ) ]]
grep -qx 'ID=fedora' /etc/os-release
grep -qx 'VERSION_ID=44' /etc/os-release
[[ $(uname -m) == x86_64 ]]
helper=$1
expected=$2
scope=$3
legacy=0.4.95
packages=(ruwac)
if [[ $scope == desktop ]]; then packages+=(ruwac-desktop); fi
legacy_rpms=()
for package in "${packages[@]}"; do
    legacy_rpms+=("$package-$legacy-1.fc44")
done
scratch=$(mktemp -d)
stage=setup
daemon=

cleanup() {
    local rc=$?
    if [[ -n $daemon ]]; then
        fixture_cli rpc daemon.stop >/dev/null 2>&1 || kill "$daemon" 2>/dev/null || true
        wait "$daemon" 2>/dev/null || true
    fi
    if (( rc != 0 )); then printf 'Fedora COPR rehearsal failed during %s.\n' "$stage" >&2; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

# Keep stdout as the machine-readable receipt. Fedora package checks retain GPG verification.
dnf -y install dnf5-plugins sudo shadow-utils util-linux python3 >&2
useradd --create-home fixture
printf 'fixture ALL=(root) NOPASSWD: /usr/bin/dnf\n' > /etc/sudoers.d/ruwac-fixture
chmod 0440 /etc/sudoers.d/ruwac-fixture
visudo -c -f /etc/sudoers.d/ruwac-fixture >&2
chown fixture "$scratch"
socket="$scratch/control.sock"
fixture_cli() {
    runuser -u fixture -- env XDG_RUNTIME_DIR="$scratch" RUWAC_STATE_FILE="$scratch/state.json" \
        /usr/bin/ruwac --socket "$socket" "$@"
}
installed_version() {
    rpm -q --qf '%{VERSION}\n' "$1"
}

require_installed_scope() {
    local version=$1 package
    for package in "${packages[@]}"; do
        [[ $(installed_version "$package") == "$version" ]] || return 1
    done
    if [[ $scope == cli ]]; then
        ! rpm -q ruwac-desktop >/dev/null 2>&1
    fi
}

require_repo_signatures() {
    python3 - "$1" <<'PYTHON'
import configparser
from pathlib import Path
import sys
repo = "copr:copr.fedorainfracloud.org:zvegelj:" + sys.argv[1]
config = configparser.ConfigParser(interpolation=None)
config.read(sorted(Path("/etc/yum.repos.d").glob("*.repo")))
if not config.getboolean(repo, "gpgcheck", fallback=False):
    raise SystemExit("Expected COPR package GPG checks to be enabled.")
PYTHON
}

protect_dnf_state() {
    test -f /usr/lib/sysimage/libdnf5/packages.toml
    chmod 0600 /usr/lib/sysimage/libdnf5/packages.toml
    ! runuser -u fixture -- test -r /usr/lib/sysimage/libdnf5/packages.toml
}

stage=legacy-install
dnf -y copr enable zvegelj/ruwac >&2
require_repo_signatures ruwac
dnf -y install "${legacy_rpms[@]}" >&2
require_installed_scope "$legacy"
# Record an actual live, daemon-owned process before the RPM replacement.
fixture_cli serve >"$scratch/daemon.log" 2>&1 &
daemon=$!
stage=daemon-startup
ready=0
for _ in {1..100}; do
    if fixture_cli health --json > "$scratch/health-before.json" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ $ready == 1 && -S $socket ]]
before=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["pid"])' < "$scratch/health-before.json")
socket_before=$(stat -c '%d:%i' "$socket")

stage=protected-state
protect_dnf_state
stage=upgrade
runuser -u fixture -- /bin/bash "$helper" ruwac unused-bootstrap >&2
require_installed_scope "$expected"
require_repo_signatures apps
after=$(fixture_cli health --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["pid"])')
[[ $before == "$after" && $socket_before == "$(stat -c '%d:%i' "$socket")" ]]
stage=protected-current-query
protect_dnf_state
current=$(runuser -u fixture -- /bin/bash "$helper" ruwac unused-bootstrap)
[[ $current == *'Checking the Fedora COPR package update as administrator'* ]]
[[ $current == *'COPR package is current.'* ]]
stage=signature-check
for package in "${packages[@]}"; do
    signature=$(rpm -q --qf '%{RSAHEADER:pgpsig}\n' "$package")
    [[ $signature == *'Key ID '* ]]
done
stage=receipt
dnf_version=$(dnf --version)
python3 - "$legacy" "$expected" "${dnf_version%%$'\n'*}" "$scope" "${packages[@]}" <<'PY'
import json
import sys
before, after, dnf, scope, *packages = sys.argv[1:]
print(json.dumps({
    "status": "passed", "distribution": "fedora-44-x86_64",
    "dnf": dnf, "before": before, "after": after,
    "scope": scope, "packages": packages,
    "original_daemon_and_socket_preserved": True,
    "protected_package_state_and_elevated_query": True,
    "gpg_checks_enabled_and_installed_rpm_has_signature_header": True,
}))
PY
