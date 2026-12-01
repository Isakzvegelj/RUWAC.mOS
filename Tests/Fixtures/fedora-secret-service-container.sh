#!/bin/bash
# Check the shipped credential reader against a disposable Fedora Secret Service.
set -euo pipefail

[[ ${RUWAC_DISPOSABLE_FEDORA:-} == 1 && -f /.dockerenv && $(id -u) == 0 && $# == 1 ]]
grep -qx 'ID=fedora' /etc/os-release
grep -qx 'VERSION_ID=44' /etc/os-release
helper=$(realpath "$1")
test -f "$helper"
dnf -y install dbus-daemon /usr/bin/gdbus gnome-keyring /usr/bin/secret-tool python3 shadow-utils util-linux >&2
useradd --create-home fixture
runtime="/run/user/$(id -u fixture)"
install -d -m 0700 -o fixture -g fixture "$runtime"
runuser -u fixture -- env XDG_RUNTIME_DIR="$runtime" python3 - "$helper" <<'PYTHON'
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess as sp
import sys
import tempfile
import time


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=3)
        except sp.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


with tempfile.TemporaryDirectory(prefix="ruwac-keyring-fixture.") as directory, ExitStack() as cleanup:
    root = Path(directory)
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    socket = runtime / "bus"
    assert not socket.exists() and runtime.stat().st_uid == os.getuid()
    env = {**os.environ, "GSETTINGS_BACKEND": "memory",
           "XDG_DATA_HOME": str(root / "data"), "XDG_CONFIG_HOME": str(root / "config"),
           "XDG_CACHE_HOME": str(root / "cache")}
    address = f"unix:path={socket}"
    env["DBUS_SESSION_BUS_ADDRESS"] = address
    # The backend is private and disposable. The normal SSH fixture separately uses a systemd user bus.
    dbus = sp.Popen(["dbus-daemon", "--session", "--nofork", "--address=" + address],
                    env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    cleanup.callback(stop, dbus)
    deadline = time.monotonic() + 5
    while not socket.exists() and time.monotonic() < deadline:
        assert dbus.poll() is None, "Disposable D-Bus exited."
        time.sleep(0.05)
    assert stat.S_ISSOCK(socket.stat().st_mode) and socket.stat().st_uid == os.getuid()
    control = root / "keyring"
    control.mkdir(mode=0o700)
    keyring = sp.Popen(["gnome-keyring-daemon", "--foreground", "--components=secrets",
                        "--control-directory=" + str(control), "--unlock"],
                       env=env, stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    cleanup.callback(stop, keyring)
    keyring.stdin.write(secrets.token_urlsafe(24).encode() + b"\n")
    keyring.stdin.close()
    sp.run(["gdbus", "wait", "--session", "--timeout", "8", "org.freedesktop.secrets"],
           env=env, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=9)

    def profile(name, account="fixture", marker="."):
        path = root / f"{name}.remmina"
        path.write_text("[remmina]\nprotocol=RDP\nserver=desk.example:3390\n"
                        f"username={account}\ndomain=Example\npassword={marker}\n")
        return path

    def store(path, password):
        command = ["secret-tool", "store", "--label=Generated RUWAC credential acceptance",
                   "xdg:schema", "org.remmina.Password", "filename", str(path), "key", "password"]
        result = sp.run(command, input=password, env=env, capture_output=True, timeout=10)
        assert result.returncode == 0, "Generated credential storage failed."

    def read(path, target):
        # Exercise the shipped SSH-shell fallback which finds the same user's runtime bus.
        caller = {name: value for name, value in env.items() if name != "DBUS_SESSION_BUS_ADDRESS"}
        request = {"version": 1, "path": str(path), "target": target}
        process = sp.run([sys.executable, "-B", sys.argv[1]], input=json.dumps(request).encode(),
                         env=caller, capture_output=True, timeout=10)
        assert process.returncode == 0 and not process.stderr, "Secret reader process failed."
        return json.loads(process.stdout)

    eligible = profile("valid")
    missing = profile("missing")
    other = profile("other", account="other")
    stale = profile("stale", marker="GENERATED-CIPHERTEXT")
    symlink = root / "linked.remmina"
    symlink.symlink_to(eligible.name)
    expected = (secrets.token_urlsafe(24) + " λ漢").encode()
    store(eligible, expected)
    store(other, secrets.token_urlsafe(24).encode())
    store(stale, secrets.token_urlsafe(24).encode())
    target = {"protocol": "RDP", "host": "desk.example", "port": 3390, "account": "fixture", "domain": "Example"}
    allowed = read(eligible, target)
    assert allowed.keys() == {"version", "password"} and allowed["version"] == 1
    assert hashlib.sha256(allowed["password"].encode()).digest() == hashlib.sha256(expected).digest()
    cases = {
        missing: "keyring-locked-or-missing",
        other: "endpoint-changed",
        stale: "not-in-keyring",
        symlink: "profile-unavailable",
    }
    for path, error in cases.items():
        assert read(path, target) == {"version": 1, "error": error}, f"Incorrect refusal for {path.stem}."
    assert read(eligible, {**target, "port": 3389}) == {"version": 1, "error": "endpoint-changed"}
    packages = sp.check_output(["rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}\\n",
                                "dbus-daemon", "gnome-keyring", "libsecret"], text=True).splitlines()
    print(json.dumps({"status": "passed", "distribution": "fedora-44", "packages": packages,
                      "private_runtime_bus": True, "exact_generated_unicode_password": True,
                      "refused": [*cases.values(), "different-port"]}))
PYTHON
