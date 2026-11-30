#!/usr/bin/env python3
"""Protect the packaged COPR helper against unprivileged DNF5 state failures."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

REPO = "copr:copr.fedorainfracloud.org:zvegelj:ruwac"


def exercise(helper, *, restricted, result, desktop=True, sudo_status=0):
    with tempfile.TemporaryDirectory(prefix="ruwac-copr-") as temporary:
        root = Path(temporary)
        (root / "os-release").write_text("ID=fedora\n")
        (root / "distribution").write_text('{"kind":"distribution"}\n')
        state = root / "packages.toml"
        state.write_text("")
        state.chmod(0 if restricted else 0o644)
        assert os.access(state, os.R_OK) == (not restricted), "Run the COPR fixture as a normal user."
        setup = root / "setup.sh"
        source = helper.read_text().replace("/etc/os-release", str(root / "os-release"))
        source = source.replace("/usr/share/ruwac/rpm-installation.json", str(root / "distribution"))
        setup.write_text(source.replace("/usr/lib/sysimage/libdnf5", str(root)))
        commands = {
            "uname": "printf 'Linux\\n'",
            "rpm": f"exit {0 if desktop else 1}",
            "systemctl": "exit 1",
            "sudo": f"if [ {sudo_status} -ne 0 ]; then exit {sudo_status}; fi; "
                    'export FIXTURE_PRIVILEGED=1; exec "$@"',
            "dnf": f'''case "$*" in
                *repolist*) printf 'fedora\\nupdates\\nthird-party\\n';;
                *check-upgrade*)
                    if [ ! -r {shlex.quote(str(state))} ] && [ "${{FIXTURE_PRIVILEGED:-}}" != 1 ]; then
                        echo 'generated DNF5 permission error' >&2; exit 1
                    fi
                    exit {result};;
                *upgrade*) test "${{FIXTURE_PRIVILEGED:-}}" = 1;;
                *) exit 2;;
              esac''',
        }
        calls = root / "calls"
        for name, body in commands.items():
            stub = root / name
            stub.write_text(f'#!/bin/sh\nprintf \'%s %s\\n\' {name} "$*" >> {shlex.quote(str(calls))}\n{body}\n')
            stub.chmod(0o700)
        env = {**os.environ, "PATH": str(root) + ":/usr/bin:/bin"}
        env.pop("FIXTURE_PRIVILEGED", None)
        run = subprocess.run(["/bin/bash", str(setup), "ruwac", "unused-fixture"], env=env,
                             text=True, capture_output=True, timeout=15)
        return run.returncode, calls.read_text().splitlines()


def verify(helper):
    for restricted in (False, True):
        for result, expected in ((0, 0), (100, 0), (1, 2)):
            code, calls = exercise(helper, restricted=restricted, result=result)
            assert code == expected, (restricted, result, calls)
            query = next(row for row in calls if row.startswith("dnf ") and "check-upgrade" in row)
            assert query.endswith("ruwac ruwac-desktop")
            assert f"--repo={REPO} --setopt={REPO}.skip_if_unavailable=0" in query
            assert any(row.startswith("sudo ") and "check-upgrade" in row for row in calls) == restricted
            upgrades = [row for row in calls if row.startswith("sudo ") and " upgrade " in row]
            assert len(upgrades) == (1 if result == 100 else 0), calls
            if upgrades:
                assert "--repo=fedora --repo=updates" in upgrades[0]
                assert "--repo=third-party" not in upgrades[0]
    code, calls = exercise(helper, restricted=True, result=100, sudo_status=1)
    assert code == 2 and not any(" upgrade " in row for row in calls), calls
    code, calls = exercise(helper, restricted=False, result=100, desktop=False)
    assert code == 0 and all("ruwac-desktop" not in row for row in calls if row.startswith("dnf ")), calls
    print("Verified packaged COPR helper with readable/restricted DNF5 state, both package scopes, and refused elevation.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
