#!/usr/bin/env python3
"""Protect the packaged COPR helper against unprivileged DNF5 state failures."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

REPO = "copr:copr.fedorainfracloud.org:zvegelj:apps"
LEGACY = "copr:copr.fedorainfracloud.org:zvegelj:ruwac"


def exercise(helper, *, restricted, result, desktop=True, sudo_status=0,
             enabled=("fedora", "updates", "third-party", REPO), timer=False, plugin=True,
             marked=True, installed=True, write_marker=True):
    with tempfile.TemporaryDirectory(prefix="ruwac-copr-") as temporary:
        root = Path(temporary)
        (root / "os-release").write_text("ID=fedora\n")
        marker = root / "distribution"
        if marked:
            marker.write_text('{"kind":"distribution"}\n')
        state = root / "packages.toml"
        state.write_text("")
        state.chmod(0 if restricted else 0o644)
        assert os.access(state, os.R_OK) == (not restricted), "Run the COPR fixture as a normal user."
        setup = root / "setup.sh"
        source = helper.read_text().replace("/etc/os-release", str(root / "os-release"))
        source = source.replace("/usr/share/ruwac/rpm-installation.json", str(root / "distribution"))
        source = source.replace("/usr/lib/sysimage/libdnf5", str(root))
        setup.write_text(source.replace("/usr/bin/ruwac update", "ruwac update"))
        repo_output = shlex.quote("\n".join(f"{repo}  Synthetic repo" for repo in enabled))
        commands = {
            "uname": "printf 'Linux\\n'",
            "rpm": f'case "$*" in "-q ruwac") exit {0 if installed else 1};; '
                   f'"-q ruwac-desktop") exit {0 if desktop else 1};; *) exit 2;; esac',
            "ruwac": 'test "$*" = update',
            "systemctl": f'exit {0 if timer else 1}',
            "sudo": f"if [ {sudo_status} -ne 0 ]; then exit {sudo_status}; fi; "
                    'export FIXTURE_PRIVILEGED=1; exec "$@"',
            "dnf": f'''case "$*" in
                *repolist*) printf '%s\\n' {repo_output};;
                'copr --help') exit {0 if plugin else 1};;
                *' install '*dnf5-plugins|'-y copr enable zvegelj/apps'|'config-manager setopt '*)
                    test "${{FIXTURE_PRIVILEGED:-}}" = 1;;
                *' install '*|*' reinstall '*)
                    test "${{FIXTURE_PRIVILEGED:-}}" = 1 || exit 1
                    if [ {int(write_marker)} = 1 ]; then
                        echo '{{"kind":"distribution"}}' > {shlex.quote(str(marker))}
                    fi;;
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
    for enabled in ((LEGACY,), (REPO, LEGACY), (REPO,), ()):
        code, calls = exercise(helper, restricted=False, result=100, timer=True,
                               enabled=("rawhide", "third-party", *enabled))
        assert code == 0, calls
        dnf = [row for row in calls if row.startswith("dnf ")]
        enable = "dnf -y copr enable zvegelj/apps"
        query = [row for row in dnf if "check-upgrade" in row]
        assert (enable in dnf) == (REPO not in enabled), calls
        if REPO not in enabled:
            setopt = f"dnf config-manager setopt {REPO}.metadata_expire=300"
            assert dnf.index(enable) < dnf.index(setopt) < dnf.index(query[0]), calls
        assert bool(query) == (enabled != (REPO,)), calls
        if query:
            upgrade, = [row for row in dnf if " upgrade " in row]
            assert "--repo=rawhide" in upgrade and "--repo=third-party" not in upgrade, calls
        assert all(LEGACY not in row for row in dnf), calls
    code, calls = exercise(helper, restricted=False, result=100, enabled=("fedora", LEGACY), sudo_status=1)
    assert code == 2 and not any("check-upgrade" in row or " upgrade " in row for row in calls), calls
    code, calls = exercise(helper, restricted=False, result=0, enabled=(LEGACY, "third-party"))
    assert code == 2 and not any(row.startswith("sudo ") for row in calls), calls
    for installed in (False, True):
        for write_marker in (True, False):
            code, calls = exercise(helper, restricted=False, result=0, marked=False, installed=installed,
                                   enabled=("fedora", LEGACY), plugin=False, write_marker=write_marker)
            assert code == (0 if write_marker else 2), calls
            assert "dnf -y install --repo=fedora dnf5-plugins" in calls, calls
            assert ("ruwac update" in calls) == write_marker, calls
            transaction = " reinstall " if installed else " install "
            packages = [row for row in calls if row.startswith("dnf ") and transaction in row and "dnf5-plugins" not in row]
            assert len(packages) == 1 and f"--repo={REPO}" in packages[0] and LEGACY not in packages[0], calls
    print("Verified shared COPR setup, legacy migration, timer gating, scoped DNF5 transactions and refused elevation.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
