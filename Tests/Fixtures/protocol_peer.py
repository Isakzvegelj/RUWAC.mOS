"""Cross-account checks for the disposable protocol daemon."""

from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys


# The child needs no checkout access and receives only a generated local path.
PEER_CHECK = """
import errno
import os
import socket
import sys

endpoint, uid = sys.argv[1:]
if os.getuid() != int(uid) or os.geteuid() != int(uid):
    raise SystemExit("Unexpected peer identity")
with socket.socket(socket.AF_UNIX) as stream:
    stream.settimeout(4)
    try:
        stream.connect(endpoint)
    except PermissionError as error:
        if error.errno != errno.EACCES:
            raise
        print("filesystem-refused")
    else:
        try:
            if stream.recv(1) != b"":
                raise SystemExit("Unexpected data from the daemon")
        except ConnectionResetError:
            pass
        print("peer-refused")
"""


@contextmanager
def temporary_mode(path, mode):
    prior = stat.S_IMODE(path.stat().st_mode)
    path.chmod(mode)
    try:
        yield
    finally:
        path.chmod(prior)


def verify_separate_account(endpoint, request, daemon):
    sudo = shutil.which("sudo")
    uid = pwd.getpwnam("nobody").pw_uid
    if not sudo or os.geteuid() in (0, uid) or uid == 0:
        raise RuntimeError("The disposable fixture requires two distinct non-root accounts.")

    command = [sudo, "-n", "-u", "nobody", "--", str(Path(sys.executable).resolve()), "-I", "-B", "-c",
               PEER_CHECK, str(endpoint), str(uid)]

    def observed(expected):
        result = subprocess.run(command, capture_output=True, text=True, timeout=8)
        if result.returncode or result.stdout.strip() != expected:
            raise RuntimeError(f"The separate-account fixture did not establish {expected}.")

    original = endpoint.lstat()
    observed("filesystem-refused")
    # Temporarily permit reaching only this generated fixture socket. A
    # successful transport connection must still close before a protocol reply.
    with temporary_mode(endpoint.parent, 0o711), temporary_mode(endpoint, 0o666):
        observed("peer-refused")
        assert request("health")["pid"] == daemon.pid

    restored = endpoint.lstat()
    assert (restored.st_dev, restored.st_ino) == (original.st_dev, original.st_ino)
    assert restored.st_mode == original.st_mode
    assert stat.S_IMODE(endpoint.parent.stat().st_mode) == 0o700
    assert request("health")["pid"] == daemon.pid
    print("C07 the separate account is refused by both the private directory and the daemon peer UID check")
