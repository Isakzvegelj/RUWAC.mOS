"""Run an isolated OpenSSH authorization fixture using generated keys."""
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import time


def main(root):
    account = pwd.getpwuid(os.getuid()).pw_name
    host, existing, selected = (root / name for name in ("host", "existing", "selected key"))
    for key in (host, existing, selected):
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-C", "LOCAL-KEY-COMMENT-FIXTURE", "-f", str(key)], check=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    known = root / "known"
    known.write_text(f"[127.0.0.1]:{port} " + " ".join(host.with_suffix(".pub").read_text().split()[:2]) + "\n")

    home = root / "home"
    ssh = home / ".ssh"
    ssh.mkdir(parents=True, mode=0o700)
    authorizations = ssh / "authorized_keys"
    runner = root / "authorize"
    runner.write_text("""#!/usr/bin/env python3
import os
import pwd
import shlex
from pathlib import Path
from types import SimpleNamespace
command = shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
if command == ["true"]:
    raise SystemExit(0)
if command[:3] != ["python3", "-I", "-c"] or len(command) != 7:
    raise SystemExit(1)
user = pwd.getpwuid(os.geteuid())
home = Path(__file__).parent / "home"
namespace = {"__name__": "fixture"}
exec(compile(command[3], "<fixture-ssh-command>", "exec"), namespace)
fixture_user = SimpleNamespace(pw_name=user.pw_name, pw_uid=user.pw_uid, pw_dir=str(home))
namespace["pwd"] = SimpleNamespace(getpwuid=lambda uid: fixture_user)
namespace["main"](command[4:])
""")
    runner.chmod(0o700)
    initial = f'command="{runner}",restrict ' + existing.with_suffix(".pub").read_text().strip()
    authorizations.write_text(initial)
    authorizations.chmod(0o600)
    (root / "original").write_text(initial)

    config = root / "sshd.conf"
    config.write_text(f"""Port {port}
ListenAddress 127.0.0.1
PidFile {root}/pid
HostKey {host}
AuthorizedKeysFile {authorizations}
AllowUsers {account}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
PermitTTY yes
ForceCommand {runner}
PrintMotd no
""")
    (root / "client").write_text(f"""Host authorization-fixture
  HostName 127.0.0.1
  Port {port}
  User {account}
  IdentityFile "{existing}"
""")
    (root / "endpoint").write_text(f"{account}\n{port}\n")
    with (root / "server.log").open("wb") as log:
        server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
                                  stdout=log, stderr=log)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("The SSH authorization fixture exited.")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.025)
            else:
                raise RuntimeError("The SSH authorization fixture did not become ready.")
            (root / "ready").touch()
            while not (root / "stop").exists():
                time.sleep(0.2)
        finally:
            server.terminate()
            server.wait(timeout=5)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
