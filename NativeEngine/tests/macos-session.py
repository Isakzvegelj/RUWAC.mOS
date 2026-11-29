#!/usr/bin/env python3
"""Verify one private macOS engine, terminal lifetime, and real PTY output."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time


def verify(engine):
    with tempfile.TemporaryDirectory(prefix="ruwac-engine-", dir="/private/tmp") as temporary:
        root = Path(temporary)
        endpoint = root / "test.sock"
        environment = {**os.environ, "RUWAC_STATE_FILE": str(root / "history.json"),
                       "XDG_RUNTIME_DIR": temporary, "TERM": "xterm-256color"}
        cli = [engine, "--socket", str(endpoint)]

        def run(*arguments):
            return subprocess.run(cli + list(arguments), env=environment, capture_output=True, text=True,
                                  check=True, timeout=10).stdout

        def rpc(method, parameters=None):
            value = json.loads(run("rpc", method, "--params", json.dumps(parameters or {})))
            return value["result"]

        run("start")
        session = None
        try:
            created = rpc("session.create", {"name": "macOS fixture", "argv": ["/bin/sh", "-c",
                "printf 'RUWAC private PTY fixture\\n'; while IFS= read -r word; do printf 'received <%s>\\n' \"$word\"; done"]})
            session, pane = created["session"], created["pane"]
            process = rpc("pane.list", {"session": session})[0]["pid"]
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                captured = rpc("pane.capture", {"pane": pane, "lines": 200})
                if "RUWAC private PTY fixture" in captured["text"]:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("No output from the generated terminal")

            for _ in range(2):
                master, slave = pty.openpty()
                attachment = subprocess.Popen(cli + ["attach", "--session", session, "--viewer"],
                                              stdin=slave, stdout=slave, stderr=slave, env=environment)
                os.close(slave)
                try:
                    time.sleep(0.25)
                    assert attachment.poll() is None, "TUI did not attach to the existing PTY"
                    if select.select([master], [], [], 1)[0]:
                        assert os.read(master, 16_384), "TUI sent no terminal frame"
                    os.write(master, b"\x01d")
                    try:
                        attachment.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
                finally:
                    # Closing the Mac view closes the master before waiting,
                    # which also wakes any in-flight TUI read on the slave.
                    os.close(master)
                    if attachment.poll() is None:
                        attachment.terminate()
                        try:
                            attachment.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            attachment.kill()
                            attachment.wait(timeout=5)
                still_running = rpc("pane.list", {"session": session})[0]
                assert not still_running["ended"] and still_running["pid"] == process
            info = rpc("job.query", {"pane": pane})
            assert info
            print("Verified a private macOS daemon, real PTY output, and two reattachments to the same process")
        finally:
            if session:
                run("kill-session", session)
            rpc("daemon.stopIfIdle")


if __name__ == "__main__":
    verify(sys.argv[1])
