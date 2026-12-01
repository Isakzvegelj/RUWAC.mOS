#!/usr/bin/env python3
"""Check the bundled persistent launcher against one daemon with real PTYs."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shlex
import struct
import subprocess
import sys
import tempfile
import termios
import time

from protocol import Client, eventually


PROVIDER = """\
import json, os, sys, tty
from pathlib import Path

name = sys.argv[1]
receipt = Path(sys.argv[2]) / (name + ".json")
with receipt.open("x") as stream:
    json.dump({"argv": sys.argv[3:], "pid": os.getpid()}, stream)
tty.setraw(0)
os.write(1, ("GENERATED " + name + " READY\\r\\n").encode())
while os.read(0, 4096):
    pass
"""


def drain_until_exit(process, master, timeout):
    deadline = time.monotonic() + timeout
    while process.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("The provider's TUI did not detach before the deadline")
        # A TUI may write its final redraw and terminal reset before exiting.
        # Keep reading so it can finish even when the PTY output queue fills.
        if select.select([master], [], [], min(0.1, remaining))[0]:
            os.read(master, 65_536)
    return process.returncode


@contextmanager
def attach(launcher, engine, socket, provider, command, env, ready):
    master, slave = pty.openpty()
    process = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        process = subprocess.Popen([sys.executable, launcher, engine, socket, provider, command, "fixture-agents"],
                                   stdin=slave, stdout=slave, stderr=slave, start_new_session=True, env=env)
        output = bytearray()
        deadline = time.monotonic() + 10
        while ready not in output:
            assert process.poll() is None and time.monotonic() < deadline, output[-2000:]
            if select.select([master], [], [], 0.1)[0]:
                output.extend(os.read(master, 65_536))
        yield
        os.write(master, b"\x01d")
        assert drain_until_exit(process, master, timeout=8) == 0, "The provider's TUI did not detach successfully"
    finally:
        os.close(master)
        os.close(slave)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def verify(engine, launcher):
    with tempfile.TemporaryDirectory(prefix="ruwac-agent-") as work:
        root = Path(work).resolve()
        staging = root / "commands"
        staging.mkdir(mode=0o700)

        def executable(name, text):
            path = staging / name
            path.write_text("#!/bin/sh\n" + text)
            path.chmod(0o700)

        # Exercise the launcher's requested shell and arguments without reading a runner's profiles.
        executable("bash", 'test "$#" = 2 && test "$1" = -lic || exit 2\n'
                           'exec /bin/bash --noprofile --norc -c "$2"\n')
        generated = root / "provider.py"
        generated.write_text(PROVIDER)
        for name in ("codex", "claude"):
            executable(name, f'exec {shlex.join([sys.executable, str(generated), name, str(root)])} "$@"\n')
        socket = root / "engine.sock"
        environment = {"PATH": str(staging) + os.pathsep + os.defpath, "TERM": "xterm-256color",
                       "XDG_RUNTIME_DIR": str(root), "RUWAC_STATE_FILE": str(root / "state.json")}
        daemon = subprocess.Popen([engine, "--socket", socket, "serve"], cwd=root, env=environment,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            eventually(socket.is_socket)
            with Client(socket) as admin:
                def inspect(session, provider):
                    windows = admin.call("window.list", {"session": session})
                    window, = [row for row in windows if row["name"] == provider]
                    pane, = [row for row in admin.call("pane.list", {"session": session})
                             if row["window"] == window["id"]]
                    assert not pane["ended"]
                    return pane["id"], pane["pid"]

                def record(provider, argv, pid):
                    started = json.loads((root / (provider + ".json")).read_text())
                    assert started == {"argv": argv, "pid": pid}, started

                with attach(launcher, engine, socket, "codex", "exec codex resume --all", environment,
                            b"GENERATED codex READY"):
                    session, = admin.call("session.list")
                    assert session["name"] == "fixture-agents"
                    sid = session["id"]
                    original = inspect(sid, "codex")
                    record("codex", ["resume", "--all"], original[1])
                assert inspect(sid, "codex") == original
                with attach(launcher, engine, socket, "codex", "exit 41", environment, b"GENERATED codex READY"):
                    assert inspect(sid, "codex") == original
                    assert len(admin.call("window.list", {"session": sid})) == 1

                with attach(launcher, engine, socket, "claude", "exec claude --resume", environment,
                            b"GENERATED claude READY"):
                    second = inspect(sid, "claude")
                    record("claude", ["--resume"], second[1])
                    assert second[0] != original[0] and second[1] != original[1]
                    assert inspect(sid, "codex") == original
                assert inspect(sid, "claude") == second
                assert inspect(sid, "codex") == original
                assert [row["id"] for row in admin.call("session.list")] == [sid]
                assert len(admin.call("window.list", {"session": sid})) == 2
            print("Generated Codex and Claude resume commands reached separate real PTYs in one session.")
            print("Detaching and reopening kept both pane IDs and provider PIDs unchanged.")
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)


if __name__ == "__main__":
    verify(*(Path(value).resolve(strict=True) for value in sys.argv[1:]))
