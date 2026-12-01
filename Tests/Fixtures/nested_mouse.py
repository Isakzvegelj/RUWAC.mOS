#!/usr/bin/env python3
"""Replay the primary nested mouse contract with the packaged terminal client."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import struct
import subprocess
import sys
import tempfile
import termios
import time

from private_daemon import daemon
from protocol import Client, eventually


@contextmanager
def attached_tui(binary, endpoint, session, environment):
    master, slave = pty.openpty()
    process = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = subprocess.Popen(
            [binary, "--socket", endpoint, "attach", "--session", session],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True, env=environment,
        )
        yield master
        os.write(master, b"\x01d")
        deadline = time.monotonic() + 5
        while process.poll() is None and time.monotonic() < deadline:
            # Final redraws and restoration escapes must drain before exit.
            read_output(master, 0.05)
        assert process.poll() == 0, "Mouse fixture could not detach the TUI"
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(slave)
        os.close(master)


def read_output(master, seconds=0.8):
    deadline = time.monotonic() + seconds
    chunks = []
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.05)[0]:
            data = os.read(master, 65536)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def screen_rows(raw):
    text = raw.decode(errors="replace")
    matches = re.finditer(r"\x1b\[(\d+);1H((?:(?!\x1b\[\d+;1H).)*)", text, re.S)
    return {int(match[1]): re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", match[2]) for match in matches}


def press(master, *arguments):
    os.write(master, b"\x15" + shlex.join(map(str, arguments)).encode() + b"\r")


def read_log(path):
    return path.read_bytes() if path.exists() else b""


def verify(binary, root):
    checks = []
    environment = {**os.environ, "HOME": str(root), "TERM": "xterm-256color",
                   "SHELL": "/bin/sh", "ENV": "", "BASH_ENV": "", "PS1": "$ "}
    wheel_up = b"\x1b[<64;10;10M"
    middle_click = b"\x1b[<1;5;5M\x1b[<1;5;5m"
    agent = root / "codex"
    agent_source = Path(__file__).with_name("nested_mouse_agent.c.txt")
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-x", "c", str(agent_source), "-o", str(agent)],
                   check=True, timeout=30)
    logger = root / "mouse.py"
    logger.write_text(r"""import atexit, os, sys, termios, tty
with open(sys.argv[1], "ab", buffering=0) as log:
    atexit.register(termios.tcsetattr, 0, termios.TCSANOW, termios.tcgetattr(0))
    tty.setraw(0)
    os.write(1, b'\x1b[?1000h\x1b[?1006hMOUSE_READY')
    while data := os.read(0, 256):
        if b'q' in data:
            break
        log.write(data)
""", encoding="utf-8")
    mouse_log = root / "mouse.log"
    agent_log = root / "agent.log"
    shell_paste = root / "shell-paste"
    with daemon(binary, root / "d", environment=environment) as endpoint, Client(endpoint) as peer:
        initial = peer.call("session.create", {"name": "Mouse fixture", "argv": ["/bin/sh", "-i"]})
        session, pane = initial["session"], initial["pane"]

        def capture():
            return peer.call("pane.capture", {"pane": pane, "lines": 400})["text"]

        def copied():
            return peer.call("buffer.get", {"session": session})["text"].strip()

        with attached_tui(binary, endpoint, session, environment) as master:
            assert b"\x1b[?1002h" in read_output(master, 1.5)
            checks.append("shell-pane-requests-drag-and-wheel-reports")
            os.write(master, b"i=1; while [ $i -le 200 ]; do printf 'line-%03d\\n' \"$i\"; i=$((i+1)); done\r")
            eventually(lambda: "line-200" in capture())
            read_output(master)

            os.write(master, wheel_up * 20)
            older = screen_rows(read_output(master))
            numbers = [int(n) for line in older.values() for n in re.findall(r"line-(\d+)", line)]
            assert numbers and min(numbers) < 150
            checks.append("wheel-up-opens-scrollback-at-older-lines")
            os.write(master, b"\x1b[<65;10;10M" * 40)
            live = read_output(master)
            assert b"\x1b[2J" in live or b"line-200" in live
            checks.append("wheel-down-returns-to-live-view")

            # All the history labels are eight bytes. The shell can read a
            # complete paste without waiting for a separate, racing Enter key.
            shell_read = r'''
printf '%s%s\n' SHELL_ PASTE_READY
IFS= read -r -n 8 pasted && printf '%s' "$pasted" > "$1"
'''
            press(master, "/bin/bash", "--noprofile", "--norc", "-c", shell_read, "fixture", shell_paste)
            eventually(lambda: "SHELL_PASTE_READY" in capture())
            os.write(master, wheel_up * 20)
            visible = screen_rows(read_output(master))
            target = next(((row, word[0]) for row, line in sorted(visible.items())
                           if (word := re.match(r"line-\d+", line.strip()))), None)
            assert target is not None, "No history row available for selection"
            row, word = target
            os.write(master, f"\x1b[<0;1;{row}M\x1b[<32;{len(word)};{row}M\x1b[<0;{len(word)};{row}m".encode())
            eventually(lambda: copied() == word)
            checks.append("drag-selects-into-session-buffer")
            os.write(master, middle_click)
            output = bytearray()

            def shell_received():
                # The TUI must be able to finish its redraw and send the
                # outer selection query while the observer waits for paste.
                output.extend(read_output(master, 0.05))
                return read_log(shell_paste) == word.encode()

            try:
                eventually(shell_received)
            except AssertionError:
                print(json.dumps({
                    "phase": "shell-middle-paste",
                    "selection_query_sent": b"\x1b]52;p;?\x07" in output,
                    "received_bytes": len(read_log(shell_paste)),
                    "expected_bytes": len(word.encode()),
                    "session_selection_matches": copied() == word,
                    "shell_ready_seen": "SHELL_PASTE_READY" in capture(),
                    "shell_echoed_selection": capture().rstrip().endswith(word),
                }), file=sys.stderr)
                raise
            checks.append("middle-click-pastes-session-buffer")

            press(master, sys.executable, logger, mouse_log)
            eventually(lambda: "MOUSE_READY" in capture())
            assert b"\x1b[?1002l\x1b[?1003l\x1b[?1000h" in read_output(master)
            os.write(master, b"\x1b[<64;7;5M")
            eventually(lambda: b"\x1b[<64;7;" in read_log(mouse_log))
            checks.append("mouse-program-receives-wheel-in-pane-coordinates")
            offset = len(read_log(mouse_log))
            os.write(master, middle_click)
            eventually(lambda: word.encode() in read_log(mouse_log)[offset:])
            assert b"\x1b[<1;" not in read_log(mouse_log)[offset:]
            checks.append("middle-click-pastes-into-mouse-program-without-forwarding-the-button")
            os.write(master, b"q")
            eventually(lambda: capture().rstrip().endswith("$"))

            press(master, agent, agent_log)
            eventually(lambda: "AGENT_READY" in capture())
            probe = peer.call("agent.probe", {"pane": pane})
            assert probe["adapter"] == "codex" and probe["process_detected"], probe
            assert b"\x1b[?1003h" in read_output(master)
            os.write(master, b"\x1b[<0;1;3M\x1b[<32;5;3M\x1b[<32;9;3M\x1b[<0;9;3m")
            eventually(lambda: copied() == "AGENTWORD")
            seen = read_log(agent_log)
            assert b"\x1b[<0;" not in seen and b"\x1b[<32;" not in seen
            checks.append("agent-pane-drag-selects-in-client-not-in-agent")
            os.write(master, b"\x1b[<0;4;6M\x1b[<0;4;6m")
            eventually(lambda: all(button in read_log(agent_log)
                                   for button in (b"\x1b[<0;4;6M", b"\x1b[<0;4;6m")))
            checks.append("agent-pane-plain-click-still-reaches-agent")
            os.write(master, b"\x1b[<64;7;5M")
            eventually(lambda: b"\x1b[<64;7;5M" in read_log(agent_log))
            checks.append("agent-pane-wheel-still-reaches-agent")
            offset = len(read_log(agent_log))
            os.write(master, middle_click)
            eventually(lambda: b"AGENTWORD" in read_log(agent_log)[offset:])
            assert b"\x1b[<1;" not in read_log(agent_log)[offset:]
            checks.append("agent-pane-middle-click-pastes-the-selection")
            os.write(master, b"q")
            eventually(lambda: "AGENT_READY" not in capture())
    print(json.dumps({"id": "TUI-NESTED-MOUSE", "checks": checks}))


if __name__ == "__main__":
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwmouse-", dir=short_tmp) as directory:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(directory).resolve())
