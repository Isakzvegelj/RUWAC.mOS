"""Primary C05/C06/C11 exercised against the packaged TUI and a real PTY."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import threading

from private_daemon import daemon
from protocol import Client, eventually
from tui_startup import FIRST_GRID, terminal_restored


@contextmanager
def attachment(binary, endpoint, session, environment):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        settings = termios.tcgetattr(slave)
        process = subprocess.Popen([binary, "--socket", endpoint, "attach", "--session", session],
                                   stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                                   env=environment)
        ready, stop = threading.Event(), threading.Event()

        def drain():
            tail = b""
            while not stop.is_set():
                if select.select([master], [], [], 0.1)[0]:
                    chunk = os.read(master, 65536)
                    if not chunk:
                        return
                    if not ready.is_set():
                        data = tail + chunk
                        if FIRST_GRID in data:
                            ready.set()
                        tail = data[-len(FIRST_GRID):]

        reader = threading.Thread(target=drain)
        reader.start()
        try:
            assert ready.wait(8) and process.poll() is None, "Missing initial TUI grid"
            yield process, master
            assert process.poll() is not None, "TUI outlived its requested exit"
            if process.returncode == 0:
                assert terminal_restored(slave, settings), "Graceful detach left changed terminal settings"
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            stop.set()
            reader.join()
    finally:
        os.close(slave)
        os.close(master)


def verify(binary):
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwinput-", dir=short_tmp) as temporary:
        root = Path(temporary)
        receiver = Path(__file__).resolve().parent / "primary/receiver.py"
        first, second = root / "first", root / "second"
        shell = root / "generated-shell"
        shell.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, str(receiver), str(second)]) + "\n")
        shell.chmod(0o700)
        environment = {"PATH": os.defpath, "TERM": "xterm-256color", "SHELL": str(shell),
                       "HOME": str(root), "XDG_CONFIG_HOME": str(root / "config")}
        with daemon(binary, root / "engine", environment=environment) as endpoint, Client(endpoint) as peer:
            session = peer.call("session.create", {"name": "Input", "argv": [sys.executable, str(receiver), str(first)]})
            sid, pane = session["session"], session["pane"]
            peer.call("pane.wait", {"pane": pane, "contains": "RUWAC_RECEIVER_READY", "timeout_ms": 5000})
            peer.call("session.attach", {"session": sid, "rows": 24, "cols": 80})
            pid = peer.call("pane.list", {"session": sid})[0]["pid"]
            expected = b""

            def mouse():
                return peer.call("client.input", {"pane": pane, "kind": "mouse", "text": "",
                                 "mouse_event": {"button": 0, "x": 1, "y": 2, "release": False}})

            def mode(marker, key, enabled):
                nonlocal expected
                peer.call("pane.sendText", {"pane": pane, "text": marker})
                expected += marker.encode()
                eventually(lambda: first.read_bytes() == expected and
                           peer.call("client.render")["panes"][0]["grid"][key] is enabled)

            assert mouse()["discarded"] == "mouse disabled"
            mode("/mouse-on/", "mouse", True)
            mouse()
            expected += b"\x1b[<0;1;2M"
            eventually(lambda: first.read_bytes() == expected)
            mode("/mouse-off/", "mouse", False)
            assert mouse()["discarded"] == "mouse disabled"
            mode("/paste-on/", "bracketed_paste", True)
            with attachment(binary, endpoint, sid, environment) as (tui, master):
                pasted = b"\x1b[200~literal\x01d\t\n\x1b[201~"
                os.write(master, pasted)
                expected += pasted
                eventually(lambda: first.read_bytes() == expected)
                assert tui.poll() is None, "Prefix bytes inside paste detached the client"
                tui.kill()
                assert tui.wait(timeout=5) == -signal.SIGKILL

            with attachment(binary, endpoint, sid, environment) as (tui, master):
                os.write(master, b"\x01a\x01a")
                expected += b"\x01\x01"
                eventually(lambda: first.read_bytes() == expected)
                os.write(master, b"\x01c")
                eventually(second.exists)
                os.write(master, b"NEW")
                eventually(lambda: second.read_bytes() == b"NEW")
                os.write(master, b"\x01pORIGINAL")
                expected += b"ORIGINAL"
                eventually(lambda: first.read_bytes() == expected)
                os.write(master, b"\x01nAGAIN")
                eventually(lambda: second.read_bytes() == b"NEWAGAIN")
                os.write(master, b"\x01d")
                assert tui.wait(timeout=5) == 0
            windows = peer.call("window.list", {"session": sid})
            assert len(windows) == 2 and session["window"] in {row["id"] for row in windows}
            original, = [row for row in peer.call("pane.list", {"session": sid}) if row["id"] == pane]
            assert original["pid"] == pid and not original["ended"] and first.read_bytes() == expected
            os.kill(pid, 0)
    print("C05 mouse mode and literal bracketed paste, C06 SIGKILL and reattach, C11 prefix routing passed")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
