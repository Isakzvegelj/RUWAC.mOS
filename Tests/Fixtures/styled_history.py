#!/usr/bin/env python3
"""Protect the primary nested terminal wheel history contract on macOS."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from protocol import Client, eventually


MARKER = "OLD_HISTORY_COLOR PLAIN_NEIGHBOR"
READY = "RUWAC_RECEIVER_READY"


@contextmanager
def daemon(binary, directory):
    directory.mkdir(mode=0o700)
    endpoint = directory / "control.sock"
    env = {
        **os.environ,
        "XDG_CONFIG_HOME": str(directory / "config"),
        "XDG_DATA_HOME": str(directory / "data"),
        "XDG_CACHE_HOME": str(directory / "cache"),
        "XDG_RUNTIME_DIR": str(directory),
        "RUWAC_STATE_FILE": str(directory / "history.json"),
        "TERM": "xterm-256color",
    }
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        Path(env[key]).mkdir(mode=0o700)
    with (directory / "daemon.log").open("wb") as log:
        process = subprocess.Popen(
            [str(binary), "--socket", str(endpoint), "serve"],
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            eventually(endpoint.is_socket)
            with Client(endpoint) as client:
                assert client.call("health")["ok"]
            yield endpoint
        finally:
            if process.poll() is None:
                try:
                    with Client(endpoint) as client:
                        client.call("daemon.stop")
                    process.wait(timeout=5)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)


def verify(binary, history_engine, allow_unstyled=False):
    with tempfile.TemporaryDirectory(prefix="rwstyles-", dir="/private/tmp") as directory:
        root = Path(directory)
        writer = root / "history-writer.py"
        writer.write_text(
            "import os, tty\n"
            "tty.setraw(0)\n"
            r"os.write(1, b'\x1b[38;2;23;145;201;48;5;17;1mOLD_HISTORY_COLOR\x1b[0m PLAIN_NEIGHBOR\r\n')" "\n"
            "for i in range(36):\n"
            r"    os.write(1, ('output-%02d\r\n' % i).encode())" "\n"
            r"os.write(1, b'RUWAC_RECEIVER_READY\r\n')" "\n"
            "while os.read(0, 4096):\n"
            "    pass\n",
            encoding="utf-8",
        )
        with daemon(history_engine, root / "inner") as inner, daemon(binary, root / "outer") as outer:
            with Client(inner) as host:
                styled = host.call("capabilities").get("history_style_encoding") == "runs-v1"
                assert styled or allow_unstyled, "Packaged engine must advertise styled history"
                session = host.call("session.create", {
                    "name": "Styled history", "argv": [sys.executable, str(writer)],
                })
                host.call("pane.wait", {"pane": session["pane"], "contains": READY, "timeout_ms": 10_000})
            with Client(outer) as terminal:
                tab = terminal.call("session.create", {"name": "Nested terminal", "argv": [
                    str(binary), "--socket", str(inner), "attach", "--session", session["session"]
                ]})
                terminal.call("session.attach", {"session": tab["session"], "rows": 24, "cols": 80})

                def grid():
                    return terminal.call("client.render")["panes"][0]["grid"]

                def cells_with(prefix, screen):
                    return next(
                        (cells for cells in screen["cells"] if "".join(c[0] for c in cells).startswith(prefix)),
                        None,
                    )

                def ready():
                    screen = grid()
                    return screen["mouse"] and cells_with(READY, screen)

                eventually(ready, timeout=10)
                assert cells_with(MARKER, grid()) is None, "The test row must start offscreen"
                for _ in range(12):
                    terminal.call("client.input", {
                        "pane": tab["pane"], "kind": "mouse", "text": "",
                        "mouse_event": {"button": 64, "x": 10, "y": 10, "release": False},
                    })
                eventually(lambda: cells_with(MARKER, grid()), timeout=10)
                cells = cells_with(MARKER, grid())
                expected = [[23, 145, 201], 17, True] if styled else [256, 257, False]
                assert cells[0][2:5] == expected, f"Unexpected historical cell style: {cells[0][2:5]}"
                assert cells[18][2:5] == [256, 257, False], f"History color leaked: {cells[18][2:5]}"
    print(json.dumps({
        "id": "TUI-NESTED-WHEEL-STYLED-HISTORY",
        "packaged_cli_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "history_engine_sha256": hashlib.sha256(history_engine.read_bytes()).hexdigest(),
        "history_style_mode": "runs-v1" if styled else "plain fallback",
        "neighbor_plain": True,
    }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--history-engine", type=Path)
    arguments = parser.parse_args()
    verify(arguments.binary.resolve(), (arguments.history_engine or arguments.binary).resolve(),
           allow_unstyled=arguments.history_engine is not None)
