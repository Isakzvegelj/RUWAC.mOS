#!/usr/bin/env python3
"""Protect the primary nested terminal wheel history contract on macOS."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from private_daemon import daemon
from protocol import Client, eventually


MARKER = "OLD_HISTORY_COLOR PLAIN_NEIGHBOR"
READY = "RUWAC_RECEIVER_READY"


def verify(binary, history_engine, allow_unstyled=False):
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwstyles-", dir=short_tmp) as directory:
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
