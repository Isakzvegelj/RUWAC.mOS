#!/usr/bin/env python3
"""Exercise Screen and tmux-style commands against an existing daemon and PTY."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from private_daemon import daemon
from protocol import Client, eventually


def verify(binary, engine, root):
    receiver = Path(__file__).with_name("primary") / "receiver.py"
    recorded = root / "input"
    environment = {**os.environ, "HOME": str(root), "SHELL": "/bin/sh"}
    for name in ("RUWAC_SOCKET", "RUWAC_SESSION", "RUWAC_PANE"):
        environment.pop(name, None)
    groups = []
    with daemon(engine, root / "d", environment=environment) as endpoint, Client(endpoint) as peer:
        def run(*options, ok=True):
            result = subprocess.run([binary, "--socket", endpoint, *options], env=environment,
                                    capture_output=True, timeout=10)
            assert (result.returncode == 0) == ok, (options, result.stdout, result.stderr)
            return json.loads(result.stdout)["result"] if ok else None

        daemon_pid = peer.call("health")["pid"]
        listing = peer.call("session.create", {
            "name": "mux-fixture", "argv": [sys.executable, str(receiver), str(recorded)],
        })
        session, window, pane = listing["session"], listing["window"], listing["pane"]
        peer.call("pane.wait", {"pane": pane, "contains": "RUWAC_RECEIVER_READY", "timeout_ms": 5_000})
        initial = run("pane", "list", "--session", session)[0]
        assert any(row["id"] == session for row in run("list-sessions"))
        assert run("has-session", "-t", "mux-fixture")["exists"]
        run("has-session", "-t", "mux-fixtur", ok=False)
        assert run("list-windows", "-t", session)[0]["id"] == window
        groups.append("exact session resolution, discovery and missing-name refusal")

        text = "-n $HOME žółć 🧪\t\n"
        run("send-keys", "-t", pane, "-l", "--", text)
        eventually(lambda: recorded.read_bytes() == text.encode())
        for refused in (("send-keys", "-t", pane, "Enter"),
                        ("send-keys", "-t", pane, "-l", "safe", "-unknown"),
                        ("kill-pane", "-t", "0"), ("kill-pane", "-t", pane, "-a"),
                        ("split-window", "-t", window, "-h", "-v")):
            run(*refused, ok=False)
        assert recorded.read_bytes() == text.encode()
        groups.append("atomic literal input; invalid commands send no partial bytes")

        buffer = "clipboard-like text, no automatic Enter: λ"
        buffer_file = root / "buffer.txt"
        buffer_file.write_text(buffer, encoding="utf-8")
        run("buffer", "set", "-s", session, "-f", buffer_file)
        assert run("buffer", "show", "-s", session)["text"] == buffer
        run("buffer", "set", "--session", session, "--text", "x", "--file", buffer_file, ok=False)
        run("-S", "mux-fixture", "-X", "paste")
        run("-S", "mux-fixture", "-X", "stuff", " literal")
        text += buffer + " literal"
        eventually(lambda: recorded.read_bytes() == text.encode())
        assert run("-S", "mux-fixture", "-X", "info")["active_pane"] == pane
        groups.append("session buffer file/show, Screen paste/stuff and window info")

        split = run("split-window", "-t", window, "-h")["pane"]
        rows = run("pane", "list", "--session", session)
        assert len(rows) == 2 and all(row["cols"] < initial["cols"] and row["rows"] == initial["rows"]
                                      for row in rows)
        run("select-pane", "-t", pane)
        run("kill-pane", "-t", split)
        created = run("new-window", "-t", session, "-n", "second")["window"]
        run("rename-window", "-t", created, "renamed window")
        windows = run("list-windows", "-t", session)
        assert any(row["id"] == created and row["name"] == "renamed window" for row in windows)
        run("select-window", "-t", window)
        assert run("next-window", "-t", session)["selected"] == created
        assert run("last-window", "-t", session)["selected"] == window
        assert run("previous-window", "-t", session)["selected"] == created
        run("window", "select", "-w", window)
        run("window", "rename", "-w", window, "-n", "original renamed")
        run("pane", "select", "-i", pane)
        second = next(row["id"] for row in run("pane", "list", "-s", session) if row["window"] == created)
        run("pane", "close", "-i", second)
        groups.append("split orientation, stable pane/window selection, rename, cycle and closure")

        run("-S", "mux-fixture", "-X", "split", "-v")
        vertical = next(row["id"] for row in run("pane", "list", "-s", session) if row["id"] != pane)
        run("pane", "close", "-i", vertical)
        run("select-pane", "-t", "pane_" + "0" * 32, ok=False)
        assert run("pane", "list", "-s", session)[0]["pid"] == initial["pid"]
        assert peer.call("health")["pid"] == daemon_pid
        assert recorded.read_bytes() == text.encode()
        groups.append("Screen split; stale target refusal; original child and daemon preserved")
    print(json.dumps({"id": "TUI-MULTIPLEXER-COMMANDS", "groups": groups, "older_daemon": engine != binary}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--daemon-binary", type=Path)
    options = parser.parse_args()
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwmux-", dir=short_tmp) as directory:
        verify(options.binary.resolve(strict=True), (options.daemon_binary or options.binary).resolve(strict=True),
               Path(directory).resolve())
