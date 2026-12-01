#!/usr/bin/env python3
"""Check that daemon checkpoints track the live PTY and restore only inert history."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from private_daemon import daemon
from protocol import Client, eventually


def process_start(pid):
    identity = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "lstart="],
                                       text=True, timeout=5).strip()
    assert identity, f"Generated pane process {pid} is missing"
    return identity


def verify(binary, root):
    state = root / "state.json"
    app = root / "generated-terminal.py"
    app.write_text(r"""import os, tty
tty.setraw(0)
os.write(1, b'PRIMARY-READY')
while command := os.read(0, 1):
    if command == b'u':
        os.write(1, '\r\n\x1b[31mŽe\u0301界-UPDATE-READY'.encode())
    if command == b'a':
        os.write(1, b'\x1b[?1049h\x1b[?2004hALT-READY')
    if command == b'p':
        os.write(1, b'\x1b[?1049l\r\nPRIMARY-RETURNED')
""", encoding="utf-8")
    environment = {**os.environ, "HOME": str(root)}
    for name in ("RUWAC_SOCKET", "RUWAC_SESSION", "RUWAC_PANE"):
        environment.pop(name, None)
    cases = []

    def checkpoint(client):
        assert client.call("daemon.checkpoint")["checkpointed"]
        value = json.loads(state.read_bytes())
        assert value["schema"] == 5
        return {pane["id"]: pane["terminal"] for pane in value["panes"]}

    with daemon(binary, root / "live", environment=environment, state_file=state) as endpoint, Client(endpoint) as peer:
        argv = [sys.executable, str(app)]
        session = peer.call("session.create", {
            "name": "Checkpoint consistency", "rows": 24, "cols": 80, "argv": argv,
        })
        other = peer.call("window.create", {"session": session["session"], "argv": argv})
        sid, active, quiet = session["session"], session["pane"], other["pane"]
        children = {row["pid"]: process_start(row["pid"]) for row in (session, other)}

        def capture(pane):
            return peer.call("pane.capture", {"pane": pane})["text"]

        def update(text, marker):
            peer.call("pane.sendText", {"pane": active, "text": text})
            eventually(lambda: marker in capture(active))

        for pane in (active, quiet):
            eventually(lambda: "PRIMARY-READY" in capture(pane))
        peer.call("session.attach", {"session": sid, "rows": 24, "cols": 80})
        peer.call("window.select", {"window": session["window"]})
        initial = checkpoint(peer)
        unchanged = state.read_bytes()
        assert checkpoint(peer) == initial and state.read_bytes() == unchanged
        cases.append("CHECKPOINT-UNCHANGED-CANONICAL-CONTENTS")

        update("u", "UPDATE-READY")
        updated = checkpoint(peer)
        assert updated[active] != initial[active] and updated[quiet] == initial[quiet]
        assert any("Že\u0301界-UPDATE-READY" in row[0] for row in updated[active]["history"])
        cases.append("CHECKPOINT-UPDATED-PANE-AND-UNCHANGED-HIDDEN-PANE")

        update("a", "ALT-READY")
        alternate = checkpoint(peer)
        assert alternate[active]["grid"]["alternate_screen"]
        assert alternate[active]["primary"]["history"] == updated[active]["history"]
        assert alternate[quiet] == initial[quiet]
        cases.append("CHECKPOINT-ALTERNATE-AND-HIDDEN-PRIMARY")

        peer.call("client.resize", {"rows": 30, "cols": 90})
        resized = checkpoint(peer)
        assert (resized[active]["rows"], resized[active]["cols"]) == (30, 90)
        cases.append("CHECKPOINT-RESIZE-INVALIDATES-SNAPSHOT")

        update("p", "PRIMARY-RETURNED")
        returned = checkpoint(peer)
        assert not returned[active]["grid"]["alternate_screen"]
        assert any("PRIMARY-RETURNED" in row[0] for row in returned[active]["history"])
        assert all(process_start(pid) == start for pid, start in children.items())
        cases.append("CHECKPOINT-PRIMARY-RETURN-KEEPS-LIVE-PROCESSES")

    with daemon(binary, root / "restore", environment=environment, state_file=state) as endpoint, Client(endpoint) as peer:
        assert "PRIMARY-RETURNED" in peer.call("pane.capture", {"pane": active})["text"]
        rows = peer.call("pane.list", {"session": sid})
        assert {row["id"] for row in rows} == {active, quiet}
        assert all(row["ended"] and row["restored"] and row["pid"] is None for row in rows)
        checkpoint(peer)
        cases.append("CHECKPOINT-RESTORES-IDS-AND-CONTENTS-WITHOUT-PROCESSES")

        peer.call("pane.close", {"pane": quiet})
        assert quiet not in checkpoint(peer)
        cases.append("CHECKPOINT-CLOSED-PANE-IS-NOT-RETAINED")
    print(json.dumps({"id": "ENGINE-CHECKPOINT-CONSISTENCY", "cases": cases}))


if __name__ == "__main__":
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwcc-", dir=short_tmp) as directory:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(directory).resolve())
