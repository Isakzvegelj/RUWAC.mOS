"""Verify that a Fedora RPM replacement preserves the existing PTY receivers."""
import argparse
import json
from pathlib import Path
import sys

from protocol import Client, eventually


TERMINALS = 5


def process_start(pid):
    assert isinstance(pid, int) and pid > 0
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[19])  # Linux procfs field 22 is the process start time.


def live_pane(client, session, pane):
    row, = [item for item in client.call("pane.list", {"session": session}) if item["id"] == pane]
    assert not row["ended"]
    pid = row["pid"]
    return {"session": session, "pane": pane, "pid": pid, "started": process_start(pid)}


def record_terminals(client, root):
    receiver = Path(__file__).with_name("primary") / "receiver.py"
    terminals = []
    for index in range(TERMINALS):
        recorded = root / f"terminal-{index}.bin"
        created = client.call("session.create", {
            "name": f"Generated upgrade terminal {index}",
            "argv": [sys.executable, str(receiver), str(recorded)],
        })
        pane = created["pane"]
        client.call("pane.wait", {"pane": pane, "contains": "RUWAC_RECEIVER_READY", "timeout_ms": 5000})
        before = f"Generated before {index} λ"
        client.call("pane.sendText", {"pane": pane, "text": before})
        eventually(lambda: recorded.read_bytes() == before.encode())
        terminals.append(live_pane(client, created["session"], pane))
    assert len({row["pid"] for row in terminals}) == TERMINALS
    (root / "terminals.json").write_text(json.dumps(terminals))


def verify_terminals(client, root):
    terminals = json.loads((root / "terminals.json").read_bytes())
    assert len(terminals) == TERMINALS
    for index, before in enumerate(terminals):
        pane = before["pane"]
        assert live_pane(client, before["session"], pane) == before
        recorded = root / f"terminal-{index}.bin"
        after = f"Generated after {index} π"
        expected = f"Generated before {index} λ{after}".encode()
        client.call("pane.sendText", {"pane": pane, "text": after})
        eventually(lambda: recorded.read_bytes() == expected)
    print(TERMINALS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("record", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    with Client(args.directory / "control.sock") as client:
        if args.phase == "record":
            record_terminals(client, args.directory)
        else:
            verify_terminals(client, args.directory)
