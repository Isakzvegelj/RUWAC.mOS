#!/usr/bin/env python3
"""Verify connection-owned paste staging through an actual daemon and PTY."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile
import time

from private_daemon import daemon
from protocol import Client, eventually


MAX_BYTES = 1_048_576
CHUNK_BYTES = 32_768


def verify(binary, root):
    receiver = Path(__file__).with_name("primary") / "receiver.py"
    recorded = root / "received"
    with daemon(binary, root / "d") as endpoint, Client(endpoint) as owner, Client(endpoint) as other:
        session = owner.call("session.create", {
            "name": "Generated paste", "argv": [sys.executable, str(receiver), str(recorded)],
        })
        pane, sid = session["pane"], session["session"]
        owner.call("pane.wait", {"pane": pane, "contains": "RUWAC_RECEIVER_READY", "timeout_ms": 5_000})
        owner.call("session.attach", {"session": sid})
        other.call("session.attach", {"session": sid})
        owner.call("pane.sendText", {"pane": pane, "text": "/paste-on/"})
        eventually(lambda: recorded.read_bytes() == b"/paste-on/" and
                   owner.call("client.render")["panes"][0]["grid"]["bracketed_paste"])

        def begin(size, expected_error=None):
            return owner.call("client.paste", {"operation": "begin", "pane": pane, "bytes": size},
                              error=expected_error)

        def operation(token, name, *, client=owner, expected_error=None, **params):
            return client.call("client.paste", {"operation": name, "token": token, **params},
                               error=expected_error)

        before = recorded.read_bytes()
        content = "ž".encode() * (MAX_BYTES // 2)
        token = begin(len(content))["token"]
        operation(token, "commit", client=other, expected_error="STALE_ID")
        operation(token, "chunk", expected_error="INVALID_PARAMS", offset=1, text="x")
        for offset in range(0, len(content), CHUNK_BYTES):
            operation(token, "chunk", offset=offset, text=content[offset:offset + CHUNK_BYTES].decode())
        time.sleep(0.1)
        assert recorded.read_bytes() == before, "Staged data arrived before commit"
        operation(token, "commit")
        expected = before + b"\x1b[200~" + content + b"\x1b[201~"
        eventually(lambda: recorded.read_bytes() == expected, timeout=15)
        operation(token, "commit", expected_error="STALE_ID")

        token = begin(4)["token"]
        operation(token, "chunk", offset=0, text="xx")
        operation(token, "abort")
        token = begin(4)["token"]
        operation(token, "chunk", offset=0, text="xx")
        operation(token, "commit", expected_error="INCOMPLETE_PASTE")
        token = begin(6)["token"]
        operation(token, "chunk", offset=0, text="\x1b[20")
        operation(token, "chunk", offset=4, text="1~")
        operation(token, "commit", expected_error="INVALID_TEXT")
        begin(MAX_BYTES + 1, expected_error="INVALID_PARAMS")

        token = begin(1)["token"]
        operation(token, "chunk", offset=0, text="x")
        owner.call("session.detach")
        owner.call("session.attach", {"session": sid})
        operation(token, "commit", expected_error="STALE_ID")
        with ExitStack() as peers:
            for _ in range(16):
                peer = peers.enter_context(Client(endpoint))
                peer.call("session.attach", {"session": sid})
                peer.call("client.paste", {"operation": "begin", "pane": pane, "bytes": 1})
            begin(1, expected_error="LIMIT")
        eventually(lambda: owner.call("health")["clients"] == 2)

        token = begin(1)["token"]
        operation(token, "chunk", offset=0, text="x")
        # Give the real daemon deadline time to expire without sending any input.
        time.sleep(31)
        operation(token, "commit", expected_error="STALE_ID")
        time.sleep(0.1)
        assert recorded.read_bytes() == expected, "Refused or aborted staging delivered bytes"

    print(json.dumps({
        "id": "TUI-ATOMIC-PASTE", "single_1MiB_UTF8_bracketed_paste": True,
        "no_staging_input": True, "other_connection_refused": True,
        "offset_and_size_limits": True, "duplicate_commit_refused": True,
        "abort_incomplete_split_marker_detach_no_input": True,
        "global_staging_limit_disconnect_and_deadline": True,
    }))


if __name__ == "__main__":
    short_tmp = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="rwpaste-", dir=short_tmp) as directory:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(directory).resolve())
