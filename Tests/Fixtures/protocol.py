"""macOS adapter for selected cases in the primary RUWAC acceptance matrix."""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import tui_startup


def exact(stream, size):
    result = bytearray()
    while len(result) < size:
        data = stream.recv(size - len(result))
        if not data:
            raise EOFError("Incomplete RUWAC frame")
        result.extend(data)
    return result


def send_frame(stream, payload):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    stream.sendall(struct.pack(">I", len(data)) + data)


def read_reply(stream, identifier):
    count = struct.unpack(">I", exact(stream, 4))[0]
    assert 0 < count <= 1_048_576
    reply = json.loads(exact(stream, count))
    assert reply["id"] == identifier and reply["version"] == 0
    assert ("result" in reply) != ("error" in reply)
    return reply


class Client:
    def __init__(self, endpoint):
        self.stream = socket.socket(socket.AF_UNIX)
        try:
            self.stream.settimeout(10)
            self.stream.connect(str(endpoint))
        except OSError:
            self.stream.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()

    def call(self, method, params=None, *, version=0, key=None, error=None):
        identifier = uuid.uuid4().hex
        payload = {"version": version, "id": identifier, "method": method, "params": params or {}}
        if key:
            payload["idempotency_key"] = key
        send_frame(self.stream, payload)
        reply = read_reply(self.stream, identifier)
        if error:
            assert reply.get("error", {}).get("code") == error, f"{method} did not return {error}"
            return reply["error"]
        assert "result" in reply, f"{method} returned {reply['error']['code']}"
        return reply["result"]


def eventually(action, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if action():
                return
        except (OSError, EOFError):
            pass
        time.sleep(0.025)
    raise AssertionError("Fixture did not reach its expected state")


def verify(binary):
    receiver = Path(__file__).parent / "primary/receiver.py"
    with tempfile.TemporaryDirectory(prefix="ruwac-protocol-", dir="/private/tmp") as directory:
        root = Path(directory)
        endpoint = root / "control.sock"
        recorded = root / "input"
        cli = [binary, "--socket", str(endpoint)]
        env = {**os.environ, "XDG_RUNTIME_DIR": directory, "RUWAC_STATE_FILE": str(root / "history.json"),
               "TERM": "xterm-256color"}
        engine = subprocess.Popen(cli + ["serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def request(method, params=None, version=0, key=None, error=None):
            with Client(endpoint) as client:
                return client.call(method, params, version=version, key=key, error=error)

        try:
            eventually(lambda: endpoint.exists() and request("health")["ok"])
            mode = endpoint.stat()
            assert mode.st_uid == os.getuid() and stat.S_IMODE(mode.st_mode) == 0o600
            request("health", version=1, error="VERSION")
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(6)
                stream.connect(str(endpoint))
                stream.sendall(struct.pack(">I", 0))
                assert stream.recv(1) == b""
            print("C07 Mac socket ownership, frame length and version rejection")

            created = request("session.create", {
                "name": "Mac protocol fixture",
                "argv": [sys.executable, str(receiver), str(recorded)],
            })
            pane = created["pane"]
            request("pane.wait", {"pane": pane, "contains": "RUWAC_RECEIVER_READY", "timeout_ms": 5000})
            text = '$HOME "quoted" \'single\' \\slash\tŽivjo 🧪 e\u0301\n--target=other'
            reply = subprocess.run(cli + ["request"], input=json.dumps({
                "version": 0, "id": "literal", "method": "pane.sendText", "params": {"pane": pane, "text": text},
            }, ensure_ascii=False).encode(), capture_output=True, check=True, env=env, timeout=10)
            assert json.loads(reply.stdout)["id"] == "literal"
            request("pane.sendKey", {"pane": pane, "key": "Enter"})
            expected = text.encode() + b"\r"
            eventually(lambda: recorded.read_bytes() == expected)
            request("pane.sendText", {"pane": pane, "text": "NUL\0"}, error="INVALID_TEXT")
            print("C01 exact literal CLI bytes, independent Enter and malformed-text rejection")

            key = uuid.uuid4().hex
            parameters = {"pane": pane, "text": "once"}
            request("pane.sendText", parameters, key=key)
            request("pane.sendText", parameters, key=key)
            eventually(lambda: recorded.read_bytes() == expected + b"once")
            capture = "SEEN:" + b"once".hex()
            request("pane.wait", {"pane": pane, "contains": capture, "timeout_ms": 5000})
            request("pane.wait", {"pane": pane, "contains": "absent-fixture-marker", "timeout_ms": 30}, error="TIMEOUT")
            assert recorded.read_bytes() == expected + b"once"
            print("C04 same-key replay writes once; C08 wait observes capture and reports timeout")

            tui_startup.verify(cli, env, request, created, recorded, expected + b"once", eventually)

            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(6)
                stream.connect(str(endpoint))
                # Prove that Darwin's same-user peer check finished before closing.
                send_frame(stream, {"version": 0, "id": "ready-to-stop", "method": "health", "params": {}})
                assert read_reply(stream, "ready-to-stop")["result"]["ok"]
                send_frame(stream, {"version": 0, "id": "stop-no-reader", "method": "daemon.stop", "params": {}})
            assert engine.wait(timeout=8) == 0, "Daemon did not exit cleanly after a disconnected shutdown client"
            eventually(lambda: not endpoint.exists())
            print("C10 daemon exits and removes its listener after the shutdown client disconnects")
        finally:
            if engine.poll() is None:
                engine.terminate()
                engine.wait(timeout=8)


if __name__ == "__main__":
    verify(sys.argv[1])
