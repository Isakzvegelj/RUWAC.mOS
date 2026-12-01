"""macOS adapter for selected cases in the primary RUWAC acceptance matrix."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import json
import os
from pathlib import Path
import select
import socket
import stat
from statistics import median
import struct
import subprocess
import sys
import tempfile
from threading import Barrier
import time
import uuid

import tui_startup


MAX_FRAME_BYTES = 1_048_576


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


def read_frame(stream):
    count = struct.unpack(">I", exact(stream, 4))[0]
    assert 0 < count <= MAX_FRAME_BYTES
    return json.loads(exact(stream, count))


def read_reply(stream, identifier):
    reply = read_frame(stream)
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


def verify_concurrent_writes(endpoint, pane, recorded, expected):
    def write_together(transactions):
        ready = Barrier(len(transactions), timeout=5)

        def send(transaction):
            key, text = transaction
            with Client(endpoint) as peer:
                ready.wait()
                result = peer.call("pane.sendText", {"pane": pane, "text": text}, key=key)
                assert result["queued_bytes"] == len(text.encode())

        with ThreadPoolExecutor(max_workers=len(transactions)) as pool:
            list(pool.map(send, transactions))

    replay = (uuid.uuid4().hex, "replay")
    write_together([replay, replay])
    expected += b"replay"
    eventually(lambda: recorded.read_bytes() == expected)

    chunks = [letter * 64 for letter in "abcde"]
    write_together([(uuid.uuid4().hex, chunk) for chunk in chunks])
    size = len(chunks[0])
    eventually(lambda: recorded.stat().st_size >= len(expected) + len(chunks) * size)
    observed = recorded.read_bytes()
    assert observed.startswith(expected)
    tail = observed[len(expected):]
    assert sorted(tail[i:i + size] for i in range(0, len(tail), size)) == [chunk.encode() for chunk in chunks]
    print("C04 five independent clients deliver each intact chunk once in any order")
    return observed


def verify_subscription(endpoint, request, session, pane, recorded, expected):
    def live_pane():
        return next(row for row in request("pane.list", {"session": session}) if row["id"] == pane)

    tracked = live_pane()["pid"]
    with Client(endpoint) as desktop:
        desktop.call("session.attach", {"session": session, "rows": 30, "cols": 100})
        with Client(endpoint) as subscriber:
            subscriber.call("session.attach", {"session": session, "rows": 20, "cols": 70})
            assert (live_pane()["rows"], live_pane()["cols"]) == (20, 70)
            ack = subscriber.call("events.subscribe")
            assert ack["subscribed"] is True
            marker = uuid.uuid4().hex[:12].encode()
            with Client(endpoint) as waiting:
                assert waiting.call("health")["ok"]
                identifier = uuid.uuid4().hex
                send_frame(waiting.stream, {"version": 0, "id": identifier, "method": "pane.wait",
                                            "params": {"pane": pane, "contains": marker.hex(), "timeout_ms": 5000}})
                assert not select.select([waiting.stream], [], [], 0.05)[0], "Wait replied before marker delivery"
                request("pane.sendText", {"pane": pane, "text": marker.decode()})
                assert read_reply(waiting.stream, identifier)["result"]["matched"]
            event = read_frame(subscriber.stream)
            assert event["version"] == 0 and event["event"] == "state.changed"
            assert event["revision"] > ack["revision"]
            expected += marker
            eventually(lambda: recorded.read_bytes() == expected)

        def size_restored():
            row = live_pane()
            return (row["rows"], row["cols"]) == (30, 100)

        eventually(size_restored)
        row = live_pane()
        assert row["pid"] == tracked and not row["ended"]
        with Client(endpoint) as replacement:
            replacement.call("session.attach", {"session": session, "rows": 30, "cols": 100})
            frame = replacement.call("client.render")
            assert (frame["session"], frame["window"], frame["active_pane"]) == (session, row["window"], pane)
        os.kill(tracked, 0)

        def subscribe():
            with Client(endpoint) as observer:
                return observer.call("events.subscribe")["subscribed"] is True

        # Close more subscriptions than the listener's concurrent-client budget
        # without producing terminal output between disconnects.
        durations = []
        for _ in range(65):
            start = time.perf_counter()
            eventually(subscribe)
            durations.append(1000 * (time.perf_counter() - start))
        assert desktop.call("client.render")["active_pane"] == pane
    assert recorded.read_bytes() == expected
    print("C06/C08 reconnect preserves the PTY, releases sizing and reuses idle subscription slots")
    print(f"Subscription open and acknowledgment: {len(durations)} samples, "
          f"median {median(durations):.3f} ms, max {max(durations):.3f} ms")
    return expected


def verify_listener_ownership(cli, env, endpoint, request, daemon):
    socket_path = endpoint.lstat()
    lock = endpoint.with_suffix(".lock").lstat()
    assert stat.S_ISSOCK(socket_path.st_mode) and stat.S_IMODE(socket_path.st_mode) == 0o600
    assert stat.S_ISREG(lock.st_mode) and stat.S_IMODE(lock.st_mode) == 0o600
    assert socket_path.st_uid == lock.st_uid == os.getuid() and lock.st_nlink == 1
    assert request("health")["pid"] == daemon.pid

    duplicate = subprocess.run(cli + ["serve"], env=env, capture_output=True, timeout=6)
    assert duplicate.returncode != 0 and b"daemon already owns start lock" in duplicate.stderr
    current = endpoint.lstat()
    assert (current.st_dev, current.st_ino) == (socket_path.st_dev, socket_path.st_ino)
    assert request("health")["pid"] == daemon.pid


def response_matches(expected, actual):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and response_matches(value, actual[key])
            for key, value in expected.items()
        )
    return type(expected) is type(actual) and expected == actual


def verify_primary_wire_vectors(endpoint):
    vectors = Path(__file__).with_name("primary") / "protocol-v0.json"
    cases = json.loads(vectors.read_text(encoding="utf-8"))["cases"]
    assert len({case["id"] for case in cases}) == len(cases) > 0
    with Client(endpoint) as peer:
        for case in cases:
            frame = bytes.fromhex(case["frame_hex"])
            size = struct.unpack(">I", frame[:4])[0]
            assert size == len(frame) - 4 and 0 < size <= MAX_FRAME_BYTES, case["id"]
            assert json.loads(frame[4:]) == case["request"], case["id"]
            peer.stream.sendall(frame)
            reply = read_reply(peer.stream, case["request"]["id"])
            assert response_matches(case["response"], reply), case["id"]
    print(f"Primary protocol v0: {len(cases)} wire vectors passed")


def verify_request_frame_limit(endpoint, expected_pid):
    request = json.dumps({"version": 0, "id": "max-frame", "method": "health", "params": {}}).encode()
    # JSON whitespace fills the frame without changing the health request.
    payload = request.ljust(MAX_FRAME_BYTES, b" ")
    with Client(endpoint) as peer:
        peer.stream.sendall(struct.pack(">I", len(payload)) + payload)
        reply = read_reply(peer.stream, "max-frame")
        assert reply["result"]["pid"] == expected_pid
        assert peer.call("health")["pid"] == expected_pid

    for size in (0, MAX_FRAME_BYTES + 1):
        with Client(endpoint) as peer:
            # The daemon must close on the size header without waiting for a body.
            peer.stream.sendall(struct.pack(">I", size))
            assert peer.stream.recv(1) == b"", f"Frame of {size} bytes was not refused"


def verify(binary, *, separate_account=False):
    receiver = Path(__file__).parent / "primary/receiver.py"
    temporary_root = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="ruwac-protocol-", dir=temporary_root) as directory:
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
            verify_listener_ownership(cli, env, endpoint, request, engine)
            if separate_account:
                from protocol_peer import verify_separate_account

                verify_separate_account(endpoint, request, engine)
            verify_primary_wire_vectors(endpoint)
            verify_request_frame_limit(endpoint, engine.pid)
            assert request("health")["pid"] == engine.pid
            print("C07 private socket and lock, duplicate start refusal, exact 1 MiB request boundary and version rejection")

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
            literal = text.encode()
            assert json.loads(reply.stdout) == {
                "version": 0, "id": "literal", "result": {"queued_bytes": len(literal)},
            }
            # Observe text delivery through the receiver before requesting Enter.
            eventually(lambda: recorded.read_bytes() == literal)
            request("pane.sendKey", {"pane": pane, "key": "Enter"})
            expected = literal + b"\r"
            eventually(lambda: recorded.read_bytes() == expected)
            request("pane.sendText", {"pane": pane, "text": "NUL\0"}, error="INVALID_TEXT")
            print("C01 exact literal CLI bytes, independent Enter and malformed-text rejection")

            key = uuid.uuid4().hex
            parameters = {"pane": pane, "text": "once"}
            request("pane.sendText", parameters, key=key)
            request("pane.sendText", parameters, key=key)
            request("pane.sendText", {"pane": pane, "text": "changed"}, key=key, error="IDEMPOTENCY_CONFLICT")
            eventually(lambda: recorded.read_bytes() == expected + b"once")
            capture = "SEEN:" + b"once".hex()
            request("pane.wait", {"pane": pane, "contains": capture, "timeout_ms": 5000})
            request("pane.wait", {"pane": pane, "contains": "absent-fixture-marker", "timeout_ms": 30}, error="TIMEOUT")
            assert recorded.read_bytes() == expected + b"once"
            print("C04 same-key replay writes once; C08 wait observes capture and reports timeout")

            expected = verify_concurrent_writes(endpoint, pane, recorded, expected + b"once")
            expected = verify_subscription(endpoint, request, created["session"], pane, recorded, expected)
            tui_startup.verify(cli, env, request, created, recorded, expected, eventually)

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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--separate-account", action="store_true",
                        help="Also test refusal of the distinct nobody account on a disposable host.")
    args = parser.parse_args()
    verify(args.binary, separate_account=args.separate_account)
