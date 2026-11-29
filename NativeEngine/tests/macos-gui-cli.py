#!/usr/bin/env python3
"""Exercise the bundled CLI and actual AppKit workspaces on private sockets."""

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


def verify(bundle, old_engine, next_engine=None):
    bundled_cli = (Path(bundle) / "Contents/Helpers/ruwac").resolve()
    old_engine = Path(old_engine).resolve()
    old_app_cli = old_engine if old_engine.parent.parent.joinpath("MacOS/RUWAC").is_file() else None
    with tempfile.TemporaryDirectory(prefix="rwgui-", dir="/private/tmp") as temporary:
        root = Path(temporary)
        cli = root / "ruwac"
        cli.symlink_to(bundled_cli)
        installed = subprocess.check_output([str(cli), "--version"], text=True, timeout=5).split()[-1]
        port = subprocess.check_output([str(cli), "--port-version"], text=True, timeout=5).strip()
        assert port.startswith(installed + "m")
        base = root / "control.sock"
        alternate = root / f"engine-{port}.sock"
        env = dict(os.environ)
        for key in ("RUWAC_SOCKET", "RUWAC_STATE_FILE", "RUWAC_GUI_ENTRY"):
            env.pop(key, None)
        env.update(XDG_RUNTIME_DIR=temporary, XDG_STATE_HOME=str(root / "state"))
        processes = []
        next_socket = None

        def run(endpoint, *arguments, check=True):
            return subprocess.run([str(cli), "--socket", str(endpoint), *arguments], env=env,
                                  capture_output=True, text=True, check=check, timeout=8)

        def rpc(endpoint, method, **parameters):
            return json.loads(run(endpoint, "rpc", method, "--params", json.dumps(parameters)).stdout)["result"]

        def request_error(endpoint, method, **parameters):
            payload = json.dumps({
                "version": 0, "id": "fixture", "method": method, "params": parameters,
            }).encode()
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(5)
                connection.connect(str(endpoint))
                connection.sendall(struct.pack(">I", len(payload)) + payload)
                with connection.makefile("rb") as stream:
                    size = struct.unpack(">I", stream.read(4))[0]
                    response = json.loads(stream.read(size))
            assert response["id"] == "fixture"
            return response["error"]

        def await_result(fetch, ready, process):
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise AssertionError("A required fixture process exited before becoming ready")
                result = fetch()
                if result is not None and ready(result):
                    return result
                time.sleep(0.1)
            raise AssertionError("Timed out waiting for native GUI evidence")

        def snapshot(endpoint):
            reply = run(endpoint, "workspace", "list", "--json", check=False)
            return json.loads(reply.stdout)["result"] if reply.returncode == 0 else None

        def spawn(*argv, environment=env):
            process = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(process)
            return process

        def launch(endpoint, *arguments):
            return spawn(str(cli), "--socket", str(endpoint), *arguments)

        try:
            assert "--session SESSION_ID" in run(base, "gui", "--help").stdout
            assert not base.exists()
            daemon = spawn(old_engine, "--socket", str(base), "serve",
                           environment={**env, "RUWAC_STATE_FILE": str(root / "history.json")})
            await_result(base.is_socket, bool, daemon)
            previous_version = rpc(base, "version")
            older = tuple(map(int, previous_version["package"].split(".")))
            current = tuple(map(int, installed.split(".")))
            revision = int(port.rsplit("m", 1)[1])
            assert (older, previous_version.get("mac_port_revision", 0)) < (current, revision)
            sessions = [
                rpc(base, "session.create", name=f"CLI fixture {i}", argv=["/bin/sleep", "90"])
                for i in (1, 2)
            ]
            ids = [session["session"] for session in sessions]
            original = rpc(base, "health")["pid"]
            gui = spawn(str(old_app_cli or cli), "--socket", str(base), "gui", "--session", ids[0], "--session", ids[1])
            first = await_result(lambda: snapshot(base),
                                 lambda row: [view["session"] for view in row["views"]] == ids, gui)
            await_result(lambda: rpc(base, "health"), lambda health: health["clients"] >= 1, gui)
            assert len(first["windows"]) == 1
            print("The bundled GUI command attached both requested sessions on the older engine", flush=True)

            separate_gui = launch(base, "engine", "gui")
            second = await_result(lambda: snapshot(alternate),
                                  lambda row: any(view["kind"] == "workspace" for view in row["views"]), separate_gui)
            assert second["gui_instance"] != first["gui_instance"]
            updated = rpc(alternate, "version")
            assert updated["package"] == installed and updated["mac_port_revision"] == revision
            assert rpc(base, "health")["pid"] == original
            assert [view["session"] for view in snapshot(base)["views"]] == ids
            assert run(alternate, "gui", "--session", ids[0], check=False).returncode != 0
            assert run(base, "gui", "--session", ids[0], "--session", ids[0], check=False).returncode != 0
            print(f"The separate {port} engine preserved the first GUI and daemon",
                  flush=True)
            destination = run(base, "engine", "prepare-workspace", "--history", str(root / "history.json"), "--json")
            assert json.loads(destination.stdout)["result"] == {
                "socket": str(alternate), "gui_pid": separate_gui.pid,
            }
            duplicate = spawn(str(Path(bundle) / "Contents/MacOS/RUWAC"),
                              "--ruwac-cli", "--socket", str(alternate), "--reuse-engine-workspace")
            assert duplicate.wait(timeout=10) == 0
            assert snapshot(alternate)["gui_instance"] == second["gui_instance"]
            assert rpc(base, "health")["pid"] == original
            print("A concurrent menu-style launch kept the already registered updated workspace", flush=True)
            if next_engine:
                result = subprocess.run(
                    [next_engine, "--socket", str(base), "engine", "new", "--json"],
                    env=env, check=True, capture_output=True, text=True, timeout=10,
                )
                next_socket = Path(json.loads(result.stdout)["result"]["engine"]["socket"])
                ahead = rpc(next_socket, "version")
                assert ahead["package"] == installed and ahead["mac_port_revision"] > revision
                proposed = run(base, "engine", "route", "--history", str(root / "history.json"), "--json")
                assert json.loads(proposed.stdout)["result"]["socket"] == str(next_socket)
                wrong_revision = request_error(next_socket, "daemon.stopIfEmpty",
                                               expected_version=installed, expected_mac_port_revision=revision)
                assert wrong_revision["code"] == "VERSION" and "revision changed" in wrong_revision["message"]
                assert rpc(next_socket, "health")["ok"]
                assert rpc(alternate, "health")["ok"]
                assert [view["session"] for view in snapshot(base)["views"]] == ids
                print("Automatic routing preferred a newer Mac revision and rejected its stale stop request", flush=True)
        finally:
            for process in reversed(processes[1:]):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            for endpoint in (next_socket, alternate):
                if endpoint and endpoint.exists():
                    run(endpoint, "rpc", "daemon.stop", "--params", "{}", check=False)
            for process in processes[:1]:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)


if __name__ == "__main__":
    verify(*sys.argv[1:])
