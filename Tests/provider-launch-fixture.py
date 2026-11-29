#!/usr/bin/env python3
"""Verify persistent provider launch and opt-in installer behavior with generated peers."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


FAKE_RUWAC = '''#!/usr/bin/env python3
import json
from pathlib import Path
import sys

if sys.argv[1:] == ["--version"]:
    print("RUWAC 0.4.85")
    raise SystemExit(0)
socket, method, *args = sys.argv[2:]
store = Path(socket).parent / "generated-state.json"
state = json.loads(store.read_text()) if store.exists() else {"sessions": [], "windows": [], "attaches": []}
reply = None
if method == "attach":
    if args == ["--help"]:
        print("attach --window")
        raise SystemExit(0)
    state["attaches"].append(args)
elif method == "rpc":
    name, _, payload = args
    params = json.loads(payload)
    if name == "capabilities":
        reply = {"independent_client_focus": True}
    elif name == "session.list":
        reply = state["sessions"]
    elif name == "session.create":
        session = {"id": "session_" + str(len(state["sessions"]) + 1).zfill(32), "name": params["name"]}
        state["sessions"].append(session)
        window = {"id": "window_" + str(len(state["windows"]) + 1).zfill(32), "session": session["id"],
                  "name": "initial", "argv": params["argv"]}
        state["windows"].append(window)
        reply = {"session": session["id"], "window": window["id"]}
    elif name == "window.rename":
        for window in state["windows"]:
            if window["id"] == params["window"]:
                window["name"] = params["name"]
        reply = {}
    elif name == "window.list":
        reply = [window for window in state["windows"] if window["session"] == params["session"]]
    elif name == "window.create":
        window = {"id": "window_" + str(len(state["windows"]) + 1).zfill(32), **params}
        state["windows"].append(window)
        reply = {"window": window["id"]}
    print(json.dumps({"result": reply}))
store.write_text(json.dumps(state))
'''


def verify(persistent, bootstrap):
    with tempfile.TemporaryDirectory(prefix="ruwac-provider-") as temporary:
        root = Path(temporary)
        executable = root / "fake-ruwac"
        executable.write_text(FAKE_RUWAC)
        executable.chmod(0o700)
        for provider, command in [
            ("codex", "codex resume --all"),
            ("codex", "changed command must not restart"),
            ("claude", "claude --resume"),
            ("kimi", "kimi --session"),
        ]:
            subprocess.run([sys.executable, persistent, str(executable), str(root / "control.sock"),
                            provider, command, "fixture-shared", "0.4.85"],
                           stdout=subprocess.DEVNULL, check=True, timeout=8)
        state = json.loads((root / "generated-state.json").read_text())
        assert len(state["sessions"]) == 1 and len(state["windows"]) == 3 and len(state["attaches"]) == 4
        assert state["windows"][0]["argv"][-1] == "codex resume --all"
        assert state["attaches"][0] == state["attaches"][1]
        print("Verified three providers share one persistent session and reopening reattaches")

    spec = importlib.util.spec_from_file_location("fixture_bootstrap", bootstrap)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for provider in ["codex", "claude", "kimi"]:
        command = provider + " --fixture"
        with patch.object(sys, "argv", ["bootstrap", provider, command]), \
             patch.object(module, "available", return_value=True), \
             patch.object(module, "install") as install, \
             patch.object(module.os, "execvpe") as invoke:
            module.main()
            install.assert_not_called()
            assert invoke.call_args.args[1][-1].endswith(command)
        with patch.object(sys, "argv", ["bootstrap", provider, command]), \
             patch.object(module, "available", side_effect=[False, True]), \
             patch.object(module, "install") as install, \
             patch.object(module.os, "execvpe") as invoke:
            module.main()
            assert install.call_args.args[0] == provider
            assert invoke.call_args.args[1][-1].endswith(command)
    print("Verified provider install-on-missing selection without contacting provider services")


if __name__ == "__main__":
    verify(*sys.argv[1:])
