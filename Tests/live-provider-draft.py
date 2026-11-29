#!/usr/bin/env python3
"""Exercise an installed Codex or Claude Code composer using generated PNGs on macOS."""

import argparse
import functools
import http.server
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import threading
import time
import zlib


def wait_for(description, check, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.12)
    raise RuntimeError(f"Timed out waiting for {description}")


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def png(path, rgba):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
                     + chunk(b"IDAT", zlib.compress(b"\0" + bytes(rgba))) + chunk(b"IEND", b""))


class FixtureGateway(http.server.BaseHTTPRequestHandler):
    def __init__(self, requests, *args, **kwargs):
        self.requests = requests
        super().__init__(*args, **kwargs)

    def log_message(self, *_):
        pass

    def answer(self):
        self.requests.append(self.command)
        payload = b'{"data":[],"has_more":false}'
        self.send_response(200 if self.command == "GET" else 400)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = answer
    do_POST = answer


def verify(ruwac, executable, adapter, root, gateway):
    project = root / "project"
    config = root / "provider-config"
    stage = root / "stage"
    for directory in (project, config, stage):
        directory.mkdir(mode=0o700)
    user_dir = Path.home()
    profile = root / "loopback.sb"
    profile.write_text(
        '(version 1)\n'
        '(allow default)\n'
        '(deny network-outbound)\n'
        '(allow network-outbound (remote ip "localhost:*"))\n'
        f'(deny file-read-data (subpath {json.dumps(str(user_dir / ".claude"))})'
        f' (literal {json.dumps(str(user_dir / ".claude.json"))})'
        f' (subpath {json.dumps(str(user_dir / ".codex"))}))\n'
        f'(deny file-write* (subpath {json.dumps(str(user_dir))}))\n'
    )
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "XDG_RUNTIME_DIR": str(root),
        "RUWAC_STATE_FILE": str(root / "state.json"),
        "TERM": "xterm-256color",
        "LANG": "en_US.UTF-8",
    }
    socket = root / "control.sock"
    command = [str(ruwac), "--socket", str(socket)]

    def invoke(*args, keep_pipe=False):
        if not keep_pipe:
            result = subprocess.run(command + list(args), env=env, cwd=project,
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
            require(result.returncode == 0, f"RUWAC {args[0]} failed")
            return json.loads(result.stdout)
        with subprocess.Popen(command + list(args), env=env, cwd=project, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            try:
                require(process.wait(timeout=12) == 0, f"RUWAC {args[0]} failed")
                return json.load(process.stdout)
            finally:
                if process.poll() is None:
                    process.kill()

    def rpc(method, **params):
        response = invoke("rpc", method, "--params", json.dumps(params))
        require("result" in response, f"RUWAC {method} returned an error")
        return response["result"]

    def new_session(name, argv):
        return rpc("session.create", name=name, argv=argv, rows=36, cols=108)

    def capture(pane, lines=60):
        return rpc("pane.capture", pane=pane, lines=lines)["text"]

    daemon = subprocess.Popen(command + ["serve"], env=env, cwd=project, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for("the private daemon", socket.is_socket, seconds=6)
        if adapter == "codex":
            provider_launch = [
                f"CODEX_HOME={config}", "RUWAC_FIXTURE_API_KEY=loopback-fixture",
                str(executable), "--sandbox", "read-only", "--ask-for-approval", "never",
                "--model", "gpt-5.4",
                "-c", 'model_provider="fixture"',
                "-c", 'model_providers.fixture.name="Loopback"',
                "-c", 'model_providers.fixture.wire_api="responses"',
                "-c", 'model_providers.fixture.env_key="RUWAC_FIXTURE_API_KEY"',
                "-c", f'model_providers.fixture.base_url="{gateway}/v1"',
                "-c", 'check_for_update_on_startup=false',
                "-c", f'projects.{json.dumps(str(project))}.trust_level="trusted"',
            ]
        else:
            provider_launch = [
                f"CLAUDE_CONFIG_DIR={config}", f"ANTHROPIC_BASE_URL={gateway}",
                "ANTHROPIC_API_KEY=loopback-fixture", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
                str(executable), "--bare", "--strict-mcp-config", "--setting-sources", "",
                "--permission-mode", "plan", "--model", "sonnet",
            ]
        inner = new_session("Generated provider draft", [
            "/usr/bin/sandbox-exec", "-f", str(profile),
            "/bin/sh", "-c", 'cd "$1" && shift && exec "$@"', "fixture", str(project), "/usr/bin/env",
            *provider_launch,
        ])
        pane = inner["pane"]
        acknowledged = set()
        startup_prompts = (
            "choose the text style that looks best with your terminal",
            "press enter to continue",
            "use this api key",
        )

        def composer_ready():
            screen = capture(pane, lines=36).lower()
            if adapter == "codex":
                return any(line.lstrip().startswith("gpt-5.4 ") and " · " in line for line in screen.splitlines())
            if "plan mode on" in screen or "shift+tab to cycle" in screen or "for shortcuts" in screen:
                return True
            prompts = startup_prompts
            if str(project).lower() in screen and "yes, i trust this folder" in screen:
                prompts += ("quick safety check",)
            for prompt in prompts:
                if prompt in screen and prompt not in acknowledged:
                    rpc("pane.sendKey", pane=pane, key="Enter")
                    acknowledged.add(prompt)
                    break
            return False

        wait_for(f"the {adapter} composer", composer_ready)
        provider = rpc("agent.probe", pane=pane)
        require(provider["process_detected"] and provider["adapter"] == adapter,
                f"The foreground process was not recognized as {adapter}")

        direct = root / "direct.png"
        png(direct, (230, 80, 70, 255))
        receipt = invoke("image-attach", pane, str(direct), str(stage))
        require(receipt["adapter"] == adapter and receipt["draft_attachment_observed"]
                and receipt["submitted"] is False, "The direct attachment receipt was invalid")
        wait_for("the first draft image", lambda: "[Image #1]" in capture(pane), seconds=8)

        outer = new_session("Generated nested RUWAC terminal", command + ["attach", "--session", inner["session"]])

        def nested_ready():
            foreground = rpc("job.query", pane=outer["pane"]).get("foreground")
            if foreground and foreground["command"] == "ruwac" and "[Image #1]" in capture(outer["pane"]):
                return foreground["pid"]
            return None

        nested_pid = wait_for("the nested RUWAC view", nested_ready, seconds=8)
        nested = root / "nested.png"
        png(nested, (20, 130, 180, 255))
        staged = invoke("image-stage", str(nested), str(stage))
        receipt = invoke("image-offer", outer["pane"], str(nested_pid), staged["path"], keep_pipe=True)
        require(receipt["queued"] and receipt["local_nested_handoff"] and receipt["submitted"] is False,
                "The nested attachment receipt was invalid")
        wait_for("both images in the same draft",
                 lambda: all(label in capture(pane) for label in ("[Image #1]", "[Image #2]")), seconds=8)
        require(rpc("agent.probe", pane=pane) == provider, "The foreground provider process changed")
    finally:
        if daemon.poll() is None:
            try:
                rpc("daemon.stop")
            except (RuntimeError, subprocess.TimeoutExpired):
                daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ruwac", type=Path, required=True, help="path to the built RUWAC CLI")
    provider = parser.add_mutually_exclusive_group(required=True)
    provider.add_argument("--claude", type=Path, help="path to the installed native Claude Code CLI")
    provider.add_argument("--codex", type=Path, help="path to a native Codex CLI outside the user's private config directory")
    args = parser.parse_args()
    adapter = "codex" if args.codex else "claude"
    executable = (args.codex or args.claude).resolve(strict=True)
    requests = []
    handler = functools.partial(FixtureGateway, requests)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="rwd-", dir="/private/tmp") as temporary:
                verify(args.ruwac.resolve(strict=True), executable, adapter, Path(temporary),
                       f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            thread.join()
    model_requests = requests.count("POST")
    require(model_requests == 0, "The client unexpectedly sent a POST to the fixture gateway")
    print(json.dumps({"adapter": adapter, "direct_observed": True, "nested_observed": True,
                      "submitted": False, "model_requests": model_requests}))


if __name__ == "__main__":
    main()
