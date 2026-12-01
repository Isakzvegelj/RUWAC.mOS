"""Private daemon lifetime and isolated per-fixture state."""
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess

from protocol import Client, eventually


@contextmanager
def daemon(binary, directory, *, environment=None, state_file=None):
    directory.mkdir(mode=0o700)
    endpoint = directory / "control.sock"
    env = {
        **(os.environ if environment is None else environment),
        "XDG_CONFIG_HOME": str(directory / "config"),
        "XDG_DATA_HOME": str(directory / "data"),
        "XDG_CACHE_HOME": str(directory / "cache"),
        "XDG_RUNTIME_DIR": str(directory),
        "RUWAC_STATE_FILE": str(state_file or directory / "history.json"),
        "TERM": "xterm-256color",
    }
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        Path(env[key]).mkdir(mode=0o700)
    with (directory / "daemon.log").open("wb") as log:
        process = subprocess.Popen(
            [str(binary), "--socket", str(endpoint), "serve"],
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            eventually(endpoint.is_socket)
            with Client(endpoint) as client:
                assert client.call("health")["ok"]
            yield endpoint
        finally:
            if process.poll() is None:
                try:
                    with Client(endpoint) as client:
                        client.call("daemon.stop")
                    process.wait(timeout=5)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
