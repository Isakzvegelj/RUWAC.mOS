#!/usr/bin/env python3
"""Exercise the SSH file payload on generated files without a remote account."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile


def verify(writer):
    with tempfile.TemporaryDirectory(prefix="ruwac-files-fixture-") as directory:
        root = pathlib.Path(directory)

        def request(action, relative, payload=b"", **fields):
            request_body = {"action": action, "path": str(root / relative), "size": len(payload), **fields}
            return subprocess.run([sys.executable, "-I", writer],
                input=json.dumps(request_body).encode() + b"\n" + payload,
                capture_output=True, timeout=5)

        target = root / "notes.txt"
        assert request("upload", "notes.txt", "RUWAC Ø".encode()).returncode == 0
        original = target.read_bytes()
        assert request("upload", "notes.txt", b"no overwrite").returncode != 0
        assert target.read_bytes() == original
        previous = hashlib.sha256(original).hexdigest()
        assert request("edit", "notes.txt", b"updated", expected=previous).returncode == 0
        assert request("edit", "notes.txt", b"stale", expected=previous).returncode != 0
        assert target.read_bytes() == b"updated"
        assert request("mkdir", "folder").returncode == 0
        assert (root / "folder").is_dir()
        assert request("rename", "notes.txt", name="renamed.txt").returncode == 0
        assert (root / "renamed.txt").read_bytes() == b"updated"
        assert request("rename", "folder", name="renamed.txt").returncode != 0
        assert request("rename", "folder", name="renamed-folder").returncode == 0
        assert request("remove", "renamed-folder").returncode == 0
        assert sorted(item.name for item in root.iterdir()) == ["renamed.txt"]
        print("Verified atomic uploads, stale-write refusal, non-overwriting rename, and empty-folder removal")


if __name__ == "__main__":
    verify(sys.argv[1])
