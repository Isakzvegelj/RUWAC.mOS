"""Exercise the primary C09 PNG staging contract against the packaged CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import zlib


def generated_png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    row = bytes([0, 255, 0, 0, 255, 0, 0])
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(row * 2)) + chunk(b"IEND", b""))


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="ruwac-image-") as temp:
        root = Path(temp).resolve()
        source, stage = root / "generated.png", root / "staging"
        stage.mkdir(mode=0o700)
        content = generated_png()
        source.write_bytes(content)
        command = [binary, "image-stage", source, stage]
        result = subprocess.run(command, capture_output=True, timeout=5, check=True)
        receipt = json.loads(result.stdout)
        staged = Path(receipt["path"])
        assert staged.parent == stage and set(stage.iterdir()) == {staged}
        metadata = staged.lstat()
        assert stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600
        assert metadata.st_uid == os.getuid() and staged.read_bytes() == content
        assert receipt["sha256"] == hashlib.sha256(content).hexdigest()
        assert (receipt["bytes"], receipt["width"], receipt["height"]) == (len(content), 2, 2)
        assert receipt["mime"] == "image/png" and receipt["attached"] is False

        invalid = root / "text.png"
        invalid.write_text("generated text")
        refused = subprocess.run([binary, "image-stage", invalid, stage], capture_output=True, timeout=5)
        assert refused.returncode != 0 and not refused.stdout
        assert set(stage.iterdir()) == {staged} and staged.read_bytes() == content
        staged.unlink()
        assert not any(stage.iterdir()) and source.read_bytes() == content
        print("C09 private staged PNG matched its bytes and digest; invalid input left the stage intact")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    verify(parser.parse_args().binary.resolve())
