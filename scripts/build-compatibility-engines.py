#!/usr/bin/env python3
"""Build the two historical CLI fixtures for native Mac routing verification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[1]
# The standalone core build intentionally uses the NativeEngine subtree alone.
FIXTURES = (
    ("older-engine", "2516d55d217b600801b274b07cceabbec508e395", "0.4.94", ("NativeEngine",)),
    ("previous-engine", "4bffd8dc86f0af80600aff9d9db4c08ec80b9f65", "0.4.95m1", ("NativeEngine", "project.yml")),
)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare(repository, destination, commit, paths):
    destination.mkdir()
    archive = destination / "source.tar"
    subprocess.run(["git", "archive", "--format=tar", "--output", archive, commit, "--", *paths],
                   cwd=repository, check=True)
    subprocess.run(["tar", "-xf", archive, "-C", destination], check=True)
    tree = subprocess.check_output(["git", "rev-parse", commit + ":NativeEngine"],
                                  cwd=repository, text=True).strip()
    return {"source_commit": commit, "engine_tree": tree, "source_paths": list(paths),
            "source_archive_sha256": sha256(archive), "lock_sha256": sha256(destination / "NativeEngine/Cargo.lock")}


def build(output):
    arch = platform.machine()
    if platform.system() != "Darwin" or arch not in {"arm64", "x86_64"}:
        raise ValueError("Historical Mac fixtures require a native Mac build.")
    translated = subprocess.run(["sysctl", "-in", "sysctl.proc_translated"], capture_output=True, text=True)
    if translated.stdout.strip() == "1":
        raise ValueError("Build compatibility fixtures outside Rosetta.")
    if output.is_relative_to(ROOT):
        raise ValueError("Use a new private build directory outside the checkout.")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    rust = subprocess.check_output(["rustc", "-vV"], text=True)
    target = {"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}[arch]
    if "host: " + target not in rust.splitlines():
        raise ValueError("Rust host differs from the native architecture.")
    receipt = {"architecture": arch, "rust": rust.splitlines()[0], "fixtures": {}}
    target_dir = output / "target"
    for name, commit, version, paths in FIXTURES:
        folder = output / name
        record = prepare(ROOT, folder, commit, paths)
        subprocess.run(["cargo", "build", "--release", "--locked", "--target", target,
                        "--target-dir", target_dir, "--manifest-path", folder / "NativeEngine/Cargo.toml",
                        "-p", "ruwac-cli"], env={**os.environ, "MACOSX_DEPLOYMENT_TARGET": "14.0"}, check=True)
        executable = folder / "ruwac"
        shutil.copy2(target_dir / target / "release/ruwac", executable)
        reported = subprocess.check_output([executable, "--port-version"], text=True, timeout=10).strip()
        if reported != version:
            raise ValueError(f"{name} reported {reported}, expected {version}.")
        record.update(port_version=version, executable_sha256=sha256(executable))
        receipt["fixtures"][name] = record
    (output / "compatibility.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output.resolve())
