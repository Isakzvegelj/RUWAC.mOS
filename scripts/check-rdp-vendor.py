#!/usr/bin/env python3
"""Compare the RDP advisory patches with the exact published crate archives."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
from urllib.request import urlopen


VENDOR = Path(__file__).resolve().parents[1] / "NativeRDP/vendor"
PATCHES = ("async-dnssd", "picky", "sspi")


def check(directory, raw):
    record = json.loads((directory / "UPSTREAM.json").read_bytes())
    if sha256(raw).hexdigest() != record["crate_sha256"]:
        raise ValueError(f"{directory.name}: published archive digest differs")
    prefix = f'{directory.name}-{record["version"]}/'
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        original = {entry.name[len(prefix):]: archive.extractfile(entry).read()
                    for entry in archive if entry.isfile() and entry.name.startswith(prefix)}
    shipped = {path.relative_to(directory).as_posix(): path.read_bytes()
               for path in directory.rglob("*") if path.is_file() and path.name != "UPSTREAM.json"}
    required = {name for name in original if name.startswith(("src/", "LICENSE")) or name in {"build.rs", "Cargo.toml"}}
    if not required <= shipped.keys() or not shipped.keys() <= original.keys():
        raise ValueError(f"{directory.name}: shipped sources, licenses or manifest differ from the recorded inventory")
    changes = {name: sha256(data).hexdigest() for name, data in shipped.items() if data != original[name]}
    patches = {patch["path"]: patch["sha256"] for patch in record["patches"]}
    if set(changes) != set(record["modified_files"]) or changes != patches or len(patches) != len(record["patches"]):
        raise ValueError(f"{directory.name}: shipped changes differ from the recorded patch hashes")
    return {"crate": directory.name, "version": record["version"], "archive_sha256": record["crate_sha256"],
            "shipped_files": len(shipped), "patched_files": len(changes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="Local directory of original .crate archives for offline checks")
    args = parser.parse_args()
    for name in PATCHES:
        directory = VENDOR / name
        record = json.loads((directory / "UPSTREAM.json").read_bytes())
        filename = f'{name}-{record["version"]}.crate'
        if args.archives is None:
            with urlopen(f"https://static.crates.io/crates/{name}/{filename}", timeout=30) as stream:
                raw = stream.read(8 * 1024 * 1024)
        else:
            raw = (args.archives / filename).read_bytes()
        print(json.dumps(check(directory, raw), sort_keys=True))


if __name__ == "__main__":
    main()
