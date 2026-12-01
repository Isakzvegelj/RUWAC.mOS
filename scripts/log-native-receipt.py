"""Publish the exact sanitized native receipt in recoverable job-log chunks."""
import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
from runpy import run_path


CHUNK = 4096


def receipt_log_frames(raw, source, architecture):
    def unique_fields(pairs):
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("The native receipt contains a duplicate JSON key.")
        return record

    receipt = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(receipt, dict) or type(receipt.get("schema")) is not int or receipt["schema"] != 1
            or receipt.get("source_commit") != source
            or receipt.get("executed_architecture") != architecture
            or receipt.get("status") not in ("passed", "failed")):
        raise ValueError("The native receipt disagrees with the verified source or architecture.")
    scanner = run_path(str(Path(__file__).with_name("privacy-check.py")))
    terms = scanner["private_terms"](Path(__file__).resolve().parents[1])
    if scanner["findings"](json.dumps(receipt, ensure_ascii=False), terms):
        raise ValueError("The native receipt failed the public privacy check.")
    encoded = b64encode(raw).decode("ascii")
    chunks = [encoded[i:i + CHUNK] for i in range(0, len(encoded), CHUNK)]
    yield f"RUWAC_NATIVE_RECEIPT {sha256(raw).hexdigest()} {len(raw)} {len(chunks)}"
    for index, chunk in enumerate(chunks, 1):
        yield f"RUWAC_NATIVE_RECEIPT_PART {index} {chunk}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("commit")
    parser.add_argument("architecture", choices=["arm64", "x86_64"])
    args = parser.parse_args()
    for line in receipt_log_frames(args.receipt.read_bytes(), args.commit, args.architecture):
        print(line)


if __name__ == "__main__":
    main()
