#!/usr/bin/env python3
"""Restore and hash-check the native files packet exported as Knowledge pages."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    index = json.loads((args.bundle / "native-bundle-index.json").read_text())
    parts = []
    for part in index["parts"]:
        raw = (args.bundle / part["name"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == part["sha256"]
        parts.append(raw.strip())
    archive = base64.b64decode(b"".join(parts), validate=True)
    assert len(archive) == index["gzip_bytes"]
    assert hashlib.sha256(archive).hexdigest() == index["archive_sha256"]
    packet = json.loads(gzip.decompress(archive))
    assert packet["format"] == "native-files-v1"
    restored = {}
    for name, record in packet["files"].items():
        relative = Path(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        if "same_as" in record:
            data = restored[record["same_as"]]
        elif "base" in record:
            changed = bytearray(restored[record["base"]])
            for offset, byte in record["patches"]:
                changed[offset] = byte
            data = bytes(changed)
        else:
            data = base64.b64decode(record["base64"], validate=True)
        assert len(data) == record["bytes"]
        assert hashlib.sha256(data).hexdigest() == record["sha256"]
        restored[name] = data
        target = args.output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    assert len(restored) == index["file_count"]
    print(f"NATIVE_PACKET_OK {len(restored)} files; source receipt and proof bytes retained")


if __name__ == "__main__":
    main()
