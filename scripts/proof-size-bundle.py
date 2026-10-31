#!/usr/bin/env python3
"""Pack native measurement files as JSON, or recover a Knowledge code page."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path


def read_json(path):
    text = path.read_text()
    if text.startswith("---FILE:"):
        raise ValueError("expected a page body, not Knowledge proposal framing")
    if "```json\n" in text:
        text = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    return json.loads(text)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    pack = sub.add_parser("pack")
    pack.add_argument("directory", type=Path)
    pack.add_argument("destination", type=Path)
    unpack = sub.add_parser("unpack")
    unpack.add_argument("bundle", type=Path)
    unpack.add_argument("directory", type=Path)
    args = p.parse_args()
    if args.action == "pack":
        files = {}
        for path in sorted(args.directory.iterdir()):
            if path.is_file() and not path.name.endswith((".b64", ".bundle.json")):
                data = path.read_bytes()
                files[path.name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                    "gzip_base64": base64.b64encode(gzip.compress(data, mtime=0)).decode()}
        args.destination.write_text(json.dumps({"format": "magnetar-proof-size-bundle-v1", "files": files}, indent=2) + "\n")
        print(f"BUNDLE_PACKED files={len(files)}")
    else:
        bundle = read_json(args.bundle)
        if bundle["format"] != "magnetar-proof-size-bundle-v1":
            raise ValueError("unknown bundle format")
        # Validate every member before writing any member.
        files = {}
        for name, item in bundle["files"].items():
            if Path(name).name != name or name in ("", ".", ".."):
                raise ValueError("unsafe bundle member")
            data = gzip.decompress(base64.b64decode(item["gzip_base64"], validate=True))
            if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError("bundle member differs from receipt")
            files[name] = data
        args.directory.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (args.directory / name).write_bytes(data)
        print(f"BUNDLE_RECOVERED files={len(files)} hashes=all-match")


if __name__ == "__main__":
    main()
