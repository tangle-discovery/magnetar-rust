#!/usr/bin/env python3
"""Restore fenced Knowledge exports with exact byte lengths and hashes.

Usage: rehydrate.py EXPORTED_PROFILE_PAGE_DIRECTORY OUTPUT_DIRECTORY
The export directory contains <file>.md plus binary-parts/*.b64.md.
"""
import base64
import hashlib
import gzip
import json
from pathlib import Path
import sys


def body(path):
    lines = path.read_text().splitlines(keepends=True)
    start = next(i for i, s in enumerate(lines) if s.startswith("```"))
    fence = lines[start].strip()
    end = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == fence)
    return "".join(lines[start + 1:end])


def main():
    exported, out = map(Path, sys.argv[1:])
    manifest = json.loads(body(exported / "delivery-manifest.json.md"))
    for item in manifest:
        if "text_page" in item:
            data = body(exported / item["text_page"]).encode()[:item["bytes"]]
        else:
            data = b"".join(base64.b64decode(body(exported / (p + ".md"))) for p in item["binary_parts"])
            if item.get("compression") == "gzip":
                data = gzip.decompress(data)
        if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ValueError("restored byte/hash mismatch: " + item["file"])
        target = out / item["file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print("KNOWLEDGE_REHYDRATION_PASS files=" + str(len(manifest)))


if __name__ == "__main__":
    main()
