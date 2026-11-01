#!/usr/bin/env python3
"""Restore exact native data from materialized files or fenced Knowledge pages."""
import argparse
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import tarfile

ap = argparse.ArgumentParser()
ap.add_argument("--manifest", type=Path, required=True)
ap.add_argument("--parts-dir", type=Path, required=True)
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()


def content(path):
    if not path.exists():
        path = Path(str(path) + ".md")
    raw = path.read_bytes()
    if path.suffix == ".md":
        s = raw.decode()
        match = re.search(r"^(`{3,})[^\n]*\n", s, re.M)
        if not match:
            raise ValueError("no full-file fence: " + str(path))
        end = s.index("\n" + match.group(1), match.end())
        raw = (s[match.end():end] + "\n").encode()
    return raw


def digest(data):
    return hashlib.sha256(data).hexdigest()


manifest = json.loads(content(a.manifest))
chunks = []
for part in manifest["parts"]:
    raw = content(a.parts_dir / Path(part["path"]).name)
    if len(raw) != part["bytes"] or digest(raw) != part["sha256"]:
        raise ValueError("part bytes/hash mismatch: " + part["path"])
    chunks.append(base64.b64decode(b"".join(raw.split()), validate=True))
packed = b"".join(chunks)
if len(packed) != manifest["bytes"] or digest(packed) != manifest["sha256"]:
    raise ValueError("capsule bytes/hash mismatch")
objects = {}
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(packed)), mode="r:") as tar:
    for member in tar.getmembers():
        if not member.isfile() or not re.fullmatch(r"objects/[a-f0-9]{64}\.bin", member.name):
            raise ValueError("unexpected capsule object")
        objects[member.name] = tar.extractfile(member).read()
a.out.mkdir(parents=True, exist_ok=False)
for rel, meta in manifest["files"].items():
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe native file path")
    data = objects[meta["object"]]
    if len(data) != meta["bytes"] or digest(data) != meta["sha256"]:
        raise ValueError("native bytes/hash mismatch: " + rel)
    dest = a.out / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
print("NATIVE_CAPSULE_RESTORED", len(manifest["files"]))
