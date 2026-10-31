#!/usr/bin/env python3
"""Prepare complete Knowledge artifact pages; binary evidence uses base64."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("receipt", type=Path)
ap.add_argument("--prefix", required=True)
ap.add_argument("--output", type=Path, required=True)
a = ap.parse_args()
pages = []
manifest = {}
for p in sorted(a.receipt.iterdir()):
    if not p.is_file():
        continue
    raw = p.read_bytes()
    name = p.name
    if p.suffix == ".bin":
        body = base64.b64encode(raw).decode() + "\n"
        name += ".b64"
    elif p.name == "samples.jsonl":
        body = base64.b64encode(gzip.compress(raw, mtime=0)).decode() + "\n"
        name += ".gz.b64"
    else:
        body = raw.decode()
    path = f"pages/magnetar-rust-sandbox/artifacts/prover-rate/profile-j/{a.prefix}-{name}.md"
    pages.append(f"---FILE: {path}---\n```\n{body.rstrip()}\n```\n---END FILE---\n")
    manifest[p.name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                        "page": path, "encoding": "gzip+base64" if p.name == "samples.jsonl" else "base64" if p.suffix == ".bin" else "utf8"}
path = f"pages/magnetar-rust-sandbox/artifacts/prover-rate/profile-j/{a.prefix}-manifest.json.md"
pages.append(f"---FILE: {path}---\n```\n{json.dumps(manifest, indent=2)}\n```\n---END FILE---\n")
a.output.write_text("\n".join(pages))
print(json.dumps({"proposal_characters": len(a.output.read_text()), "files": len(manifest)}))
