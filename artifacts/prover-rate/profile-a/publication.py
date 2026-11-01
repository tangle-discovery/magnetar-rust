#!/usr/bin/env python3
"""Prepare lossless fixed data chunks for Knowledge code pages; no verdicts.

Reassemble split data by concatenating files in manifest order. For *.b64
decode base64, then gunzip for *.gz.b64. The SHA256 of reconstructed bytes
is the original manifest hash. Does not read a live run or alter native output.
"""
import base64
import gzip
import hashlib
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent


def main():
    chunks = OUT / "frozen-data-chunks"
    chunks.mkdir(exist_ok=False)
    manifest = []
    for rel, mode in [("calibration-e12/proof.bin", "base64"), ("source-sha256.json", "gzip+base64")]:
        raw = (OUT / rel).read_bytes()
        data = gzip.compress(raw, mtime=0) if mode == "gzip+base64" else raw
        encoded = base64.b64encode(data).decode()
        parts = []
        for n, start in enumerate(range(0, len(encoded), 48000)):
            dest = chunks / (rel.replace("/", "--") + f".part{n:04d}.b64")
            dest.write_text(encoded[start:start+48000])
            parts.append({"path": str(dest.relative_to(OUT)), "bytes": dest.stat().st_size,
                          "sha256": hashlib.sha256(dest.read_bytes()).hexdigest()})
        joined = ''.join((OUT / p["path"]).read_text() for p in parts)
        check = base64.b64decode(joined, validate=True)
        if mode == "gzip+base64":
            check = gzip.decompress(check)
        if check != raw:
            raise ValueError("data chunk reconstruction changed bytes")
        manifest.append({"original": rel, "encoding": mode, "original_bytes": len(raw),
                         "original_sha256": hashlib.sha256(raw).hexdigest(), "parts": parts})
    (chunks / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({"status": "LOSSLESS_DATA_CHUNKS", "files": len(manifest), "parts": sum(len(m['parts']) for m in manifest)}))


if __name__ == "__main__":
    main()
