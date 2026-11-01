#!/usr/bin/env python3
"""Prepare complete immutable Knowledge-page blocks without sending messages.

Transport is performed by the harness knowledge_record tool. Binary artifacts
are deduplicated by SHA256 and represented as base64 parts. Every text/code
file has one fenced block on its own <file>.md page. This script never reads a
foreign sandbox or alters a live native receipt.
"""
import base64
import hashlib
import gzip
import json
from pathlib import Path
import tarfile

OUT = Path(__file__).resolve().parent
PREFIX = "pages/magnetar-rust-sandbox/artifacts/prover-rate/recovery-b/profile/"


def main():
    dest = OUT / "knowledge-export"
    dest.mkdir(exist_ok=True)
    for stale in dest.glob("packet-*.txt"):
        stale.unlink()
    # Freeze executable bytes as well as their exact rerun identities.
    archive = OUT / "frozen-native-binaries.tar.gz"
    if not archive.exists():
        with tarfile.open(archive, "w:gz") as tar:
            for p in sorted((OUT / "bin").iterdir()):
                tar.add(p, arcname="bin/" + p.name)
    manifest = []
    pages = []
    binary_seen = {}
    for path in sorted(OUT.rglob("*")):
        rel = str(path.relative_to(OUT))
        if not path.is_file() or any(s in path.parts for s in ("__pycache__", "knowledge-export", "bin")):
            continue
        # The owned live run is persisted through immutable checkpoints.
        complete = (OUT / "e20/native/final.json").exists()
        if not complete and (rel.startswith("e20/") or rel.startswith("e20-controller.") or rel.startswith("supervisor.")):
            continue
        data = path.read_bytes()
        entry = dict(file=rel, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        try:
            text = data.decode("utf-8")
            if "\x00" in text:
                raise UnicodeError("binary")
            if len(data) > 100000:
                raise UnicodeError("large data transported with lossless compression")
        except UnicodeError:
            compressed = gzip.compress(data, mtime=0)
            if len(compressed) < len(data):
                data = compressed
                entry["compression"] = "gzip"
            entry["transport_bytes"] = len(data)
            if entry["sha256"] in binary_seen:
                entry["binary_parts"] = binary_seen[entry["sha256"]]
            else:
                parts = []
                for i in range(0, len(data), 48000):
                    name = f"binary-parts/{entry['sha256']}.part{i // 48000:04d}.b64"
                    content = base64.b64encode(data[i:i + 48000]).decode() + "\n"
                    pages.append((name, content))
                    parts.append(name)
                binary_seen[entry["sha256"]] = parts
                entry["binary_parts"] = parts
        else:
            pages.append((rel, text))
            entry["text_page"] = rel + ".md"
        manifest.append(entry)
    pages.append(("delivery-manifest.json", json.dumps(manifest, indent=2) + "\n"))
    # Keep transport packets comfortably below individual tool output limits.
    packets = []
    current = ""
    index = []
    for name, text in pages:
        fence = "```"
        while fence in text:
            fence += "`"
        block = f"---FILE: {PREFIX}{name}.md---\n{fence}\n{text}\n{fence}\n---END FILE---\n"
        if len(current) + len(block) > 130000 and current:
            packets.append(current)
            current = ""
        current += block
        index.append(dict(path=PREFIX + name + ".md", packet=len(packets), sha256=hashlib.sha256(text.encode()).hexdigest()))
    if current:
        packets.append(current)
    for i, text in enumerate(packets):
        (dest / f"packet-{i:04d}.txt").write_text(text)
    (dest / "index.json").write_text(json.dumps(index, indent=2) + "\n")
    print(json.dumps(dict(files=len(manifest), pages=len(pages), packets=len(packets))))


if __name__ == "__main__":
    main()
