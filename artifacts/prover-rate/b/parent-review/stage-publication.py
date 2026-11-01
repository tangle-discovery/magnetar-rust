#!/usr/bin/env python3
"""Stage full-file Knowledge pages and a lossless native-data capsule."""
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent
STAGE = ROOT.parent / "knowledge-parent-review"
PREFIX = "pages/magnetar-rust-sandbox/"
STAGE.mkdir(exist_ok=True)
OLD = {"canonical-preprocess.patch", "mprove-failure.txt", "source-binding.json",
       "review-state.json", "targeted-test-cleanenv/final.json",
       "targeted-test-cleanenv/launch.json", "targeted-test-cleanenv/stdout.log",
       "targeted-test/final.json", "targeted-test/launch.json", "targeted-test/stderr.log",
       "workspace-tests/launch.json", "workspace-tests/running.json"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def page(path, data, lang):
    s = data.decode("utf-8")
    fence = "`" * max(3, max(map(len, re.findall(r"`+", s)), default=0) + 1)
    body = (f"---\nkind: evidence\nsource_bytes: {len(data)}\n"
            f"source_sha256: {digest(data)}\n---\n\n{fence}{lang}\n" + s)
    if not body.endswith("\n"):
        body += "\n"
    return f"---FILE: {path}---\n" + body + fence + "\n---END FILE---\n"


pages = []
files = {}
objects = {}
binary_files = {}
for p in sorted(OUT.rglob("*")):
    if not p.is_file() or "__pycache__" in p.parts or "native-capsule" in p.parts:
        continue
    rel = p.relative_to(ROOT).as_posix()
    local = p.relative_to(OUT).as_posix()
    data = p.read_bytes()
    if data.startswith(b"\x7fELF"):
        continue  # Build executables are reconstructed from source.
    files[rel] = {"bytes": len(data), "sha256": digest(data)}
    if not data or local in OLD:
        continue
    try:
        data.decode("utf-8")
        binary = p.suffix == ".bin"
    except UnicodeDecodeError:
        binary = True
    if binary:
        h = digest(data)
        objects.setdefault(h, data)
        binary_files[rel] = {**files[rel], "object": "objects/" + h + ".bin"}
        continue
    lang = {".rs": "rust", ".py": "python", ".json": "json",
            ".patch": "diff", ".sh": "bash"}.get(p.suffix, "text")
    pages.append((PREFIX + rel + ".md", data, lang))

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tar:
    for h, data in objects.items():
        info = tarfile.TarInfo("objects/" + h + ".bin")
        info.size = len(data)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(data))
packed = lzma.compress(buf.getvalue(), preset=6)
parts = []
capdir = OUT / "native-capsule"
capdir.mkdir(exist_ok=True)
for i, start in enumerate(range(0, len(packed), 128 * 1024)):
    data = base64.b64encode(packed[start:start + 128 * 1024]) + b"\n"
    rel = f"artifacts/prover-rate/b/parent-review/native-capsule/part-{i:03}.b64"
    parts.append({"path": rel, "bytes": len(data), "sha256": digest(data)})
    (ROOT / rel).write_bytes(data)
    pages.append((PREFIX + rel + ".md", data, "text"))
capsule = {"encoding": "concatenate decoded base64 parts, XZ decode, then tar",
           "sha256": digest(packed), "bytes": len(packed), "parts": parts,
           "files": binary_files}
(capdir / "manifest.json").write_text(json.dumps(capsule, indent=2) + "\n")
pages.append((PREFIX + "artifacts/prover-rate/b/parent-review/native-capsule/manifest.json.md",
              (json.dumps(capsule, indent=2) + "\n").encode(), "json"))
pages.append((PREFIX + "artifacts/prover-rate/b/parent-review/publication-files.json.md",
              (json.dumps(files, indent=2) + "\n").encode(), "json"))
batches = []
current = ""
for path, data, lang in pages:
    block = page(path, data, lang)
    if current and len(current.encode()) + len(block.encode()) > 500000:
        batches.append(current)
        current = ""
    current += block
if current:
    batches.append(current)
for i, block in enumerate(batches):
    (STAGE / f"proposal-{i:03}.txt").write_text(block)
summary = {"pages": len(pages), "batches": len(batches),
           "capsule_bytes": len(packed), "objects": len(objects),
           "files": len(binary_files), "batch_chars": [len(b) for b in batches],
           "batch_sha256": [digest(b.encode()) for b in batches]}
(STAGE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary))
