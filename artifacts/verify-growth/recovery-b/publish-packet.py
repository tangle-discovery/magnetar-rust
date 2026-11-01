#!/usr/bin/env python3
"""Serialize full recovery files for one lossless Knowledge publication.

Code remains literal text. Binary artifacts and large non-code transcripts
use gzip/base64 in one fenced block, with the original length and SHA256.
This script prepares bytes only; the manager calls knowledge_record and
consumes its receipt before making any later publication.
"""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/verify-growth/recovery-b.md"
CODE = {".py", ".rs", ".c", ".sh"}
LANG = {".py": "python", ".rs": "rust", ".c": "c", ".sh": "bash", ".json": "json"}


def artifact(path):
    raw = path.read_bytes()
    relative = path.relative_to(ROOT).as_posix()
    page = "pages/magnetar-rust-sandbox/" + relative + ".md"
    try:
        source = raw.decode("utf-8")
        is_binary = "\x00" in source
    except UnicodeDecodeError:
        is_binary = True
        source = ""
    if is_binary or (len(raw) > 32768 and path.suffix not in CODE):
        encoding = "gzip+base64"
        source = base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")
        language = "text"
    else:
        encoding = "utf-8"
        language = LANG.get(path.suffix, "text")
    fence = "`" * max(3, max((len(m) + 1 for m in re.findall(r"`+", source)), default=3))
    header = ("---\nkind: evidence\n"
              f"source_path: {json.dumps(relative)}\n"
              f"source_bytes: {len(raw)}\n"
              f"sha256: {hashlib.sha256(raw).hexdigest()}\n"
              f"encoding: {encoding}\n---\n")
    content = header + f"\n{fence}{language}\n" + source
    if not content.endswith("\n"):
        content += "\n"
    content += fence + "\n"
    return page, content, {"path": relative, "page": page,
                           "sha256": hashlib.sha256(raw).hexdigest(),
                           "bytes": len(raw), "encoding": encoding}


def main():
    manifest_path = HERE / "publication-manifest.json"
    files = sorted(p for p in HERE.rglob("*") if p.is_file()
                   and p != manifest_path and "publication-receipt" not in p.name)
    records = [artifact(p) for p in files]
    work_page = "pages/magnetar-rust-sandbox/work/verify-growth/recovery-b.md"
    manifest = {"files": [r[2] for r in records], "work_page": work_page,
                "scope": "lossless file transport; not a new scientific or concurrency acceptance"}
    if "--prepare" in sys.argv:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        print("KNOWLEDGE_PACKET_PREPARED files=" + str(len(files) + 1))
        return
    assert json.loads(manifest_path.read_text()) == manifest, "packet changed since --prepare"
    records.append(artifact(manifest_path))
    pages = {work_page: WORK.read_text(), **{r[0]: r[1] for r in records}}
    groups = []
    current, size = {}, 0
    for page, content in pages.items():
        length = len(content.encode("utf-8")) + len(page) + 64
        if current and size + length > 310000:
            groups.append(current)
            current, size = {}, 0
        current[page] = content
        size += length
    if current:
        groups.append(current)
    if "--summary" in sys.argv:
        print(json.dumps({"groups": len(groups), "pages": len(pages),
                          "sizes": [sum(len(c.encode()) for c in g.values()) for g in groups]}))
        return
    if "--group" in sys.argv:
        pages = groups[int(sys.argv[sys.argv.index("--group") + 1])]
    proposal = "\n".join("---FILE: " + p + "---\n" + s.rstrip("\n")
                         + "\n---END FILE---" for p, s in pages.items())
    print(json.dumps({"proposal": proposal,
                      "expectedPageDigests": {p: None for p in pages}}))


if __name__ == "__main__":
    main()
