#!/usr/bin/env python3
"""Recheck the complete v2 replay from a Knowledge-store-root export.

Extract this file's fenced block and execute it from that store root. The
packet is treated as data; the independent byte checker comes from its own
listed code page. No native timing or independent scientific verdict is inferred.
"""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile

PREFIX = Path("pages/magnetar-rust-sandbox/benches/proof-size-e-static")


def fenced(path):
    text = Path(path).read_text()
    body = text.split("\n", 1)[1].rsplit("\n```", 1)[0]
    return body.rstrip("\n")


def main():
    manifest = json.loads(fenced(PREFIX / "replay-v2.json.md"))
    packet = base64.b64decode("".join(fenced(p) for p in manifest["parts"]), validate=True)
    assert len(packet) == manifest["bytes"]
    assert hashlib.sha256(packet).hexdigest() == manifest["sha256"]
    checker = fenced(PREFIX / "check.py.md")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with tarfile.open(fileobj=io.BytesIO(packet), mode="r:xz") as archive:
            # Only plain data files with in-workspace relative names are allowed.
            for member in archive.getmembers():
                path = Path(member.name)
                assert member.isfile() and not path.is_absolute() and ".." not in path.parts
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
        for name in ["e16", "e20"]:
            out = root / "benches/proof-size-e-static" / name
            identity = json.loads((out / "identity.json").read_text())
            for artifact in ["proof.bin", "proof.dictionary.bin", "joint.native.bin", "joint.dictionary.bin", "vk.bin", "public.json", "input.bin"]:
                digest = identity["sha256"][f"benches/proof-size-e-static/{name}/{artifact}"]
                assert hashlib.sha256((out / artifact).read_bytes()).hexdigest() == digest
            sys.argv = ["check.py", str(out)]
            exec(compile(checker, str(PREFIX / "check.py.md"), "exec"), {"__name__": "__main__"})
            controls = json.loads((out / "cli-controls.json").read_text())
            assert [c["name"] for c in controls] == ["honest", "modified-proof", "modified-output", "modified-key", "modified-request"]
            assert [c["exit_code"] for c in controls] == [0, 1, 1, 1, 1]
        # Historical v1 rerun is a comparator, with its native source hash fixed.
        old = root / "baseline/e16"
        assert hashlib.sha256((old / "proof.bin").read_bytes()).hexdigest() == "a05e97f57018dc17ce444fe020f2aeec5e56a77f6a1d0df7f931f7dd17e99ccc"
        assert (old / "proof.dictionary.bin").stat().st_size == 908988
        assert "PASS=14 FAIL=0 SKIP=0" in (root / "benches/proof-size-e-static/e16/selfcheck.log").read_text()
    print("STATIC_CODEC_V2_REPLAY_PASS e16=957404->906431 e20=1189212->1115296 key=155 public=187")


if __name__ == "__main__":
    main()
