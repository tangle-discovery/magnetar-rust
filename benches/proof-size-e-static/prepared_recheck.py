#!/usr/bin/env python3
"""Recheck prepared-static native component artifacts from a Knowledge export."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

PREFIX = Path("pages/magnetar-rust-sandbox/benches/proof-size-e-static")


def fenced(path):
    return Path(path).read_text().split("\n", 1)[1].rsplit("\n```", 1)[0].rstrip("\n")


def main():
    manifest = json.loads(fenced(PREFIX / "prepared-replay.json.md"))
    packet = base64.b64decode("".join(fenced(p) for p in manifest["parts"]), validate=True)
    assert len(packet) == manifest["bytes"]
    assert hashlib.sha256(packet).hexdigest() == manifest["sha256"]
    checker = fenced(PREFIX / "prepared_check.py.md")
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix=".prepared-static-", dir=original) as directory:
        root = Path(directory)
        with tarfile.open(fileobj=io.BytesIO(packet), mode="r:xz") as archive:
            for member in archive.getmembers():
                path = Path(member.name)
                assert member.isfile() and not path.is_absolute() and ".." not in path.parts
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
        try:
            os.chdir(root)
            identity = json.loads(Path("benches/proof-size-e-static/prepared/identity.json").read_text())
            for name,digest in identity["artifact_sha256"].items():
                assert hashlib.sha256(Path(name).read_bytes()).hexdigest() == digest, name
            exec(compile(checker, "prepared_check.py", "exec"), {"__name__":"__main__"})
            assert "test result: ok. 4 passed; 0 failed" in Path("prepared-consumer.log").read_text()
            assert "PASS=14 FAIL=0 SKIP=0" in Path("selfcheck.log").read_text()
            for name in ["e16", "e20"]:
                controls=json.loads(Path(name+"-cli-controls.json").read_text())
                assert [x["exit_code"] for x in controls] == [0,1,1,1,1]
        finally:
            os.chdir(original)
    print("PREPARED_STATIC_REPLAY_PASS native_cells=4 omissions_rejected=16 one_argument_each=1 production_activation=pending")


if __name__ == "__main__":
    main()
