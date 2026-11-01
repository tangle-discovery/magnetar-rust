#!/usr/bin/env python3
"""Recheck the raw native accounting packet from a Knowledge-root export.

This recomputes bytes and checks the preserved native command outcomes. To rerun
the native binaries, use the packet's pinned source and rehearse.py from git.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile

PREFIX=Path("pages/magnetar-rust-sandbox/benches/proof-size-e-static")
def fenced(path):return Path(path).read_text().split("\n",1)[1].rsplit("\n```",1)[0].rstrip("\n")

def main():
    manifest=json.loads(fenced(PREFIX/"full-replay.json.md"))
    packet=base64.b64decode("".join(fenced(p) for p in manifest["parts"]),validate=True)
    assert len(packet)==manifest["bytes"] and hashlib.sha256(packet).hexdigest()==manifest["sha256"]
    with tempfile.TemporaryDirectory(prefix=".static-full-",dir=Path.cwd()) as directory:
        root=Path(directory)
        with tarfile.open(fileobj=io.BytesIO(packet),mode="r:xz") as archive:
            for member in archive.getmembers():
                p=Path(member.name)
                assert member.isfile() and not p.is_absolute() and ".." not in p.parts
                target=root/p;target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
        seal=json.loads((root/"seal.json").read_text())
        for name,digest in seal["artifact_sha256"].items():assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,name
        assert seal["patch_sha256"]==manifest["patch_sha256"]
        assert hashlib.sha256((root/"source/benches/proof-size-e-static/prepared-c3-owner.patch").read_bytes()).hexdigest()==manifest["patch_sha256"]
        checker=(root/"source/benches/proof-size-e-static/check_full.py").read_text()
        import sys
        argv=sys.argv;sys.argv=["check_full.py",str(root/"native")]
        try:exec(compile(checker,"check_full.py","exec"),{"__name__":"__main__"})
        finally:sys.argv=argv
        d=json.loads((root/"native/checked.json").read_text())
        assert d["cases"]["small"]["saved_B"]==91380 and d["cases"]["e16"]["saved_B"]==93012
    print("PREPARED_STATIC_FULL_REPLAY_PASS rawfiles=4 bytes_exact controls=32 returned_claim_mutations=28 owner_activation=pending")

if __name__=="__main__":main()
