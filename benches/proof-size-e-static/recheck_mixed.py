#!/usr/bin/env python3
"""Recheck preserved mixed native evidence from a Knowledge-root export."""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
PREFIX=Path("pages/magnetar-rust-sandbox/benches/proof-size-e-static")
def fenced(p):return Path(p).read_text().split("\n",1)[1].rsplit("\n```",1)[0].rstrip("\n")
def main():
    manifest=json.loads(fenced(PREFIX/"mixed-replay.json.md"))
    packet=base64.b64decode("".join(fenced(p) for p in manifest["parts"]),validate=True)
    assert len(packet)==manifest["bytes"] and hashlib.sha256(packet).hexdigest()==manifest["sha256"]
    with tempfile.TemporaryDirectory(prefix=".static-mixed-",dir=Path.cwd()) as directory:
        root=Path(directory)
        with tarfile.open(fileobj=io.BytesIO(packet),mode="r:xz") as archive:
            for m in archive.getmembers():
                p=Path(m.name);assert m.isfile() and not p.is_absolute() and ".." not in p.parts
                target=root/p;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(archive.extractfile(m).read())
        seal=json.loads((root/"seal.json").read_text())
        for n,d in seal["artifact_sha256"].items():assert hashlib.sha256((root/n).read_bytes()).hexdigest()==d,n
        identity=json.loads((root/"native/identity.json").read_text())
        assert hashlib.sha256((root/"full-identity.json").read_bytes()).hexdigest()==identity["base_identity_sha256"]
        argv=sys.argv;sys.argv=["check_mixed.py",str(root/"native")];sys.path.insert(0,str(root/"source"))
        try:exec(compile((root/"source/check_mixed.py").read_text(),"check_mixed.py","exec"),{"__name__":"__main__"})
        finally:sys.argv=argv;sys.path.pop(0)
    print("PREPARED_STATIC_MIXED_REPLAY_PASS packed_G=65536 partial_ROM_retained=1 one_total_argument=1 owner_activation=pending")
if __name__=="__main__":main()
