#!/usr/bin/env python3
"""Seal the supplemental mixed native files without repeating earlier runs."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/"benches/proof-size-e-static"
OUT=HERE/"mixed-native"
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
    identity=json.loads((OUT/"identity.json").read_text())
    for n,d in identity["artifacts"].items():assert sha(OUT/n)==d,n
    subprocess.run(["python3",HERE/"check_mixed.py",OUT],check=True,cwd=ROOT)
    files={"native/"+p.relative_to(OUT).as_posix():p for p in OUT.rglob("*") if p.is_file()}
    for n in ("check_full.py","check_mixed.py","rehearse_mixed.py","seal_mixed.py","recheck_mixed.py"):
        files["source/"+n]=HERE/n
    files["full-identity.json"]=HERE/"rehearsal/identity.json"
    files["full-seal.json"]=HERE/"full-seal.json"
    seal=dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),rust_source="a43adda4cc51f7e4ffef9c5739b6efa2f3ed4d03",artifact_sha256={n:sha(p) for n,p in files.items()})
    seal_path=HERE/"mixed-seal.json";seal_path.write_text(json.dumps(seal,indent=2)+"\n");files["seal.json"]=seal_path
    packet=HERE/"mixed-replay.tar.xz"
    with tarfile.open(packet,"w:xz",preset=6) as archive:
        for name,path in sorted(files.items()):
            info=archive.gettarinfo(str(path),arcname=name);info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
            with path.open("rb") as f:archive.addfile(info,f)
    encoded=base64.b64encode(packet.read_bytes()).decode();parts=[]
    for i,start in enumerate(range(0,len(encoded),400000)):
        name=f"mixed-replay.tar.xz.part{i:02}.base64";(HERE/name).write_text(encoded[start:start+400000]+"\n")
        parts.append("pages/magnetar-rust-sandbox/benches/proof-size-e-static/"+name+".md")
    manifest=dict(bytes=packet.stat().st_size,sha256=sha(packet),parts=parts,source=seal["source"],rust_source=seal["rust_source"],scope="supplemental real C3 partial-ROM/full-RAM0 native replay; no production activation")
    (HERE/"mixed-replay.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print("PREPARED_STATIC_MIXED_SEALED",manifest["bytes"],manifest["sha256"],"parts",len(parts))
if __name__=="__main__":main()
