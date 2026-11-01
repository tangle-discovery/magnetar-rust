#!/usr/bin/env python3
"""Seal actual native outputs without regenerating proofs or historical V2 data."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile

ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/"benches/proof-size-e-static"
OUT=HERE/"rehearsal"

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    identity=json.loads((OUT/"identity.json").read_text())
    for name,digest in identity["artifact_sha256"].items():assert sha(OUT/name)==digest,name
    wt=Path(identity["worktree"])
    for name,digest in identity["companion_sha256"].items():
        assert sha(ROOT/name)==sha(wt/name)==digest,name
    for name,digest in identity["proposed_core_sha256"].items():assert sha(wt/name)==digest,name
    for name,digest in identity["base_core_sha256"].items():assert sha(ROOT/name)==digest,name
    subprocess.run(["python3",HERE/"check_full.py",OUT],cwd=ROOT,check=True)
    files={}
    def add(name,path):files[name]=Path(path)
    for p in OUT.rglob("*"):
        if p.is_file():add("native/"+p.relative_to(OUT).as_posix(),p)
    for name in identity["companion_sha256"]:add("source/"+name,ROOT/name)
    for name in identity["proposed_core_sha256"]:
        add("source/base/"+name,ROOT/name);add("source/proposed/"+name,wt/name)
    scripts=("make_prepared_patch.py","prepared-total-owner.rs","prepared-c3-owner.patch","prepared_full_native.rs","rehearse.py","check_full.py","seal_full.py","recheck_full.py")
    for name in scripts:add("source/benches/proof-size-e-static/"+name,HERE/name)
    for name in identity["workload_sha256"]:add("workloads/"+name,ROOT/name)
    binaries=[wt/"target/release/examples/prepared_full_native",*[p for p in (wt/"target/release/deps").glob("mprove-*") if p.is_file() and "." not in p.name]]
    host_json=json.dumps(identity["host"],sort_keys=True,separators=(",",":")).encode()
    seal=dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),
        crates_tree=subprocess.check_output(["git","rev-parse","HEAD:crates"],cwd=ROOT,text=True).strip(),
        base=identity["base"],patch_sha256=sha(HERE/"prepared-c3-owner.patch"),
        host_sha256=hashlib.sha256(host_json).hexdigest(),commands_sha256=sha(OUT/"commands.json"),
        script_sha256={n:sha(HERE/n) for n in scripts},native_auxiliary_binaries={str(p.relative_to(wt)):sha(p) for p in binaries},
        source_note="The native run began at c0f3009 with the exact companion/proposed-core digests preserved in identity.json; the committed source named here has identical Rust bytes. Core remains unchanged on the delivery branch.",
        artifact_sha256={name:sha(path) for name,path in files.items()})
    seal_path=HERE/"full-seal.json";seal_path.write_text(json.dumps(seal,indent=2)+"\n")
    add("seal.json",seal_path)
    packet=HERE/"full-replay.tar.xz"
    with tarfile.open(packet,"w:xz",preset=6) as archive:
        for name,path in sorted(files.items()):
            info=archive.gettarinfo(str(path),arcname=name)
            info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
            with path.open("rb") as f:archive.addfile(info,f)
    encoded=base64.b64encode(packet.read_bytes()).decode()
    parts=[]
    for i,start in enumerate(range(0,len(encoded),400000)):
        name=f"full-replay.tar.xz.part{i:02}.base64"
        (HERE/name).write_text(encoded[start:start+400000]+"\n")
        parts.append("pages/magnetar-rust-sandbox/benches/proof-size-e-static/"+name+".md")
    manifest=dict(bytes=packet.stat().st_size,sha256=sha(packet),source=seal["source"],base=identity["base"],patch_sha256=seal["patch_sha256"],parts=parts,
        scope="native diagnostic evidence only; core owner activation and independent review pending")
    (HERE/"full-replay.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print("PREPARED_STATIC_FULL_SEALED",manifest["bytes"],manifest["sha256"],"parts",len(parts))

if __name__=="__main__":main()
