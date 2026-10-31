#!/usr/bin/env python3
"""Check saved native receipts and make a portable evidence packet.

Proofs/inputs/public/vk/logs are retained. Duplicate proof copies inside verify
cwd and reproducible byte-flip files are omitted. This checker cannot establish
protocol security or the official jail/reference regimes.
"""
import argparse
import hashlib
import io
import json
import math
from pathlib import Path
import struct
import tarfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root):
    battery=root/"battery"
    data=json.loads((battery/"summary.json").read_text())
    commands=json.loads((battery/"commands.json").read_text())
    assert not data["failures"], data["failures"]
    assert len(data["rows"])==27, len(data["rows"])
    negative=0
    for cmd in commands:
        assert not cmd["timeout"],cmd["name"]
        assert cmd["exit"]>0 if cmd["reject_expected"] else cmd["exit"]==0,cmd["name"]
        negative+=int(cmd["reject_expected"])
        for field in ["wall_s","user_s","system_s","maxrss_kib"]:
            assert math.isfinite(cmd[field]) and cmd[field]>=0,(cmd["name"],field)
        for suffix in ["stdout","stderr"]:
            assert sha(battery/"logs"/(cmd["name"]+"."+suffix))==cmd[suffix+"_sha256"]
    for row in data["rows"]:
        d=battery/row["case"]
        for f,key in [("proof.bin","proof_sha256"),("public.json","public_sha256"),("vk.bin","vk_sha256"),("seed.bin","seed_sha256")]:
            assert sha(d/f)==row[key],(row["case"],f)
        assert row["vk_bytes"]<4096 and row["rvrun_output_matches"]
        b=(d/"proof.bin").read_bytes();lt,ret=struct.unpack_from("<II",b,8)
        assert 1<<lt==row["padded_T"] and ret==row["rvrun_retired"]==row["header_retired"]
        assert row["work"]["retired"]==ret and row["work"]["padded_T"]==1<<lt
        if row["true_trace_requested"]:
            assert row["requested_cycles"]//2<ret<=row["requested_cycles"]
    pilot=[r for r in data["rows"] if r["case"].startswith("fibonacci-flag-")]
    assert len({r["proof_sha256"] for r in pilot})==1
    growth=[]
    for shape in ["fibonacci-scale","memrotate-scale","branchy-scale","tapeflood-scale"]:
        rows=[next(r for r in data["rows"] if r["case"]==f"{shape}-e{k}") for k in [12,14]]
        ratio=rows[1]["proof_bytes"]/rows[0]["proof_bytes"]
        assert ratio<=2,(shape,ratio)
        growth.append(dict(shape=shape,proof_ratio=ratio,T_ratio=rows[1]["padded_T"]/rows[0]["padded_T"],
                           verify_wall_ratio=rows[1]["verify"]["wall_s"]/rows[0]["verify"]["wall_s"]))
    bd=json.loads((root/"boundaries/commands.json").read_text())
    assert len(bd)==16
    assert all(c["reject_expected"] and c["exit"]>0 and not c["timeout"] for c in bd)
    out=json.loads((root/"artifacts/commission-outputs.json").read_text())
    assert len(out["rows"])==15 and all(r["matches"] for r in out["rows"])
    result=dict(cases=len(data["rows"]),commands=len(commands),negative_probes=negative,
                boundary_probes=len(bd),commission_output_matches=15,growth=growth,
                caveat="saved-receipt integrity and scoped CLI checks only; no security, official jail or external-reference verdict")
    (root/"artifacts/validated.json").write_text(json.dumps(result,indent=2)+"\n")
    print(f"NATIVE_RECEIPTS cases={len(data['rows'])} negatives={negative} boundary=16 outputs=15/15")


def pack(root,archive,repo):
    inputs={}
    for f in root.rglob('*'):
        if not f.is_file() or '__pycache__' in f.parts:
            continue
        rel=f.relative_to(root)
        if rel.parts[0] not in ['artifacts','battery','boundaries']:
            continue
        # Keep originals plus compact verification-cwd mutations; duplicate
        # proof/vk/public copies and binary mutations can be reconstructed.
        if 'verify-cwd' in rel.parts and f.name not in ['public.bad.json','vk.other.bin']:
            continue
        if rel.parts[0]=='boundaries' and f.suffix=='.bin':
            continue
        if f.name in ['rustup-init.sh','push.log'] or f.name.startswith('packet-'):
            continue
        inputs['evidence/'+str(rel)]=f
    summary=json.loads((root/'battery/summary.json').read_text())
    for row in summary['rows']:
        f=repo/row['guest'];inputs['repo/'+row['guest']]=f
    for rel in ['Cargo.toml','Cargo.lock','.cargo/config.toml','magnetar.json','scripts/selfcheck.sh','scripts/referee/models.py']:
        inputs['repo/'+rel]=repo/rel
    for f in sorted((repo/'scripts').glob('prover-witness-*')):
        if f.is_file():inputs['repo/scripts/'+f.name]=f
    for f in ['workload-witness-audit.rs','pcs-work-descriptors.rs']:
        inputs['repo/scripts/'+f]=repo/'scripts'/f
    manifest={name:dict(bytes=f.stat().st_size,sha256=sha(f)) for name,f in sorted(inputs.items())}
    raw=(json.dumps(manifest,indent=2)+'\n').encode()
    with tarfile.open(archive,'w:gz',compresslevel=9) as tf:
        for name,f in sorted(inputs.items()):
            info=tarfile.TarInfo(name);info.size=f.stat().st_size;info.mode=0o644;tf.addfile(info,io.BytesIO(f.read_bytes()))
        info=tarfile.TarInfo('packet-manifest.json');info.size=len(raw);info.mode=0o644;tf.addfile(info,io.BytesIO(raw))
    print('PACKET',archive.stat().st_size,sha(archive))


def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--pack',type=Path);p.add_argument('--repo',type=Path,default=Path('repo'));a=p.parse_args()
    validate(a.root)
    if a.pack:pack(a.root,a.pack,a.repo)


if __name__=='__main__':
    main()
