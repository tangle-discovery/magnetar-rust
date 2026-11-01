#!/usr/bin/env python3
"""Archive only explicit public experiment files and native/guest snapshots."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--name',default='final-evidence')
    p.add_argument('--require-pair',action='store_true')
    a=p.parse_args()
    if a.require_pair:
        assert json.loads((HERE/'recovery/pair.json').read_text())['status']=='FINISHED'
    members={}
    for path in sorted(HERE.rglob('*')):
        rel=path.relative_to(HERE)
        if path.is_file() and rel.parts[0] not in ['exports','knowledge-stage','__pycache__'] and '-capsule-check' not in rel.parts[0] and '__pycache__' not in rel.parts:
            if path.name in ['check-binding','dimensions','tensor-extracted']: continue
            if rel.parts[0]=='recovery' and not a.require_pair: continue
            members['evidence/'+str(rel)]=path.read_bytes()
    for name in ['magnetar-verify']:
        members['native/'+name]=(ROOT/'target/release'/name).read_bytes()
    for k in [12,14,20]:
        name=f'fibonacci-scale.e{k}.elf'
        members['guests/'+name]=(ROOT/'guests/scale/bin'/name).read_bytes()
    manifest={'kind':'evidence','scope':'completed pair and bounded controls' if a.require_pair else 'bounded controls only; repaired full256 unknown',
        'frozen_native_source':'464ca04','files':{n:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in members.items()}}
    out=HERE/'exports';out.mkdir(exist_ok=True)
    archive=out/(a.name+'.tar.xz')
    with tarfile.open(archive,'w:xz',preset=6) as tar:
        for name,blob in members.items():
            info=tarfile.TarInfo(name);info.size=len(blob);info.mtime=0;info.mode=0o755 if name.startswith('native/') else 0o644
            tar.addfile(info,io.BytesIO(blob))
        blob=(json.dumps(manifest,indent=2)+'\n').encode()
        info=tarfile.TarInfo('manifest.json');info.size=len(blob);info.mtime=0;tar.addfile(info,io.BytesIO(blob))
    index={'archive':archive.name,'bytes':archive.stat().st_size,'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'files':len(members),'scope':manifest['scope']}
    (out/(a.name+'-index.json')).write_text(json.dumps(index,indent=2)+'\n')
    print(json.dumps(index))


if __name__=='__main__':main()
