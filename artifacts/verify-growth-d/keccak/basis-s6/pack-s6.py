#!/usr/bin/env python3
"""Freeze this worker's checked code/receipts and honest proof arms for Knowledge.

Large duplicate modified-proof binaries and the rebuildable native binding
helper are omitted explicitly; command receipts remain in the archive. Both
honest matched proof binaries, exact seeds, public instances and keys are kept.
"""
import base64,hashlib,io,json,pathlib,subprocess,tarfile
D=pathlib.Path(__file__).resolve().parent;R=D.parents[3]
selected=[];excluded=[]
for p in sorted(D.rglob('*')):
    if not p.is_file():continue
    rel=p.relative_to(D)
    if any(x in rel.parts for x in ('publication','__pycache__')):continue
    if p.name.startswith('evidence.') or p.name.startswith('evidence-manifest'):continue
    if p.name=='rustup-init.sh':excluded.append(str(rel));continue
    keep=p.stat().st_size<500000 or p.name=='theta-smt.smt2'
    if p.name=='proof.bin' and rel.parts[0] in ('before-proof','shear-proof'):keep=True
    if keep:selected.append(p)
    else:excluded.append(str(rel))
stream=io.BytesIO()
with tarfile.open(fileobj=stream,mode='w:gz',compresslevel=9) as t:
    for p in selected:t.add(p,arcname=str(p.relative_to(R)),recursive=False)
archive=stream.getvalue();parts=[]
for i,start in enumerate(range(0,len(archive),270000)):
    p=D/f'evidence.{i:02d}.b64';p.write_bytes(base64.b64encode(archive[start:start+270000]))
    parts.append({'path':str(p.relative_to(R)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
report={'archive_sha256':hashlib.sha256(archive).hexdigest(),'archive_bytes':len(archive),
        'parts':parts,'file_sha256':{str(p.relative_to(R)):hashlib.sha256(p.read_bytes()).hexdigest() for p in selected},
        'omitted_rebuildable_or_duplicate_files':excluded,
        'source_git':subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip(),
        'scope':'Checked partial guest evidence only;4096fit failed, universal feasibility UNKNOWN. Initialized data remains zero. Old861720B proof measurements are separate.',
        'rerun':'python3 artifacts/verify-growth-d/keccak/basis-s6/unpack-s6.py'}
(D/'evidence-manifest-s6.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'PACK_S6 files={len(selected)} archive_bytes={len(archive)} parts={len(parts)}')
