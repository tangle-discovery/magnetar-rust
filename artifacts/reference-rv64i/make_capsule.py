#!/usr/bin/env python3
"""Lossless, per-file hash-checked Knowledge capsule with shared text chunks.

No experiment file is dropped. Exact UTF-8 lines are deduplicated globally
before compression, avoiding repeated GDB logs dominating transport size.
"""
from pathlib import Path
import base64, hashlib, json, subprocess, zlib

HERE=Path(__file__).resolve().parent
REPO=HERE.parent.parent
paths=[REPO/x for x in subprocess.check_output(
    ['git','-C',str(REPO),'ls-files','artifacts/reference-rv64i','scripts/referee/rvref.py']
).decode().splitlines()]
paths+=list(Path('/home/agent/inputs').rglob('*'))
paths+=list((REPO.parent/'.codex/skills').rglob('SKILL.md'))
chunks=[]
index={}
files={}
for f in sorted(paths):
    if not f.is_file(): continue
    if str(f).startswith('/home/agent/inputs/'):
        name='inputs/'+str(f.relative_to('/home/agent/inputs'))
    elif f.is_relative_to(REPO.parent/'.codex/skills'):
        name='skills/'+str(f.relative_to(REPO.parent/'.codex/skills'))
    else:
        name=str(f.relative_to(REPO))
    data=f.read_bytes()
    ids=[]
    for line in data.decode('utf-8').splitlines(keepends=True):
        if line not in index:
            index[line]=len(chunks)
            chunks.append(line)
        ids.append(index[line])
    assert ''.join(chunks[i] for i in ids).encode('utf-8')==data
    files[name]={'sha256':hashlib.sha256(data).hexdigest(),'chunks':ids}
raw=json.dumps({'files':files,'chunks':chunks},sort_keys=True,separators=(',',':')).encode()
encoded=base64.b64encode(zlib.compress(raw,9)).decode()
out=HERE/'tools/knowledge-store/pages/magnetar-rust-sandbox/work/reference-rv64i/artifacts'
out.mkdir(parents=True,exist_ok=True)
for f in out.glob('capsule-part-*.json.md'): f.unlink()
parts=[]
for i,j in enumerate(range(0,len(encoded),800000)):
    name=f'capsule-part-{i:02d}.json.md'
    parts.append(name)
    (out/name).write_text('```json\n'+json.dumps({'data':encoded[j:j+800000]},separators=(',',':'))+'\n```\n')
cap={'encoding':'zlib+base64 JSON with globally deduplicated exact UTF-8 line chunks',
     'sha256':hashlib.sha256(raw).hexdigest(),
     'source_commit':subprocess.check_output(['git','-C',str(REPO),'rev-parse','HEAD']).decode().strip(),
     'file_count':len(files),'parts':parts}
(out/'capsule.json.md').write_text('```json\n'+json.dumps(cap,indent=2)+'\n```\n')
(out/'reproduce.py.md').write_text('```python\n'+(HERE/'reproduce.py').read_text()+'\n```\n')
print(f'CAPSULE {len(files)} files; {len(chunks)} shared chunks; {len(encoded)} encoded bytes; {len(parts)} parts')
