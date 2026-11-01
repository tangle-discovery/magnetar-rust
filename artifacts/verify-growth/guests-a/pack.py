#!/usr/bin/env python3
"""Immutable Knowledge transport: full evidence archive plus hashed parts."""
from pathlib import Path
import hashlib
import io
import json
import tarfile

ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).parent
files=[p for p in HERE.rglob('*') if p.is_file() and 'transport' not in p.parts and
       '__pycache__' not in p.parts and p.name not in ['evidence-manifest.json','evidence-kit.tar.xz']]
files += [ROOT/'guests/src'/n/'main.rs' for n in ['keccak-f1600','sha256-merkle-path']]
files += [ROOT/'guests'/f'{n}.elf' for n in ['keccak-f1600','sha256-merkle-path']]
manifest={str(p.relative_to(ROOT)):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in files}
(HERE/'evidence-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
files.append(HERE/'evidence-manifest.json')
with tarfile.open(HERE/'evidence-kit.tar.xz',mode='w:xz',preset=9) as tar:
    for p in sorted(files):
        # Reset timestamps and ownership so the transport is reproducible.
        info=tar.gettarinfo(str(p),arcname=str(p.relative_to(ROOT)))
        info.mtime=0; info.uid=info.gid=0; info.uname=info.gname=''
        with p.open('rb') as f:tar.addfile(info,f)
data=(HERE/'evidence-kit.tar.xz').read_bytes()
transport=HERE/'transport'
transport.mkdir(exist_ok=False)
parts=[]
for i in range(0,len(data),98304):
    p=transport/f'evidence-kit.tar.xz.part{i//98304:03d}'
    chunk=data[i:i+98304];p.write_bytes(chunk)
    parts.append(dict(path=str(p.relative_to(ROOT)),sha256=hashlib.sha256(chunk).hexdigest(),bytes=len(chunk)))
(transport/'index.json').write_text(json.dumps(dict(archive_sha256=hashlib.sha256(data).hexdigest(),bytes=len(data),parts=parts),indent=2)+'\n')
print('KNOWLEDGE_TRANSPORT_READY',len(files),'files',len(data),'bytes',len(parts),'parts')
