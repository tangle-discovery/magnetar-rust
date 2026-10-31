#!/usr/bin/env python3
"""Package only this validator's tracked artifacts and fenced Knowledge pages.

Native mutation inputs regenerate from the included honest bundle. Credentials,
home directories and unrelated repository paths are never archive inputs.
"""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
PREFIX = 'artifacts/prover-rate/early-commitment-validation/'
PAGE = 'pages/magnetar-rust-sandbox/work/prover-rate/artifacts/early-commitment-validation/'
DEST = HERE/'publication'
DEST.mkdir(exist_ok=True)
if any(DEST.iterdir()):
    raise ValueError('publication directory must be new')
paths = [Path(p) for p in subprocess.check_output(['git','ls-files',PREFIX],text=True).splitlines()
         if '/publication/' not in p and not p.endswith('/package-manifest.json')]
inventory = []
archive = HERE/'evidence.tar.xz'
with tarfile.open(archive, 'w:xz', preset=6) as tf:
    for p in paths:
        data = p.read_bytes()
        inventory.append(dict(path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
        ti = tarfile.TarInfo(str(p))
        ti.size, ti.mtime, ti.mode = len(data), 0, 0o755 if p.name=='magnetar-verify' else 0o644
        tf.addfile(ti,io.BytesIO(data))
with tarfile.open(archive,'r:xz') as tf:
    for item in inventory:
        data=tf.extractfile(item['path']).read()
        if len(data)!=item['bytes'] or hashlib.sha256(data).hexdigest()!=item['sha256']:
            raise ValueError('archive roundtrip mismatch '+item['path'])
blocks=[]
page_inventory=[]
def block(path, text, language='text'):
    path=path.replace('+','plus')
    # One outer fenced block, even for Markdown containing inner fences.
    matches=[len(m[0]) for m in re.finditer(r'`+',text)]
    fence='`'*max(3,max(matches,default=0)+1)
    body=f'{fence}{language}\n{text}'
    if not text.endswith('\n'):
        body+='\n'
    body+=f'{fence}\n'
    proposal=f'---FILE: {path}---\n{body}---END FILE---\n'
    blocks.append(proposal)
    page_inventory.append(dict(path=path,source_bytes=len(text.encode()),source_sha256=hashlib.sha256(text.encode()).hexdigest()))
for p in paths:
    # Full original mounts are in the archive and their source-bound prior
    # published archive. Avoid duplicating their external-source pages here.
    if '/mounted/' in str(p) or p.name in ('quick-calibration.json','.gitignore'):
        continue
    data=p.read_bytes()
    if b'\0' in data:
        continue
    try:
        text=data.decode('utf-8')
    except UnicodeDecodeError:
        continue
    rel=str(p)[len(PREFIX):]
    language={'.py':'python','.sh':'bash','.json':'json','.md':'markdown'}.get(p.suffix,'text')
    if len(data)>100000:
        parts=[]
        for n, start in enumerate(range(0,len(text),24000)):
            part_path=PAGE+rel+f'.part{n:03d}.txt.md'
            chunk=text[start:start+24000]
            block(part_path,chunk)
            parts.append(dict(path=part_path,characters=len(chunk),sha256=hashlib.sha256(chunk.encode()).hexdigest()))
        block(PAGE+rel+'.md',json.dumps(dict(kind='evidence-file-index',original_file=str(p),
                original_sha256=hashlib.sha256(data).hexdigest(),original_bytes=len(data),
                reconstruction='For each part take the first characters characters from its single fenced block, then concatenate in order and verify the original hash. A framing newline may follow those characters.',parts=parts),indent=2),'json')
    else:
        block(PAGE+rel+'.md',text,language)
encoded=base64.b64encode(archive.read_bytes()).decode()
parts=[]
for n,start in enumerate(range(0,len(encoded),32000)):
    chunk=encoded[start:start+32000]
    path=PAGE+f'encoded/part{n:03d}.b64.txt.md'
    block(path,chunk+'\n','base64')
    parts.append(dict(path=path,base64_characters=len(chunk),sha256=hashlib.sha256(chunk.encode()).hexdigest()))
manifest=dict(kind='evidence',artifact_snapshot_commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
              archive_path=str(archive),archive_bytes=archive.stat().st_size,
              archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
              parts=parts,files=inventory,pages=page_inventory,
              reconstruct='Read parts in order, take each single fenced block, remove whitespace, concatenate, base64-decode, verify archive SHA256, then extract the tar.xz. Every archive file is independently hashed. No authentication files included.')
(HERE/'package-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
# Manifest is self-contained and larger than typical pages. Keep its file
# inventory in parts; the compact index names the exact encoded archive.
compact={k:v for k,v in manifest.items() if k not in ('files','pages')}
block(PAGE+'archive-manifest.json.md',json.dumps(compact,indent=2)+'\n','json')
for n,start in enumerate(range(0,len(inventory),100)):
    block(PAGE+f'archive-files-{n:02d}.json.md',json.dumps(inventory[start:start+100],indent=2)+'\n','json')
payload=''
batch=0
for b in blocks:
    if payload and len((payload+b).encode())>150000:
        (DEST/f'proposal-{batch:03d}.txt').write_text(payload)
        batch+=1
        payload=''
    payload+=b
if payload:
    (DEST/f'proposal-{batch:03d}.txt').write_text(payload)
(DEST/'index.json').write_text(json.dumps(dict(proposals=batch+1,pages=len(blocks),archive_bytes=archive.stat().st_size,
            archive_sha256=manifest['archive_sha256'],archive_parts=len(parts)),indent=2)+'\n')
print((DEST/'index.json').read_text(),end='')
