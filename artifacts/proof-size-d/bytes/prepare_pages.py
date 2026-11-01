#!/usr/bin/env python3
"""Prepare complete Knowledge file pages for authorized evidence, never secrets."""
import base64, gzip, hashlib, json
from pathlib import Path
SRC=Path(__file__).resolve().parent
DEST=SRC/'packet'
BASE=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/bytes')
SKIP={'historical-build','packet','__pycache__','.git'}
EXEC={'native_receipt','native_historical_receipt','historical_params','check-binding'}
manifest=[]
for f in sorted(SRC.rglob('*')):
    rel=f.relative_to(SRC)
    if not f.is_file() or any(x in SKIP for x in rel.parts) or f.name in EXEC or f.name.endswith('.gz.b64'):continue
    raw=f.read_bytes();path=BASE/(str(rel)+'.md');isbin=f.suffix in ('.bin','.elf')
    if isbin:
        body=base64.b64encode(gzip.compress(raw,mtime=0)).decode()+'\n';lang='base64'
        meta='---\nkind: evidence\nencoding: gzip+base64\noriginal_sha256: '+hashlib.sha256(raw).hexdigest()+'\noriginal_bytes: '+str(len(raw))+'\n---\n'
    else:
        try:body=raw.decode()
        except UnicodeDecodeError:raise ValueError('unclassified binary '+str(f))
        lang={'.py':'python','.rs':'rust','.json':'json','.jsonl':'jsonl','.toml':'toml','.sh':'bash'}.get(f.suffix,'text');meta='---\nkind: evidence\n---\n'
    text=meta+'```'+lang+'\n'+body+('' if body.endswith('\n') else '\n')+'```\n'
    p=DEST/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
    manifest.append({'path':str(path),'source':str(rel),'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'page_bytes':len(text.encode())})
(DEST/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('PREPARED_KNOWLEDGE_FILES',len(manifest))
