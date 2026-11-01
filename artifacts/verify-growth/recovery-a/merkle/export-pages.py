#!/usr/bin/env python3
"""Emit exact one-fenced-block Knowledge pages as JSON, one file at a time.

Binary payloads use deterministic gzip/base64 and carry their raw sha256.
Text code/receipt pages preserve source bytes inside a single Markdown fence.
"""
from pathlib import Path
import base64
import gzip
import hashlib
import json
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts)
if len(sys.argv)==1:
    print(json.dumps([str(p.relative_to(ROOT)) for p in files]))
    raise SystemExit
p=ROOT/sys.argv[1]
assert p.resolve().is_relative_to(HERE)
data=p.read_bytes()
digest=hashlib.sha256(data).hexdigest()
is_binary=p.suffix=='.elf' or p.name in ('native-run','rvrun-fixed')
encoding='gzip+base64' if is_binary else 'utf-8'
body=base64.b64encode(gzip.compress(data,mtime=0)).decode() if is_binary else data.decode()
fence='`'*max(3,max((len(s)-len(s.lstrip('`'))+1 for s in body.splitlines()),default=3))
language='base64' if is_binary else {'py':'python','rs':'rust','json':'json','sh':'sh'}.get(p.suffix[1:],'text')
page='pages/magnetar-rust-sandbox/'+str(p.relative_to(ROOT))+'.md'
content=f'---\nkind: evidence\nencoding: {encoding}\nsha256: {digest}\nbytes: {len(data)}\n---\n{fence}{language}\n{body}'
if not content.endswith('\n'):
    content+='\n'
content+=f'{fence}\n'
print(json.dumps(dict(path=page,content=content,sha256=digest,bytes=len(data))))
