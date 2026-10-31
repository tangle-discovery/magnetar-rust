#!/usr/bin/env python3
"""Verify/extract the lossless native-log capsule, including Knowledge code pages.

Usage: unpack-cycles-logs.py MANIFEST [OUTPUT_DIRECTORY]
The manifest and part files may be raw JSON/base64, or code pages ending .md.
Without OUTPUT_DIRECTORY, verify every archived byte and print the file count.
"""
import base64, hashlib, io, json, lzma, sys, tarfile
from pathlib import Path

def read(path):
    if not path.exists(): path=Path(str(path)+'.md')
    value=path.read_text()
    if path.suffix=='.md': value=value.split('```',2)[1].lstrip('\n')
    return value

manifest_path=Path(sys.argv[1]); manifest=json.loads(read(manifest_path))
parts=[]
for part in manifest['parts']:
    text=read(manifest_path.parent/part['path'])
    assert hashlib.sha256(text.encode()).hexdigest()==part['sha256'],part['path']
    parts.append(text)
payload=base64.b64decode(''.join(parts))
assert hashlib.sha256(payload).hexdigest()==manifest['xz_sha256']
raw=lzma.decompress(payload)
assert hashlib.sha256(raw).hexdigest()==manifest['tar_sha256']
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
    members=archive.getmembers()
    assert {m.name for m in members}==set(manifest['files'])
    for member in members:
        assert member.isfile() and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        data=archive.extractfile(member).read()
        assert hashlib.sha256(data).hexdigest()==manifest['files'][member.name]['sha256'],member.name
        assert len(data)==manifest['files'][member.name]['bytes']
        if len(sys.argv)>2:
            dest=Path(sys.argv[2])/member.name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
print(f"NATIVE_LOG_CAPSULE_PASS files={len(members)}")
