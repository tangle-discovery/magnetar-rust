#!/usr/bin/env python3
"""Restore byte-exact native evidence from the archive or Knowledge part files."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import tarfile

def main():
    p=argparse.ArgumentParser(); p.add_argument('--parts'); p.add_argument('--archive'); p.add_argument('--root',default='.')
    a=p.parse_args(); base=Path(__file__).resolve().parent
    manifest=json.loads((base/'evidence/manifest.json').read_text())
    archive=Path(a.archive) if a.archive else base/'evidence/native-evidence.tar.gz'
    if a.parts:
        files=sorted(Path(a.parts).glob('native-evidence.tar.gz.b64.part*'))
        assert len(files)==manifest['parts'],(len(files),manifest['parts'])
        chunks=[]
        for f in files:
            text=f.read_text()
            # Accept decoded code files or their stored one-fence Markdown pages.
            if '```' in text: text=text.split('```',2)[1].split('\n',1)[1]
            chunks.append(text.strip())
        archive.write_bytes(base64.b64decode(''.join(chunks),validate=True))
    assert hashlib.sha256(archive.read_bytes()).hexdigest()==manifest['archive']['sha256']
    with tarfile.open(archive) as t: t.extractall(a.root,filter='data')
    for relative,item in manifest['sha256_of_file_contents'].items():
        path=Path(a.root)/relative
        assert hashlib.sha256(path.read_bytes()).hexdigest()==item['sha256'],relative
    print(f'EVIDENCE_RESTORED {manifest["uncompressed_files"]} files SHA256 MATCH')

if __name__=='__main__': main()
