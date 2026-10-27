#!/usr/bin/env python3
"""Archive native proof artifacts and issue machine-readable publication data."""
import base64
import hashlib
import json
from pathlib import Path
import tarfile
from capture import ART, ARM, REPO, save, sha

def main():
    folder=ARM/'evidence'; folder.mkdir(exist_ok=True)
    archive=folder/'native-evidence.tar.gz'
    files=[p for p in ART.rglob('*') if p.is_file() and p.name not in ['native-forge','rustup-init.sh']
           and p.suffix not in ['.html']]
    with tarfile.open(archive,'w:gz',compresslevel=9) as tar:
        for path in sorted(files): tar.add(path,arcname=str(path.relative_to(REPO)),recursive=False)
    raw=archive.read_bytes(); encoded=base64.b64encode(raw).decode()
    chunks=[encoded[i:i+60000] for i in range(0,len(encoded),60000)]
    manifest={'archive':sha(archive),'uncompressed_files':len(files),'parts':len(chunks),
              'part_encoding':'concatenate fenced base64 text in numeric order; base64-decode to tar.gz',
              'unpack_command':['python3','work/verify-growth/adversarial-references/unpack_evidence.py','--parts','<directory with extracted part files>'],
              'sha256_of_file_contents':{str(p.relative_to(REPO)):sha(p) for p in files}}
    save(folder/'manifest.json',manifest)
    for i,chunk in enumerate(chunks): (folder/f'native-evidence.tar.gz.b64.part{i:03d}').write_text(chunk+'\n')
    print(json.dumps({'archive':manifest['archive'],'files':len(files),'parts':len(chunks)}))

if __name__=='__main__': main()
