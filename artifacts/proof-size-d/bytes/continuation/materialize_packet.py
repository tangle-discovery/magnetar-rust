#!/usr/bin/env python3
"""Create the exact single-block Knowledge pages used by the local packet run."""
import base64
import gzip
import hashlib
from pathlib import Path

HERE=Path(__file__).resolve().parent
RAW=HERE.parent
PACKET=HERE/'packet'
DEST=PACKET/'pages/magnetar-rust-sandbox/artifacts/proof-size-d/bytes'

def render(path):
    b=path.read_bytes()
    binary=path.suffix in ['.bin','.elf'] or b'\x00' in b
    kind='sources' if path.suffix in ['.py','.rs','.sh'] else 'evidence'
    meta='---\nkind: '+kind+'\nraw_sha256: '+hashlib.sha256(b).hexdigest()+'\nraw_byte_length: '+str(len(b))+'\n'
    if binary:
        encoded=base64.b64encode(gzip.compress(b,mtime=0)).decode()
        body='\n'.join(encoded[i:i+76] for i in range(0,len(encoded),76))
        return meta+'encoding: gzip+base64\n---\n\n```base64\n'+body+'\n```\n'
    lang={'.py':'python','.rs':'rust','.json':'json','.jsonl':'jsonl','.sh':'bash'}.get(path.suffix,'text')
    return meta+'---\n\n```'+lang+'\n'+b.decode()+'\n```\n'

def main():
    needed=['account.py','params.jsonl','historical-25b/params.jsonl',
            'historical-25b/source/guests/scale/bin/fibonacci-scale.e20.elf']
    for case in ['current-4096','current-16384','occupied-4096','occupied-16384','historical-25b']:
        needed += [case+'/'+name for name in ['proof.bin','vk.bin','anatomy.json','receipt.json'] if (RAW/case/name).is_file()]
    for p in HERE.rglob('*'):
        if p.is_file() and not any(x in ['packet','__pycache__'] for x in p.relative_to(HERE).parts) and p.suffix!='.proposal':
            needed.append(str(p.relative_to(RAW)))
    for name in sorted(set(needed)):
        p=DEST/(name+'.md');p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(render(RAW/name))
    print('MATERIALIZED_KNOWLEDGE_PAGES',len(set(needed)))

if __name__=='__main__':
    main()
