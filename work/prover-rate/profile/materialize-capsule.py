#!/usr/bin/env python3
"""Recover exact artifacts from Knowledge code pages; reject altered transport."""
from pathlib import Path,PurePosixPath
import argparse,base64,hashlib,io,json,tarfile
def payload(path):
 text=path.read_text();lines=text.splitlines(keepends=True)
 fence=[i for i,l in enumerate(lines) if l.strip().startswith('```')]
 assert len(fence)==2,(path,'expected one fenced block')
 return ''.join(lines[fence[0]+1:fence[1]])
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--knowledge-root',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
 prefix='pages/magnetar-rust-sandbox/work/prover-rate/profile/'
 manifest=json.loads(payload(a.knowledge_root/(prefix+'artifacts/capsule-manifest.json.md')))
 chunks=[]
 for part in manifest['parts']:
  text=payload(a.knowledge_root/part['page']).strip()+'\n'
  assert hashlib.sha256(text.encode()).hexdigest()==part['sha256_text']
  chunks.append(text.strip())
 raw=base64.b64decode(''.join(chunks),validate=True)
 assert len(raw)==manifest['archive_bytes'] and hashlib.sha256(raw).hexdigest()==manifest['archive_sha256']
 with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as tar:
  for member in tar:
   p=PurePosixPath(member.name)
   assert member.isfile() and not p.is_absolute() and '..' not in p.parts
   assert member.name in manifest['files']
   b=tar.extractfile(member).read();expected=manifest['files'][member.name]
   assert len(b)==expected['bytes'] and hashlib.sha256(b).hexdigest()==expected['sha256']
   out=a.out/member.name;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b)
 print('EXACT_PROFILE_CAPSULE_MATERIALIZED')
if __name__=='__main__':main()
