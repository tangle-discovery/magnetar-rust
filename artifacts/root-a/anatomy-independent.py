#!/usr/bin/env python3
"""Independent 07ebbc0 e20 framing, codec accounting and native verification."""
from pathlib import Path
import argparse, datetime, hashlib, json, struct, subprocess

ap=argparse.ArgumentParser()
ap.add_argument('--worker-root', type=Path, required=True)
ap.add_argument('--out', type=Path, required=True)
a=ap.parse_args()
root=Path(__file__).resolve().parents[2]
worker=a.worker_root.resolve()
d=worker/'artifacts/proof-size/anatomy-a/before/e20'
b=(d/'proof.bin').read_bytes()
receipt=json.loads((d/'receipt.json').read_text())
anatomy=json.loads((d/'anatomy.json').read_text())
assert hashlib.sha256(b).hexdigest()==receipt['proof_sha256']==anatomy['proof_sha256']
assert len(b)==905316
assert b[:4]==b'MAGP'
p=16
sections=[]
for name in ['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']:
    n=struct.unpack_from('<I',b,p)[0];p+=4
    assert n<=len(b)-p
    sections.append(dict(name=name,offset=p,bytes=n));p+=n
assert p==len(b)
assert [(x['name'],x['bytes'],x['offset']) for x in sections]==[(x['name'],x['bytes'],x['offset']) for x in anatomy['sections']]
assert sum(x['bytes'] for x in sections)+60==len(b)
# Worker codec counts cover section payloads; the fixed frame is separate.
assert sum(v for k,v in anatomy['codec_counts'].items() if k.endswith('_bytes'))+60==len(b)
assert sections[-1]['bytes']==566152
assert struct.unpack_from('<I',b,20)[0]==1048576
assert len((d/'vk.bin').read_bytes())==155
public=json.loads((d/'public.json').read_text())
seed=bytes.fromhex(receipt['input_hex'])
assert hashlib.sha256((worker/'guests/scale/bin/fibonacci-scale.e20.elf').read_bytes()).hexdigest()==receipt['elf_sha256']
assert bytes.fromhex(public['input'])==seed
out=a.out.resolve();out.mkdir(exist_ok=False,parents=True)
cmd=[str(root/'target/release/magnetar-verify'),'--vk',str(d/'vk.bin'),'--cycles','1048576','--proof',str(d/'proof.bin'),'--public',str(d/'public.json')]
r=subprocess.run(cmd,capture_output=True,text=True)
(out/'honest.log').write_text(r.stdout+r.stderr)
assert r.returncode==0,r.stderr
f=out/'flipped.bin';data=bytearray(b);data[len(b)//2]^=1;f.write_bytes(data)
cmd2=cmd.copy();cmd2[6]=str(f)
bad=subprocess.run(cmd2,capture_output=True,text=True)
(out/'flipped.log').write_text(bad.stdout+bad.stderr)
assert bad.returncode>0
result=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
 worker_source='cdf39b7e42f06819c571f10281d85aff9b4f20c3',
 protocol_source=receipt['source_code_commit'],
 root_source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
 proof_sha256=hashlib.sha256(b).hexdigest(),
 native_verifier_sha256=hashlib.sha256((root/'target/release/magnetar-verify').read_bytes()).hexdigest(),
 total_bytes=len(b),mosaic_bytes=566152,framing_bytes=60,sections=sections,
 codec_conservation=True,root_native_honest_exit=r.returncode,root_native_flip_exit=bad.returncode,
 retired_rv64i=receipt['retired_rv64i'],padded_rows=receipt['padded_rows'],commands=[cmd,cmd2],
 instrument_correction='Initial independent assertion omitted the separately reported 60-byte frame; source/accounting unchanged.',
 scope='Independent framing/codec byte conservation and native verification of worker proof. No new prove, stage profile or scale-guest output reference; security remains open.')
(out/'receipt.json').write_text(json.dumps(result,indent=2)+'\n')
print('ANATOMY_INDEPENDENT_PASS',json.dumps(dict(bytes=len(b),mosaic_bytes=566152,sections=len(sections))))
