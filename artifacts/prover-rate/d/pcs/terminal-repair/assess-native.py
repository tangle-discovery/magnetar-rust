#!/usr/bin/env python3
"""Independent assessment of frozen observations/public bytes; no producer verdict read."""
import argparse,hashlib,json,pathlib,struct,math
ap=argparse.ArgumentParser();ap.add_argument('directory');args=ap.parse_args();d=pathlib.Path(args.directory)
o=json.loads((d/'observations.json').read_text());h=json.loads((d/'hashes.json').read_text())
roles={r['label']:r for r in o['commands']}
proof=(d/'verifier/proof.bin').read_bytes()
rejections=['byteflip','wrong-output','cross-program','stale-rom-root','stale-ram0-root','bottom-oracle','final-w','wrong-request']
if proof.count(b'MTPCSv02')==1:rejections+=['joint-source-row','joint-source-path']
expected={'canary-build','read-denial','preprocess','preprocess-other','prove','honest',
          *rejections}
assert set(roles)==expected and len(o['commands'])==len(expected), 'incomplete/duplicate commands'
for row in o['commands']:
    assert type(row['exit']) is int and row['exit']>=0, 'unfinished/signalled command'
    assert type(row['wall_s']) in (int,float) and math.isfinite(row['wall_s']) and row['wall_s']>=0
for name in ['canary-build','read-denial','preprocess','preprocess-other','prove','honest']:assert roles[name]['exit']==0,name
for name in rejections:assert roles[name]['exit']>0,name
assert roles['honest']['landlock'] and all(roles[n]['landlock'] for n in rejections)
assert o['landlock_abi']>=1
lines=(d/'read-denial.stdout').read_text().splitlines();assert len(lines)==3
assert all('read_error_kind=PermissionDenied errno=Some(13)' in line for line in lines),lines
for name,meta in h.items():
    p=d/name
    if name.startswith(('producer/','verifier/')) or name.endswith(('.stdout','.stderr')) or name=='observations.json':
        assert p.is_file(), 'missing native evidence: '+name
    if p.is_file():assert hashlib.sha256(p.read_bytes()).hexdigest()==meta['sha256'],name
seed=bytes.fromhex(o['seed']);a,b,c,_=struct.unpack('<4Q',seed)
for _ in range(16+(a&31)):b,c=c,(b+c)&((1<<64)-1)
want=struct.pack('<Q',b)
public=json.loads((d/'verifier/public.json').read_text())
assert bytes.fromhex(public['input'])==seed
assert bytes.fromhex(public['output'])==want
vk=(d/'verifier/vk.bin').read_bytes();assert len(vk)==155 and len(vk)<=4096
for label,index in [('stale-rom-root',43),('stale-ram0-root',83)]:
    changed=(d/'verifier'/(label+'.bin')).read_bytes()
    assert [i for i,(x,y) in enumerate(zip(vk,changed)) if x!=y]==[index]
proof=(d/'verifier/proof.bin').read_bytes();flip=(d/'verifier/byteflip.bin').read_bytes()
assert [i for i,(x,y) in enumerate(zip(proof,flip)) if x!=y]==[len(proof)//2]
for label,index in [('bottom-oracle',len(proof)-33),('final-w',len(proof)-1)]:
    changed=(d/'verifier'/(label+'.bin')).read_bytes()
    assert [i for i,(x,y) in enumerate(zip(proof,changed)) if x!=y]==[index]
print('NATIVE_RECOMPUTED_ASSESSMENT_PASS',json.dumps(dict(output_hex=want.hex(),vk_bytes=len(vk),proof_bytes=len(proof),honest=1,rejections=len(rejections),read_denials=3,scope='Native diagnostic only; root integration and full theorem remain pending')))
