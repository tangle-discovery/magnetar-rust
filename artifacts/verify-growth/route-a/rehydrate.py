#!/usr/bin/env python3
"""Run from Knowledge root. Default: clone frozen source and replay the audit.
--fixtures-only verifies the retained input/proof/key/public byte packet.
"""
import base64,hashlib,io,json,pathlib,subprocess,sys,tarfile
PREFIX=pathlib.Path('pages/magnetar-rust-sandbox/artifacts/verify-growth/route-a')
def body(name):
    s=(PREFIX/(name+'.md')).read_text();fence=chr(96)*3
    return s.split(fence,2)[1].split('\n',1)[1].rsplit('\n',1)[0]
manifest=json.loads(body('fixture-manifest.json'))
blob=base64.b64decode(''.join(body(n) for n in manifest.get('base64_parts',['proof-fixtures.tar.gz.b64'])))
assert hashlib.sha256(blob).hexdigest()==manifest['sha256']
with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
    for label in ('main','rc3','rc4'):
        d=json.loads(body(label+'/summary-final.json'))
        for key,rel in [('proof','jail/proof.bin'),('vk','jail/vk.bin'),('public','jail/public.json'),('input','seed.bin')]:
            b=tf.extractfile(label+'/'+rel).read()
            assert hashlib.sha256(b).hexdigest()==d['hashes'][key]['sha256']
print('FROZEN_FIXTURES_SHA256_OK')
if '--fixtures-only' in sys.argv:sys.exit(0)
dst=pathlib.Path('.route-a-rerun/repo').resolve()
assert not dst.exists(), 'use a fresh directory or retain the previous replay separately'
dst.parent.mkdir(parents=True,exist_ok=True)
subprocess.run(['git','clone','https://github.com/tangle-discovery/magnetar-rust',str(dst)],check=True)
subprocess.run(['git','checkout','--detach','9a945f651e3b2f2e1b1e78901c497ea10b9872e5'],cwd=dst,check=True)
out=dst/'artifacts/verify-growth/route-a';out.mkdir(parents=True)
for name in ('env.sh','check.sh','rerun.sh','tensor_audit.rs','mutate_round.rs','source_order.py','reproduce.py'):
    (out/name).write_text(body({'env.sh':'env-final.sh','check.sh':'check-final.sh','rerun.sh':'rerun-final.sh','tensor_audit.rs':'tensor_audit-final.rs','source_order.py':'source_order-final.py','reproduce.py':'reproduce-final.py'}.get(name,name))+'\n')
subprocess.run(['bash','artifacts/verify-growth/route-a/rerun.sh'],cwd=dst,check=True)
