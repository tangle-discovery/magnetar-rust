#!/usr/bin/env python3
"""Replay native wrapper allocations from a self-contained Knowledge corpus."""
import base64
import hashlib
import json
import resource
import struct
import subprocess
import sys
import tempfile
import types
import zlib
from pathlib import Path

code, corpus_path, binary_path = map(Path, sys.argv[1:])
module=types.ModuleType('anatomy_reference')
exec(code.read_text().split('```python\n',1)[1].rsplit('```',1)[0],module.__dict__)
corpus=json.loads(corpus_path.read_text());binary=json.loads(binary_path.read_text())
proof=zlib.decompress(base64.b64decode(corpus['proof_zlib_base64'],validate=True))
vk=bytes.fromhex(corpus['vk_hex']);executable=zlib.decompress(base64.b64decode(binary['elf_zlib_base64'],validate=True))
assert hashlib.sha256(proof).hexdigest()==corpus['proof_sha256']
assert hashlib.sha256(executable).hexdigest()==binary['sha256']==corpus['binding']['binaries']['magnetar-verify']
assert hashlib.sha256(vk).hexdigest()==corpus['binding']['selected_case']['vk_sha256']
public=binary['public_json'].encode();assert hashlib.sha256(public).hexdigest()==corpus['binding']['selected_case']['public_sha256']
r=module.analyze(proof);mos=r['sections'][-1]['start'];g=r['openings']['G'];rom_base=g['end']+4
bases={'G':0,'ROM':rom_base,'RAM0':rom_base+module.u32(proof,mos+g['end'])}

def limit():
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

observations=[]
with tempfile.TemporaryDirectory(prefix='merkle-certificate-',dir=Path.cwd()) as temporary:
    p=Path(temporary);exe=p/'verify';exe.write_bytes(executable);exe.chmod(0o700)
    (p/'vk').write_bytes(vk);(p/'public.json').write_bytes(public)
    for name in ['honest','G','ROM','RAM0']:
        bad=bytearray(proof);offset=None
        if name!='honest':
            offset=mos+bases[name]+32*r['openings'][name]['wrapper_log']+32+(32 if name=='G' else 0)
            struct.pack_into('<I',bad,offset,0xffffffff)
        (p/'proof').write_bytes(bad)
        run=subprocess.run([str(exe),'--vk',str(p/'vk'),'--cycles','4096','--proof',str(p/'proof'),'--public',str(p/'public.json')],capture_output=True,text=True,preexec_fn=limit)
        observations.append({'case':name,'offset':offset,'exit':run.returncode,'stderr':run.stderr})
print(json.dumps(observations,indent=2))
assert observations[0]['exit']==0
assert observations[1]['exit']==1
for x in observations[2:]:
    assert x['exit']==-6 and 'memory allocation of 412316860320 bytes failed' in x['stderr']
print('INHERITED_WRAPPER_ALLOCATION_REPRODUCED honest=ACCEPT G=REJECT ROM=SIGABRT RAM0=SIGABRT')
