#!/usr/bin/env python3
"""One actual-ELF statement-binding instrument with explicit baseline/repair phases.
Baseline acceptance is a reproduced gap, never a repaired-system pass.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[3]
prefix = root / 'artifacts/prover-rate/pcs'
ap = argparse.ArgumentParser()
ap.add_argument('--phase', choices=['baseline', 'repaired'], required=True)
a = ap.parse_args()
env = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8')
env.pop('MAGNETAR_VERIFY_REPEAT', None)
sha = lambda data: hashlib.sha256(data).hexdigest()
guest = root / 'guests/committed/fibonacci.elf'
bins = {x: root / 'target/release' / ('magnetar-' + x) for x in ['preprocess', 'prove', 'verify']}
receipt = {'phase': a.phase, 'commit': subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),
           'guest_sha256':sha(guest.read_bytes()), 'seed_hex': bytes(32).hex(),
           'binaries': {x:sha(p.read_bytes()) for x,p in bins.items()}, 'rows':[]}

def run(name, argv, cwd):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    p = subprocess.run(list(map(str,argv)), cwd=cwd, env=env, capture_output=True, timeout=240)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt['rows'].append({'name':name, 'argv':list(map(str,argv)), 'exit':p.returncode,
                            'wall_s':time.monotonic()-start,
                            'cpu_s':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                            'stdout':p.stdout.decode(errors='replace'), 'stderr':p.stderr.decode(errors='replace')})
    print(name, 'exit', p.returncode, flush=True)
    return p.returncode

with tempfile.TemporaryDirectory(prefix='binding-', dir=prefix) as d:
    d = Path(d)
    (d/'seed.bin').write_bytes(bytes(32))
    assert run('preprocess', [bins['preprocess'],'--program',guest,'--vk',d/'vk.bin'],d) == 0
    assert run('prove', [bins['prove'],'--program',guest,'--input',d/'seed.bin','--cycles',4096,'--proof',d/'proof.bin','--public',d/'public.json'],d) == 0
    vk, proof = (d/'vk.bin').read_bytes(), (d/'proof.bin').read_bytes()
    public = json.loads((d/'public.json').read_text())
    receipt.update({'vk_sha256':sha(vk),'proof_sha256':sha(proof),'vk_bytes':len(vk),'proof_bytes':len(proof),'public':public,
                    'log_t':struct.unpack_from('<I',proof,8)[0],'retired':struct.unpack_from('<I',proof,12)[0]})
    def verify(name, v=vk, p=proof, j=public):
        (d/'case.vk').write_bytes(v)
        (d/'case.proof').write_bytes(p)
        (d/'case.public').write_text(json.dumps(j))
        return run(name,[bins['verify'],'--vk',d/'case.vk','--cycles',4096,'--proof',d/'case.proof','--public',d/'case.public'],d)
    assert verify('honest') == 0
    rebound_vk = bytearray(vk)
    rebound_vk[11] ^= 1
    rebound_public = dict(public, program=rebound_vk[11:43].hex())
    rebound = verify('coordinated-key-public-identity-rebound',v=rebound_vk,j=rebound_public)
    receipt['expected_rebound_exit'] = 0 if a.phase == 'baseline' else 1
    path = prefix / ('repair-binding-' + a.phase + '.json')
    path.write_text(json.dumps(receipt,indent=2)+'\n')
    assert rebound == receipt['expected_rebound_exit'], 'unexpected statement-binding outcome'
    if a.phase == 'repaired':
        for name,j in [('input',dict(public,input=(bytes([1])+bytes(31)).hex())),
                       ('output',dict(public,output=public['output']+'00'))]:
            assert verify(name,j=j) == 1
        pos = 16
        spans = []
        while pos < len(proof):
            size = struct.unpack_from('<I',proof,pos)[0]
            spans.append((pos+4,pos+4+size))
            pos += 4+size
        assert pos == len(proof) and len(spans) == 10
        changed = bytearray(proof)
        changed[spans[-1][0]] ^= 1
        assert verify('cm-g',p=changed) == 1
        changed = bytearray(proof)
        struct.pack_into('<I',changed,12,max(0,receipt['retired']-1))
        assert verify('header-retired',p=changed) == 1
        path.write_text(json.dumps(receipt,indent=2)+'\n')
        print('PCS_C3_INTEGRATED_BINDING_PASS honest=1 rebound_and_statement_mutations_rejected=5')
    else:
        print('PREINTEGRATION_GAP_REPRODUCED identity_rebound_accepted PCS_split_is_not_C3_closure')
