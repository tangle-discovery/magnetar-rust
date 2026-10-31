#!/usr/bin/env python3
"""Native inherited-code battery with persistent inputs, outputs and timings."""
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = Path(sys.argv[1]).resolve()
WORK.mkdir(parents=True, exist_ok=True)
BIN = ROOT/'target/release'
ENV = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8')
checks = []
commands = []


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def call(argv, label, want=0):
    start = time.perf_counter()
    with (WORK/(label+'.stdout')).open('wb') as out, (WORK/(label+'.stderr')).open('wb') as err:
        p = subprocess.run([str(x) for x in argv], cwd=WORK, env=ENV, stdout=out, stderr=err)
    seconds = time.perf_counter()-start
    row = {'label': label, 'argv': [str(x) for x in argv], 'exit': p.returncode, 'seconds': seconds}
    commands.append(row)
    (WORK/'commands.json').write_text(json.dumps(commands, indent=2))
    if want is not None and ((want==0 and p.returncode!=0) or (want!=0 and p.returncode==0)):
        raise RuntimeError(f'unexpected exit: {label}: {p.returncode}')
    return row


def verify(case, proof=None, public=None, vk=None, label=None, want=0):
    p = WORK/case
    return call([BIN/'magnetar-verify', '--vk', vk or p/'vk.bin', '--cycles', 1 << int(case[1:]),
                 '--proof', proof or p/'proof.bin', '--public', public or p/'public.json'],
                label or ('verify-'+case), want)


seed=WORK/'seed.bin'
seed.write_bytes(bytes(range(32)))
metadata = {'source': subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'branch': subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip(),
            'host': platform.node(), 'uname': list(platform.uname()),
            'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
            'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
            'seed_sha256': sha(seed), 'seed_hex': seed.read_bytes().hex(),
            'binaries': {b: sha(BIN/b) for b in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},
            'cases': []}
(WORK/'metadata.json').write_text(json.dumps(metadata,indent=2))
for k in [12,14,20]:
    name=f'e{k}'
    p=WORK/name
    p.mkdir(exist_ok=True)
    guest=ROOT/f'guests/scale/bin/fibonacci-scale.e{k}.elf'
    call([BIN/'magnetar-preprocess','--program',guest,'--vk',p/'vk.bin'],'pp-'+name)
    call([BIN/'magnetar-prove','--program',guest,'--input',seed,'--cycles',1<<k,
          '--proof',p/'proof.bin','--public',p/'public.json'],'prove-'+name)
    verify(name)
    vkbytes=(p/'vk.bin').stat().st_size
    assert vkbytes<=4096
    timings=[verify(name,label=f'timing-{name}-{i}')['seconds'] for i in range(5)]
    public=json.loads((p/'public.json').read_text())
    metadata['cases'].append({'case':name,'guest_sha256':sha(guest), 'seed_sha256':sha(seed),
                              'proof_sha256':sha(p/'proof.bin'),'vk_sha256':sha(p/'vk.bin'),
                              'public_sha256':sha(p/'public.json'),'proof_bytes':(p/'proof.bin').stat().st_size,
                              'vk_bytes':vkbytes,'verify_median_seconds':statistics.median(timings),
                              'output':public['output']})
    (WORK/'metadata.json').write_text(json.dumps(metadata,indent=2))
    if k==12:
        proof=(p/'proof.bin').read_bytes()
        # Every outer section plus evenly spaced offsets and final byte.
        offsets=set(range(0,len(proof),max(1,len(proof)//16)))|{len(proof)-1}
        pos=16
        while pos<len(proof):
            offsets.add(pos+4)
            pos+=4+int.from_bytes(proof[pos:pos+4],'little')
        for i,off in enumerate(sorted(offsets)):
            bad=bytearray(proof); bad[off]^=1
            path=WORK/'mutated.bin'; path.write_bytes(bad)
            verify(name,proof=path,label=f'flip-{off}',want=1)
        for label,bad in [('truncated',proof[:-1]),('trailing',proof+b'X')]:
            path=WORK/'mutated.bin'; path.write_bytes(bad)
            verify(name,proof=path,label=label,want=1)
        pub=dict(public); output=bytearray.fromhex(pub['output']); assert output
        output[0]^=1; pub['output']=output.hex()
        badpub=WORK/'wrong-output.json'; badpub.write_text(json.dumps(pub))
        verify(name,public=badpub,label='wrong-output',want=1)
        vk2=WORK/'cross-key.bin'
        call([BIN/'magnetar-preprocess','--program',ROOT/'guests/hot-cell-increment.elf','--vk',vk2],'pp-cross-key')
        verify(name,vk=vk2,label='cross-key',want=1)
        checks.append({'honest':True,'byteflips_rejected':len(offsets),'malformed_rejected':2,
                       'wrong_output_rejected':True,'cross_key_rejected':True})
        (WORK/'checks.json').write_text(json.dumps(checks,indent=2))
small,mid,large=metadata['cases']
proof_ratio=mid['proof_bytes']/small['proof_bytes']
verify_ratio=large['verify_median_seconds']/small['verify_median_seconds']
assert proof_ratio<=2, proof_ratio
assert verify_ratio<=8, verify_ratio
checks.append({'proof_growth_4x_trace':proof_ratio,'verify_growth_256x_trace':verify_ratio})
(WORK/'checks.json').write_text(json.dumps(checks,indent=2))
print(json.dumps({'checks':checks,'metadata':metadata},indent=2))
print('NATIVE_BATTERY_OK honest rejection vk proof_growth verify_growth')
