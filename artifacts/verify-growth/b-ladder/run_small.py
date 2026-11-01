#!/usr/bin/env python3
"""Produce only small true traces; never produce the shared e20 endpoint."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import time

HERE = Path(__file__).resolve().parent


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--target', type=Path, required=True)
    ap.add_argument('--freeze-only', action='store_true')
    args = ap.parse_args()
    source, target = args.source.resolve(), args.target.resolve()
    records = []
    env = dict(os.environ)
    for key in ['RUSTC_WRAPPER', 'MAGNETAR_TIMING', 'MAGNETAR_VERIFY_REPEAT']:
        env.pop(key, None)

    def run(label, argv, cwd=HERE, expect=0):
        start = time.perf_counter()
        with (HERE/(label+'.log')).open('w') as log:
            p = subprocess.run([str(x) for x in argv], cwd=cwd, env=env,
                               stdout=log, stderr=subprocess.STDOUT)
        row = {'label': label, 'argv': [str(x) for x in argv], 'cwd': str(cwd),
               'exit': p.returncode, 'seconds': time.perf_counter()-start,
               'expected': expect, 'log': label+'.log'}
        records.append(row)
        (HERE/'commands.partial.json').write_text(json.dumps(records,indent=2)+'\n')
        print(json.dumps(row),flush=True)
        assert p.returncode == expect, row

    if args.freeze_only:
        assert not (HERE/'freeze.json').exists(), 'freeze is immutable'
        (HERE/'bin').mkdir(exist_ok=True)
        for name in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']:
            shutil.copy2(target/'release'/name, HERE/'bin'/name)
        run('compile-landlock', ['gcc','-O2','-Wall','-Wextra',HERE/'landlock.c','-o',HERE/'bin/landlock'])
        seed = os.urandom(32)
        (HERE/'seed.bin').write_bytes(seed)
        elfs = {}
        for k in [12,14,20]:
            orig = source/f'guests/scale/bin/fibonacci-scale.e{k}.elf'
            dest = HERE/f'fibonacci-scale.e{k}.elf'
            shutil.copy2(orig, dest)
            elfs[str(k)] = {'file': dest.name, 'sha256': sha(dest), 'bytes': dest.stat().st_size,
                            'source_path': str(orig)}
        freeze = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'source_commit': subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip(),
                  'source_tree': subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=source,text=True).strip(),
                  'source_dirty': subprocess.check_output(['git','status','--porcelain'],cwd=source,text=True),
                  'source': str(source), 'seed_hex': seed.hex(), 'elfs': elfs,
                  'binaries': {p.name: {'sha256': sha(p),'bytes':p.stat().st_size} for p in (HERE/'bin').iterdir()},
                  'rustc': subprocess.check_output(['rustc','-Vv'],text=True),
                  'cargo': subprocess.check_output(['cargo','-Vv'],text=True),
                  'hardware': subprocess.check_output(['lscpu'],text=True),
                  'host_id': sha('/proc/sys/kernel/random/boot_id'),
                  'quota': {n:Path('/sys/fs/cgroup',n).read_text().strip() for n in
                            ['cpu.max','cpuset.cpus.effective','memory.max']},
                  'environment': {n:env.get(n) for n in ['RAYON_NUM_THREADS','RUSTFLAGS','RUSTC_WRAPPER',
                       'MAGNETAR_TIMING','MAGNETAR_VERIFY_REPEAT','OMP_NUM_THREADS','OPENBLAS_NUM_THREADS']},
                  'build': ['cargo','build','--release','--offline','--locked'],
                  'build_log': 'f1b9-build.log', 'build_wrapper': 'RUSTC_WRAPPER unset; no sccache installed',
                  'parameters': json.loads((source/'magnetar.json').read_text())['parameters'],
                  'manifest_security_bits': json.loads((source/'magnetar.json').read_text())['security_bits'],
                  'scope': 'diagnostics only; e20 proof is owned by prover-rate; no complete soundness claim'}
        assert freeze['source_commit'] == 'f1b9fcf3122136e84f94ad21f80607b042316412'
        assert freeze['source_dirty'] == ''
        (HERE/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
        print('SOURCE_BINARY_FREEZE_PASS'); return

    freeze = json.loads((HERE/'freeze.json').read_text())
    for n,d in freeze['binaries'].items(): assert sha(HERE/'bin'/n)==d['sha256']
    counts = {}
    for k in [12,14]:
        elf = HERE/f'fibonacci-scale.e{k}.elf'
        rung = HERE/f'e{k}';rung.mkdir(exist_ok=True)
        jail = rung/'jail';jail.mkdir(exist_ok=True)
        run(f'e{k}-count',[HERE/'bin/rvrun',elf,freeze['seed_hex'],'--cycles',2**k])
        text = (HERE/f'e{k}-count.log').read_text()
        counts[k] = int(re.search(r'cycles: (\d+)',text)[1])
        assert 2**(k-1)<counts[k]<=2**k
        run(f'e{k}-preprocess',[HERE/'bin/magnetar-preprocess','--program',elf,'--vk',jail/'vk.bin'])
        assert (jail/'vk.bin').stat().st_size<=4096
        run(f'e{k}-prove',[HERE/'bin/magnetar-prove','--program',elf,'--input',HERE/'seed.bin',
                           '--cycles',2**k,'--proof',jail/'proof.bin','--public',jail/'public.json'])
        data = (jail/'proof.bin').read_bytes()
        assert struct.unpack_from('<II',data,8)==(k,counts[k])
        pub = json.loads((jail/'public.json').read_text())
        assert pub['output']==text.splitlines()[0]
        if k==12:
            run('read-denial-canary',[HERE/'bin/landlock',jail,'/usr/bin/cat',elf],expect=1)
            assert 'Permission denied' in (HERE/'read-denial-canary.log').read_text()
            run('read-allow-canary',[HERE/'bin/landlock',jail,'/usr/bin/cat',jail/'public.json'])
            verify = [HERE/'bin/landlock',jail,HERE/'bin/magnetar-verify','--vk',jail/'vk.bin',
                      '--cycles',4096,'--proof',jail/'proof.bin','--public',jail/'public.json']
            run('honest',verify,cwd=jail)
            changes = []
            for field in ['input','output','program']:
                bad = dict(pub); raw=bytearray.fromhex(bad[field]);raw[0]^=1;bad[field]=raw.hex()
                p=jail/f'wrong-{field}.json';p.write_text(json.dumps(bad)+'\n')
                v=list(verify);v[-1]=p;changes.append(('wrong-'+field,v))
            for label,pos in [('proof-middle',len(data)//2),('proof-last',len(data)-1)]:
                bad=bytearray(data);bad[pos]^=1;p=jail/(label+'.bin');p.write_bytes(bad)
                v=list(verify);v[v.index('--proof')+1]=p;changes.append((label,v))
            bad=bytearray((jail/'vk.bin').read_bytes());bad[43]^=1
            p=jail/'wrong-key.bin';p.write_bytes(bad)
            v=list(verify);v[v.index('--vk')+1]=p;changes.append(('wrong-key',v))
            for n in [4095,4097,8192]:
                v=list(verify);v[v.index('--cycles')+1]=n;changes.append((f'wrong-request-{n}',v))
            bad=bytearray(data);struct.pack_into('<I',bad,20,4097)
            p=jail/'changed-encoded-request.bin';p.write_bytes(bad)
            v=list(verify);v[v.index('--cycles')+1]=4097;v[v.index('--proof')+1]=p
            changes.append(('changed-encoded-request-and-flag',v))
            for label,v in changes:run(label,v,cwd=jail,expect=1)
            (HERE/'first-small.json').write_text(json.dumps({'status':'CONTROLS_PASS',
                 'exponent':k,'retired':counts[k],'rows':2**k,'occupancy':counts[k]/2**k,
                 'vk_bytes':(jail/'vk.bin').stat().st_size,'proof_bytes':len(data),
                 'control_rejections':len(changes),'program_read_denied':True,
                 'source_commit':freeze['source_commit'],'full_growth':'UNKNOWN'},indent=2)+'\n')
            print('FIRST_SMALL_CONTROLS_PASS',flush=True)
    jail=HERE/'e12/jail'
    argv=[HERE/'bin/landlock',jail,HERE/'bin/magnetar-verify','--vk',HERE/'e14/jail/vk.bin',
          '--cycles',4096,'--proof',jail/'proof.bin','--public',jail/'public.json']
    # The e14 key itself must be readable in the jail to test cross-program binding.
    shutil.copy2(HERE/'e14/jail/vk.bin',jail/'cross-program.vk')
    argv[argv.index('--vk')+1]=jail/'cross-program.vk'
    run('cross-program-key',argv,cwd=jail,expect=1)
    print('SMALL_CAPSULES_CONTROLS_PASS')


if __name__=='__main__':main()
