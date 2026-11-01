#!/usr/bin/env python3
"""Run native gates and bind the already-completed e20 proof; never prove e20."""
import base64
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PROFILE = ROOT / 'artifacts/prover-rate/d/profile'

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def save(p, d):
    p.write_text(json.dumps(d, indent=2) + '\n')

observations = []
def run(label, argv, expected=0, cwd=ROOT):
    argv = [str(x) for x in argv]
    start = time.monotonic()
    with (HERE / (label + '.log')).open('w') as log:
        result = subprocess.run(argv, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
    d = dict(label=label, argv=argv, cwd=str(cwd), exit_code=result.returncode,
             expected_exit=expected, elapsed_s=time.monotonic()-start,
             log=label+'.log', log_sha256=sha(HERE / (label+'.log')))
    d['matched'] = result.returncode == expected
    observations.append(d)
    save(HERE/'checks.json', observations)
    print(label, result.returncode, 'EXPECTED', expected, flush=True)
    return d

def main():
    e = HERE/'e20'
    e.mkdir(exist_ok=True)
    for name in ['proof.bin', 'vk.bin', 'public.json', 'receipt.json', 'assessment.json', 'trace.json']:
        shutil.copyfile(PROFILE/'e20'/name, e/name)
    shutil.copyfile(PROFILE/'freeze.json', e/'original-freeze.json')
    shutil.copyfile(PROFILE/'e20/native/meta.json', e/'original-native-meta.json')
    shutil.copyfile(PROFILE/'input.bin', e/'seed32.bin')
    shutil.copyfile(ROOT/'guests/scale/bin/fibonacci-scale.e20.elf', e/'guest.elf')
    verifier = e/'frozen-verify'
    encoded = PROFILE/'encoded/frozen-bin__magnetar-verify.gz.b64'
    verifier.write_bytes(gzip.decompress(base64.b64decode(encoded.read_text())))
    verifier.chmod(0o755)
    freeze=json.loads((e/'original-freeze.json').read_text())
    receipt=json.loads((e/'receipt.json').read_text())
    meta=json.loads((e/'original-native-meta.json').read_text())
    assert sha(verifier)==freeze['frozen_binaries']['magnetar-verify']
    for name in ['proof.bin','vk.bin','public.json']:
        assert sha(e/name)==receipt['files'][name]['sha256']
    for name, item in [('guest.elf',meta['inputs'][0]),('seed32.bin',meta['inputs'][1])]:
        assert sha(e/name)==item['sha256']
    run('inherited-source-diff', ['git','diff','--exit-code','3d17c0b',freeze['source_commit'],
        '--','crates','guests','Cargo.toml','Cargo.lock','.cargo','vendor','scripts/check-current-binding.py'])
    run('account-e20', ['python3',HERE.parent/'account.py','--proof',e/'proof.bin','--vk',e/'vk.bin',
        '--params',HERE.parent/'params.jsonl','--mosaic-log-bits','33','--out',e/'anatomy.json'])
    verify=[verifier,'--vk',e/'vk.bin','--cycles','1048576','--proof',e/'proof.bin','--public',e/'public.json']
    run('inherited-e20-honest',verify,cwd=e)
    bad=bytearray((e/'proof.bin').read_bytes());bad[len(bad)//2]^=1;(e/'modified.bin').write_bytes(bad)
    cmd=verify.copy();cmd[6]=e/'modified.bin';run('inherited-e20-modified-proof',cmd,1,cwd=e)
    public=json.loads((e/'public.json').read_text());public['output']='00'+public['output'][2:]
    save(e/'wrong-output.json',public)
    cmd=verify.copy();cmd[8]=e/'wrong-output.json';run('inherited-e20-wrong-output',cmd,1,cwd=e)
    cmd=verify.copy();cmd[4]='1048575';run('inherited-e20-wrong-budget',cmd,1,cwd=e)
    shutil.copyfile(PROFILE/'gate/vk.bin',e/'wrong-program-vk.bin')
    cmd=verify.copy();cmd[2]=e/'wrong-program-vk.bin';run('inherited-e20-wrong-key',cmd,1,cwd=e)
    run('build', ['cargo','build','--release','--offline','--locked'])
    run('selfcheck', ['bash','scripts/selfcheck.sh'])
    run('current-binding-help',['python3','scripts/check-current-binding.py','--help'])
    out=HERE/'current-binding'
    run('current-binding',['python3','scripts/check-current-binding.py','--out',out,'--seed',bytes(range(32)).hex()])
    for guest in ['keccak-f1600','sha256-merkle-path']:
        run('known-failure-'+guest,[ROOT/'target/release/magnetar-prove','--program',ROOT/'guests'/(guest+'.elf'),
            '--input',e/'seed32.bin','--cycles','4096','--proof',HERE/(guest+'.proof'),
            '--public',HERE/(guest+'.json')],1)
    current={'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        'crates_tree':subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=ROOT,text=True).strip(),
        'compiler':subprocess.check_output(['rustc','-Vv'],text=True),
        'compiler_sha256':sha(Path(shutil.which('rustc')).resolve()),
        'cargo':subprocess.check_output(['cargo','-V'],text=True),
        'profile':'release opt-level3 lto=thin codegen-units=4 panic=abort',
        'binary_sha256':{n:sha(ROOT/'target/release'/n) for n in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},
        'uname':list(platform.uname()),'affinity':sorted(os.sched_getaffinity(0)),
        'cpuinfo':Path('/proc/cpuinfo').read_text(),
        'cgroup':{n:(Path('/sys/fs/cgroup')/n).read_text() for n in ['cpu.max','memory.max','cpuset.cpus.effective']},
        'observed_utc':datetime.datetime.now(datetime.UTC).isoformat(),
        'scope':'current integrated terminal-repair checks; distinct from inherited-source e20 proof'}
    save(HERE/'current-freeze.json',current)
    assert all(x['matched'] for x in observations), 'native check mismatch; see checks.json'
    print('CONTINUATION_NATIVE_GATES_PASS')

if __name__=='__main__':
    main()
