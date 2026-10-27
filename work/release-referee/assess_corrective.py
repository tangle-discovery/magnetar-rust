#!/usr/bin/env python3
"""Assess saved native outputs, hashes, jail calibration and exact expectations."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

def assess(base):
    def read(p): return json.loads((base/p).read_text())
    def command(name,accept):
        d=read(name+'.receipt.json')
        for k in ['elapsed_s','cpu_user_s','cpu_system_s','maxrss_kib']:
            assert type(d[k]) in [int,float] and math.isfinite(d[k]) and d[k]>=0,(name,k)
        for s in ['stdout','stderr']:
            assert hashlib.sha256((base/(name+'.'+s)).read_bytes()).hexdigest()==d[s+'_sha256'],(name,s)
        assert d['exit_code']==0 if accept else d['exit_code']>0,(name,d['exit_code'])
        return d
    for name in ['build','test','cycle-check','precommit-check']: command(name,True)
    test=(base/'test.stdout').read_text()
    summaries=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;',test)
    assert summaries and all(int(f)==0 for _,f,_ in summaries)
    cycle=read('cycle-check/results.json')
    assert len(cycle)==23
    for row in cycle:
        assert (row['returncode']==0)==row['expected_accept'],row['name']
    pre=read('precommit-check/receipt.json')
    assert len(pre['commands'])==11 and not pre['soundness_certified']
    for row in pre['commands']:
        assert (row['returncode']==0)==row['expected_accept'],row['name']
    assert hashlib.sha256((base/'precommit-check/proof.bin').read_bytes()).hexdigest()==pre['proof_sha256']
    fib=read('precommit-check/public.json')
    seed=(base/'precommit-check/seed.bin').read_bytes()
    a,b,c,_=struct.unpack('<QQQQ',seed)
    for _ in range(16+(a&31)): b,c=c,(b+c)&((1<<64)-1)
    assert fib['input']==seed.hex() and fib['output']==struct.pack('<Q',b).hex()
    for n in [0,1,7,8,9]: command(f'native/prove-{n}',n>=8)
    proof=(base/'native/proof-8.bin').read_bytes()
    assert struct.unpack_from('<I',proof,12)[0]==8
    assert proof==(base/'native/proof-9.bin').read_bytes()
    pub=read('native/public-8.json')
    assert pub['input']==(base/'native/seed.bin').read_bytes().hex() and pub['output']=='2a'
    denied=read('forbidden-programs.json');assert len(denied)>5
    names=[(f'verify-budget-{n}',n>=8) for n in [0,1,7,8,9,1048576,4294967295]]
    names += [(n,False) for n in ['changed-root','changed-vs','changed-retired-low','changed-retired-high','changed-log-t',
              'truncated','appended','changed-program','changed-input','changed-output','changed-key','cross-key',
              'cross-key-matched-identity','legacy-transcript-rejected']]
    for name,accept in names:
        row=command('native/'+name,accept);assert row['landlock']
        err=(base/('native/'+name+'.stderr')).read_text()
        assert err.count('LANDLOCK_DENIED_PROGRAM ')==len(denied),name
        assert 'panicked at' not in err
        assert 'ACCEPT' in err if accept else 'REJECT' in err
    return dict(source=read('source-binding.json')['target'],audited_checkout=read('source.json')['source'],
                strict_budget_checks=23,precommit_native_commands=len(pre['commands']),jailed_verifier_checks=len(names),
                denied_elf_paths_per_verifier=len(denied),tests_passed=sum(int(p) for p,_,_ in summaries),
                tests_ignored=sum(int(i) for _,_,i in summaries),result='PASS',overall_security='UNKNOWN',
                scope='Corrective partial audit; no external release or full FS/F256/RAM security certification')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--evidence',type=Path,default=Path(__file__).resolve().parent/'corrective')
    ap.add_argument('--calibrate',action='store_true');args=ap.parse_args()
    try:
        result=assess(args.evidence)
        if args.calibrate:
            for case in ['missing-command','nonfinite-cost','false-rejection','omitted-denial']:
                with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
                    dst=Path(tmp)/'copy';shutil.copytree(args.evidence,dst)
                    p=dst/'native/changed-root.receipt.json'
                    if case=='missing-command': p.unlink()
                    elif case=='nonfinite-cost':
                        d=json.loads(p.read_text());d['elapsed_s']=float('nan');p.write_text(json.dumps(d))
                    elif case=='false-rejection':
                        d=json.loads(p.read_text());d['exit_code']=0;p.write_text(json.dumps(d))
                    else:
                        q=dst/'native/changed-root.stderr';q.write_text(q.read_text().replace('LANDLOCK_DENIED_PROGRAM ','DENIAL_OMITTED ',1))
                        d=json.loads(p.read_text());d['stderr_sha256']=hashlib.sha256(q.read_bytes()).hexdigest();p.write_text(json.dumps(d))
                    r=subprocess.run([sys.executable,__file__,'--evidence',str(dst)],capture_output=True,text=True)
                    assert r.returncode!=0 and 'CORRECTIVE_EVIDENCE_REJECTED' in r.stderr,case
                    print('CALIBRATION_REJECTED',case)
            print('CORRECTIVE_ASSESSOR_CALIBRATED_4_OF_4')
        else:
            print(json.dumps(result,indent=2));print('CORRECTIVE_EVIDENCE_ASSESSED')
    except (AssertionError,ValueError,KeyError,OSError,TypeError) as exc:
        raise SystemExit(f'CORRECTIVE_EVIDENCE_REJECTED: {exc}')
