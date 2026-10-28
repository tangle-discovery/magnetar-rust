#!/usr/bin/env python3
"""Frozen-source CLI reproduction. Generates real RV64I loops, retains evidence."""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import sys

from reproduction_native import clean_env, digest, run, save

SOURCES = {"main": "9a945f651e3b2f2e1b1e78901c497ea10b9872e5",
           "rc4": "2adaf6dbf3970e26cab0708dea9020fa56364544",
           "rc3": "112c26573e242ca91f60ab1f885e1ca956c6faac"}
SEED = "c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222"


def addi(rd, rs, imm):
    assert -2048 <= imm < 2048
    return ((imm & 4095) << 20) | rs << 15 | rd << 7 | 0x13


def guest(k):
    """Read input word, add one per loop, emit LE64. Exactly 3*n+13 retires."""
    n = ((1 << k) * 3 // 4 - 13) // 3
    hi = (n + 2048) >> 12
    lo = n - (hi << 12)
    # x5 counter; x10 seed accumulator. Loop: addi a0,a0,1; addi t0,t0,-1;
    # bne t0,zero,-8. 13 non-loop instructions, including input/output/exit.
    delta = (-8) & 8191
    branch = ((delta >> 12) << 31) | (((delta >> 5) & 63) << 25) | (5 << 15) | (1 << 12) | (((delta >> 1) & 15) << 8) | (((delta >> 11) & 1) << 7) | 0x63
    words = [addi(17, 0, 2), addi(10, 0, 0), 0x73,
             hi << 12 | 5 << 7 | 0x37, addi(5, 5, lo),
             addi(10, 10, 1), addi(5, 5, -1), branch,
             addi(11, 0, 8), addi(17, 0, 3), 0x73,
             addi(10, 0, 0), addi(17, 0, 93), 0x73]
    # Nonloop instructions: first5 + last6 =11, not13; two explicit no-ops
    # make the retired formula and fixed generator manifest transparent.
    words[5:5] = [addi(0, 0, 0), addi(0, 0, 0)]
    code = struct.pack('<'+'I'*len(words), *words)
    offset, base = 4096, 0x10000
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 243, 1, base, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, offset, base, base, len(code), len(code), 4096)
    blob = header + ph + bytes(offset-len(header)-len(ph)) + code
    expected = ((int.from_bytes(bytes.fromhex(SEED)[:8], 'little')+n) & ((1 << 64)-1)).to_bytes(8, 'little').hex()
    return blob, {"shape": "generated-addi-loop", "rung": k, "iterations": n,
                  "expected_retired": 3*n+13, "expected_output": expected,
                  "instructions_hex": [f'{w:08x}' for w in words]}


def finite(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x > 0


def parse_warm(receipt, reps=4):
    if receipt.get("returncode") != 0 or receipt.get("timeout"):
        raise ValueError("verify process failed")
    if not finite(receipt.get("cpu_ms")) or not finite(receipt.get("wall_ms")):
        raise ValueError("missing/nonfinite native timing")
    matches = re.findall(r'^\[verify-warm\] run (\d+)/(\d+) (\S+) ms (\S+)\s*$', receipt.get("stderr", ""), re.M)
    if len(matches) != reps:
        raise ValueError("missing/extra warm samples")
    times = []
    for index, (i, total, ms, verdict) in enumerate(matches, 1):
        if int(i) != index or int(total) != reps or verdict != "ACCEPT" or not finite(float(ms)):
            raise ValueError("invalid warm sample")
        times.append(float(ms))
    if "REJECT" in receipt.get("stderr", ""):
        raise ValueError("rejection marker")
    return times


def judge(rows):
    """Compute full-rung verdict from data. A supplied summary cannot pass it."""
    if len(rows) != 9 or sorted(r.get('rung', -1) for r in rows) != list(range(12, 21)):
        return "UNKNOWN: incomplete ladder"
    for r in rows:
        if r.get('status') != 'measured' or r.get('log2_t') != r['rung']:
            return "UNKNOWN: actual-trace mismatch or unmeasured"
        if not finite(r.get('median_verify_ms')) or not finite(r.get('cpu_ms')):
            return "UNKNOWN: missing/nonfinite timing"
        if not r.get('honest') or not r.get('probes') or any(p.get('outcome') != 'REJECT' for p in r['probes']):
            return "FAIL: correctness evidence"
        if len(r.get('warm_ms', [])) < 4 or any(not finite(t) for t in r['warm_ms']):
            return "UNKNOWN: warm sample coverage"
    rows = sorted(rows, key=lambda r:r['rung'])
    ratio = rows[-1]['median_verify_ms']/rows[0]['median_verify_ms']
    return f'{"PASS" if ratio <= 8 else "FAIL"}: growth={ratio:.6f}'


def selftest():
    good = {"returncode": 0, "cpu_ms": 15., "wall_ms": 20., "stderr": '\n'.join(f'[verify-warm] run {i}/4 {i}.0 ms ACCEPT' for i in range(1,5))}
    assert parse_warm(good) == [1.,2.,3.,4.]
    cases = []
    for name, mutate in [
        ('nan', lambda r:r.update(stderr=r['stderr'].replace('2.0', 'NaN'))),
        ('missing', lambda r:r.update(stderr='\n'.join(r['stderr'].splitlines()[:-1]))),
        ('early', lambda r:r.update(returncode=1)),
        ('reject', lambda r:r.update(stderr=r['stderr'].replace('ACCEPT','REJECT',1))),
        ('blank', lambda r:r.update(stderr='')),
        ('missing_cpu', lambda r:r.pop('cpu_ms')),
        ('self_verdict_only', lambda r:r.update(stderr='PASS growth=1.0'))]:
        bad=copy.deepcopy(good); mutate(bad)
        try: parse_warm(bad)
        except (ValueError, TypeError): cases.append(name)
        else: raise AssertionError(name)
    rows=[{'rung':k,'log2_t':k,'status':'measured','median_verify_ms':20.,'cpu_ms':20.,'honest':True,
           'warm_ms':[20.]*4,'probes':[{'outcome':'REJECT'}]} for k in range(12,21)]
    assert judge(rows).startswith('PASS')
    assert judge(rows[:-1]).startswith('UNKNOWN')
    degraded=copy.deepcopy(rows);degraded[-1]['median_verify_ms']=200.
    assert judge(degraded).startswith('FAIL')
    degraded=copy.deepcopy(rows);degraded[-1]['log2_t']=12
    assert judge(degraded).startswith('UNKNOWN')
    print('RULER_CANARIES_PASS ' + ','.join(cases) + ',growth,trace,missing_rung')


def main(a):
    work=Path(a.work).resolve();src=Path(a.source_dir).resolve();binary=src/'target/release'
    out=work/a.label;out.mkdir(parents=True,exist_ok=True)
    actual=subprocess.check_output(['git','-C',str(src),'rev-parse','HEAD'],text=True).strip()
    assert actual==SOURCES[a.label], f'wrong frozen source: {actual}'
    assert not subprocess.check_output(['git','-C',str(src),'diff','--name-only'],text=True).strip(), 'dirty tracked source'
    cpus=sorted(os.sched_getaffinity(0))[:4]
    env=clean_env();env['MAGNETAR_TIMING']='1'
    seed=work/'seed.bin';seed.write_bytes(bytes.fromhex(SEED))
    verifier=out/'capsule'/'magnetar-verify';verifier.parent.mkdir(exist_ok=True)
    if not verifier.exists():shutil.copy2(binary/'magnetar-verify',verifier)
    # Restrict file reads, not merely cwd. All program source and ELF locations denied.
    allow=[str(verifier.parent),'/usr/lib','/lib','/lib64','/nix/store','/etc/ld.so.cache','/dev/null','/proc']
    binder={'source':actual,'tree':subprocess.check_output(['git','-C',str(src),'rev-parse','HEAD^{tree}'],text=True).strip(),
            'manifest':digest(src/'magnetar.json'),'cargo_toml':digest(src/'Cargo.toml'),'cargo_lock':digest(src/'Cargo.lock'),
            'release_profile':{'opt-level':3,'lto':'thin','codegen-units':4,'panic':'abort','RUSTFLAGS':'unset'},
            'binaries':{n:digest(binary/n) for n in ('magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun')},
            'seed_hex':SEED,'seed':digest(seed),'cpus':cpus,'env':env,'jail':allow}
    save(out/'binder.json',binder)
    rows=[]
    summary=out/'rows.json'
    if summary.exists():rows=json.loads(summary.read_text())
    for k in a.points:
        if any(r['rung']==k and r.get('status') in ('measured','gap') for r in rows):continue
        d=out/f'e{k}';d.mkdir(exist_ok=True)
        elf=work/f'generated-addi.e{k}.elf'
        blob,gm=guest(k);elf.write_bytes(blob);save(work/f'generated-addi.e{k}.json',gm)
        vk=d/'vk.bin';proof=d/'proof.bin';public=d/'public.json'
        row={'rung':k,'requested_cycles':1<<k,'status':'started','source':SOURCES[a.label],
             'elf':digest(elf),'generator':gm,'seed':digest(seed)}
        rows=[r for r in rows if r['rung']!=k]+[row];save(summary,rows)
        print(f'{a.label} e{k} START',flush=True)
        def call(name,argv,jail=None,extra=None,timeout=a.timeout):
            e=dict(env);e.update(extra or {})
            return run(argv,d,d/name,e,timeout,cpus,jail)
        rr=call('rvrun',[binary/'rvrun',elf,SEED,'--cycles',str((1<<k)*4)])
        if rr.get('returncode')!=0 or rr['stdout'].strip()!=gm['expected_output']:
            row.update(status='blocked',error='interpreter disagreement');save(summary,rows);continue
        row['retired_interpreter']=int(re.search(r'cycles: (\d+)',rr['stderr'])[1])
        if row['retired_interpreter']!=gm['expected_retired']:
            raise AssertionError('retired generator formula')
        rr=call('preprocess',[binary/'magnetar-preprocess','--program',elf,'--vk',vk])
        if rr.get('returncode')!=0:row.update(status='blocked',error='preprocess');save(summary,rows);continue
        if vk.stat().st_size>4096:raise AssertionError('VK cap')
        if not proof.exists():
            rr=call('prove',[binary/'magnetar-prove','--program',elf,'--input',seed,'--cycles',str(1<<k),'--proof',proof,'--public',public])
            if rr.get('returncode')!=0:row.update(status='blocked',error='prove',prove_receipt=str(d/'prove.json'));save(summary,rows);continue
        b=proof.read_bytes();assert b[:4]==b'MAGP'
        version,log_t,retired=struct.unpack_from('<III',b,4)
        row.update(log2_t=log_t,padded_trace=1<<log_t,retired_proof=retired,proof_version=version,proof_B=len(b))
        assert retired==row['retired_interpreter']
        assert json.loads(public.read_text())['output']==gm['expected_output']
        for f in (vk,proof,public):shutil.copy2(f,verifier.parent/f.name)
        args=[verifier,'--vk','vk.bin','--cycles',str(1<<k),'--proof','proof.bin','--public','public.json']
        def verify(name,args=args,extra=None):
            ee=clean_env(extra)
            return run(args,verifier.parent,d/name,ee,120,cpus,allow)
        cold=[verify(f'cli-{i}') for i in range(4)]
        row['honest']=all(r.get('returncode')==0 and 'ACCEPT' in r.get('stderr','') for r in cold)
        if not row['honest']:row.update(status='gap',error='honest verification');save(summary,rows);raise RuntimeError('REQUIRED CLAIM GAP honest')
        warm=verify('warm',extra={'MAGNETAR_VERIFY_REPEAT':'4'})
        row['warm_ms']=parse_warm(warm)
        row['median_verify_ms']=statistics.median(row['warm_ms'][1:])
        row['cpu_ms']=statistics.median([r['cpu_ms'] for r in cold[1:]])
        row['median_cli_ms']=statistics.median([r['wall_ms'] for r in cold[1:]])
        row['cpu_scope']='median separate warm-cache CLI process; not per in-process repetition'
        row['cold_cli_samples']=[{key:r[key] for key in ('wall_ms','cpu_ms','returncode')} for r in cold]
        row['warm_process_cpu_ms']=warm['cpu_ms']
        row['probes']=[]
        trace=call('trace',[Path(a.trace).resolve(),elf,SEED,str(1<<k)]) if a.trace else None
        if trace:
            assert trace.get('returncode')==0
            row['native_trace']=json.loads(trace['stdout'])
            assert row['native_trace']['log2_t']==k and row['native_trace']['retired']==retired
        # Retain selfcheck's exact stride coverage plus boundary/header offsets.
        positions=sorted(set(range(0,len(b),max(len(b)//32,1)))|{0,4,8,12,43901,len(b)-1})
        for pos in positions:
            mutant=bytearray(b);mutant[pos]^=1
            mp=verifier.parent/'flip.bin';mp.write_bytes(mutant)
            va=list(args);va[va.index('--proof')+1]='flip.bin'
            r=verify(f'flip-{pos}',va)
            outcome='REJECT' if r.get('returncode')==1 and 'REJECT' in r.get('stderr','') else 'UNEXPECTED'
            row['probes'].append({'kind':'proof_byte_flip','offset':pos,'xor':1,'outcome':outcome,
                                  'mutant_sha256':hashlib.sha256(mutant).hexdigest()})
            if outcome!='REJECT':
                row['required_gap']=f'proof flip offset{pos} {outcome}'
                save(summary,rows)
                save(out/'GAP.json',{'rung':k,'probe':row['probes'][-1],'receipt':str(d/f'flip-{pos}.json')})
                print('REQUIRED_CLAIM_GAP '+str(row['probes'][-1]),flush=True)
        for cut in (0,16,len(b)//2,len(b)-1):
            mp=verifier.parent/'truncated.bin';mp.write_bytes(b[:cut])
            va=list(args);va[va.index('--proof')+1]='truncated.bin'
            r=verify(f'trunc-{cut}',va)
            outcome='REJECT' if r.get('returncode')==1 and not r.get('timeout') and 'REJECT' in r.get('stderr','') else 'UNEXPECTED'
            row['probes'].append({'kind':'truncation','length':cut,'outcome':outcome,'mutant_sha256':hashlib.sha256(b[:cut]).hexdigest()})
        pj=json.loads(public.read_text());ob=bytearray.fromhex(pj['output']);ob[0]^=1;pj['output']=ob.hex()
        (verifier.parent/'wrong.json').write_text(json.dumps(pj))
        va=list(args);va[va.index('--public')+1]='wrong.json';r=verify('wrong-output',va)
        row['probes'].append({'kind':'wrong_output','offset':0,'xor':1,'outcome':'REJECT' if r.get('returncode')==1 and 'REJECT' in r['stderr'] else 'UNEXPECTED'})
        cross=d/'cross-vk.bin'
        rr=call('cross-preprocess',[binary/'magnetar-preprocess','--program',src/'guests/hot-cell-increment.elf','--vk',cross])
        assert rr.get('returncode')==0
        shutil.copy2(cross,verifier.parent/cross.name)
        va=list(args);va[va.index('--vk')+1]=cross.name;r=verify('cross-key',va)
        row['probes'].append({'kind':'cross_key','outcome':'REJECT' if r.get('returncode')==1 and 'REJECT' in r['stderr'] else 'UNEXPECTED','key':digest(cross)})
        if any(p['outcome']!='REJECT' for p in row['probes']):
            row['required_gap']='one or more required rejection probes failed'
            save(out/'GAP.json',{'rung':k,'probes':row['probes']})
        row['artifacts']={f.name:digest(f) for f in (proof,vk,public,elf,seed)}
        row['status']='gap' if row.get('required_gap') else 'measured';save(summary,rows)
        print(f'{a.label} e{k} logT{log_t} retired{retired} verify{row["median_verify_ms"]}ms cpu{row["cpu_ms"]}ms proof{len(b)}B probes{len(row["probes"])}',flush=True)
    print(judge(rows),flush=True)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--selftest',action='store_true')
    ap.add_argument('--trace');ap.add_argument('--source-dir');ap.add_argument('--work');ap.add_argument('--label',choices=SOURCES)
    ap.add_argument('--points',type=int,nargs='+',default=list(range(12,21)))
    ap.add_argument('--timeout',type=int,default=2400)
    a=ap.parse_args()
    if a.selftest:selftest()
    else:main(a)
