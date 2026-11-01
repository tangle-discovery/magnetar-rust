#!/usr/bin/env python3
"""Recompute from raw receipts; supports raw Git files and fenced Knowledge pages.

Default checks evidence and archived bytes without running a new proof. --native
also verifies the EXACT archived proof and three rejection controls, program-free.
"""
import argparse
import base64
import gzip
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile

BASE=Path(__file__).resolve().parent

def page_bytes(p):
    if p.exists():return p.read_bytes()
    page=Path(str(p)+'.md')
    lines=page.read_text().splitlines(keepends=True)
    start=next(i for i,x in enumerate(lines) if re.match(r'^`{3,}[^`\n]*\n$',x))
    fence=re.match(r'^(`+)',lines[start])[1]
    end=next(i for i in range(start+1,len(lines)) if lines[i].strip()==fence)
    raw=''.join(lines[start+1:end]).encode()
    header=''.join(lines[:start])
    if 'file_trailing_newline: false' in header:
        assert raw.endswith(b'\n');raw=raw[:-1]
    match=re.search(r'^file_sha256: ([0-9a-f]{64})$',header,re.M)
    if match:assert sha(raw)==match[1]
    return raw

def direct(name):return page_bytes(BASE/name)
def j(name):return json.loads(direct(name))
def sha(b):return hashlib.sha256(b).hexdigest()

def archive_bytes(entry):
    data=base64.decodebytes(b''.join(direct(p) for p in entry['chunks']))
    assert sha(data)==entry['gzip_sha256']
    raw=gzip.decompress(data)
    assert len(raw)==entry['raw_bytes'] and sha(raw)==entry['raw_sha256']
    return raw

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--native',action='store_true');args=ap.parse_args()
    manifest=j('encoded/manifest.json')
    entries={x['path']:x for x in manifest['files']}
    # Verify every encoded artifact, even when a raw checkout copy is present.
    for row in entries.values():archive_bytes(row)
    def raw(name):
        if (BASE/name).exists():
            value=(BASE/name).read_bytes()
            if name in entries:assert sha(value)==entries[name]['raw_sha256']
            return value
        if name in entries:return archive_bytes(entries[name])
        return direct(name)
    def load(name):return json.loads(raw(name))
    freeze=load('freeze.json');complete=load('freeze-count-complete.json')
    for name,digest in freeze['release_binaries'].items():assert sha(raw('release-bin/'+name))==digest
    assert sha(raw('count-bin/magnetar-prove'))==freeze['count_binary']
    assert sha(raw('count-complete-bin/magnetar-prove'))==complete['binary_sha256']
    assert sha(raw('program.elf'))==freeze['program_sha256']
    assert sha(raw('seed.bin'))==freeze['seed_sha256']
    assert raw('seed.bin').hex()==freeze['seed_hex']
    proofs=[raw(x+'/proof.bin') for x in ['release','count','count-complete']]
    assert proofs[0]==proofs[1]==proofs[2]
    receipt=load('release/receipt.json')
    assert sha(proofs[0])==receipt['proof_sha256'] and len(proofs[0])==receipt['proof_bytes']
    rows=[json.loads(x) for x in raw('count-complete/counts.jsonl').splitlines()]
    stages='guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs_total serialize cli_exit'.split()
    assert [x['label'] for x in rows]==stages
    prev=dict.fromkeys(rows[0]['counts'],0);deltas=[]
    for x in rows:
        assert x['overflow'] is False and x['registered_threads']==len(x['thread_counts'])
        counts=x['counts'];assert set(counts)==set(prev)
        assert all(isinstance(v,int) and not isinstance(v,bool) and v>=prev[k] for k,v in counts.items())
        assert list(counts.values())==[sum(v[i] for v in x['thread_counts']) for i in range(len(counts))]
        d={k:counts[k]-prev[k] for k in counts};prev=counts;deltas.append(d)
        assert d['k_inside_f256_mul']==3*d['f256_mul_calls']
        assert d['f256_mul_calls']==sum(d[k] for k in ['f256_arg_zero','f256_arg_one','f256_both_k','f256_mixed_k','f256_full'])
        assert d['backend_inside_k_mul']==d['k_mul_calls']
        assert sum(d[k] for k in ['backend_pclmul_products','backend_portable_products','backend_pmull_products'])==sum(d[k] for k in ['backend_arg_zero','backend_arg_one','backend_arg_other'])
        assert d['arith_mul_calls']==d['arith_zero_bypass']+d['arith_generic_products']
    assert all(sum(d[k] for d in deltas)==prev[k] for k in prev)
    assert prev['arith_mul_calls']==0
    control=load('count-controls-complete-assessed.json');assert len(control['degraded_controls_rejected'])==7
    known=[json.loads(x) for x in raw('control-complete-counts.jsonl').splitlines()]
    assert known[-1]['counts']==control['expected']
    assert known[-1]['registered_threads']==33
    arith=load('arith-control-assessed.json')['counts']
    assert (arith['arith_mul_calls'],arith['arith_zero_bypass'],arith['arith_unit_operand_generic'],arith['arith_generic_products'])==(3,1,1,2)
    assert load('overflow-control-assessed.json')['overflow'] is True
    assert load('overflow-counts.jsonl')['overflow'] is True
    calibration=load('native-j-calibration.json')
    assert len(calibration['degraded_controls'])==19 and all(x['rejected'] for x in calibration['degraded_controls'])
    collector=load('native-collector-controls-eligible/receipt.json')['controls']
    assert [x['rejected_by_accounting'] for x in collector]==[False,True,True]
    # Reconstruct CPU and wall intervals directly from raw marker arrivals.
    meta=load('release/native/meta.json');final=load('release/native/final.json');trace=load('trace.json')
    assert meta['source']==freeze['source_commit'] and meta['binary']['sha256']==freeze['release_binaries']['magnetar-prove']
    assert final['complete'] is True and final['exit_code']==0
    assert trace['records']==65536 and trace['log_t']==16 and trace['retired_rv64i']==46057
    assert trace['active_micro_rows']+trace['halted_rows']==65536
    events=[json.loads(x) for x in raw('release/native/events.jsonl').splitlines()]
    bounds=[]
    for e in events:
        m=re.match(r'^\[c3-timing\]\s+(\S+)\s+',e['line'])
        if m and m[1] in stages:bounds.append((m[1],e['wall_s'],e['snapshot']['cpu_s']))
    assert [x[0] for x in bounds]==stages[:-1]
    bounds.append(('cli_exit',final['elapsed_s'],final['cpu_s']))
    wall=cpu=0
    for label,w,c in bounds:
        assert math.isfinite(w) and math.isfinite(c) and w>=wall and c>=cpu
        wall,cpu=w,c
    assessed=load('release/assessment.json')
    assert assessed['wall_s']==wall and assessed['cpu_s']==cpu
    assert abs(sum(r['cpu_s_sampled'] for r in assessed['stages'])-cpu)<1e-8
    old=load('inherited/e20/stages.json');budget=load('cpu-budget-2e20.json')
    assert math.isclose(budget['paper_WHOLEcycle_core_us_budget'],12/7.54,rel_tol=1e-14)
    for x,y in zip(old['stages'],budget['stages']):
        assert math.isclose(x['cpu_s_sampled']*1e6/1048576,y['CPU_us_per_tracecycle'],abs_tol=1e-9)
        assert math.isclose(y['CPU_us_per_tracecycle']/(12/7.54),y['ratio_to_paper_WHOLEcycle_budget'],abs_tol=1e-9)
    overlap=load('nonoverlap.json');assert all(x['end_unix']<overlap['release_start_unix'] for x in overlap['count_commands'])
    assert all(x['mtime_unix']<overlap['release_start_unix'] for x in overlap['other_completed_logs'])
    assert direct('selfcheck.exit').strip()==b'125'
    assert b'SCOPE_GUARD' in direct('selfcheck.log')
    native=[]
    if args.native:
        with tempfile.TemporaryDirectory(prefix='field-recheck-',dir=BASE) as tmp:
            tmp=Path(tmp)
            verifier=tmp/'magnetar-verify';verifier.write_bytes(raw('release-bin/magnetar-verify'));verifier.chmod(0o700)
            for name in ['proof.bin','public.json','changed-proof.bin','changed-public.json']:
                (tmp/name).write_bytes(raw('release/verify-inputs/'+name))
            (tmp/'vk.bin').write_bytes(raw('vk.bin'))
            for label,proof,public,cycles,expected in [
                ('honest','proof.bin','public.json','65536',0),
                ('changed-proof','changed-proof.bin','public.json','65536',1),
                ('changed-public','proof.bin','changed-public.json','65536',1),
                ('changed-request','proof.bin','public.json','65537',1),
            ]:
                p=subprocess.run([str(verifier),'--vk','vk.bin','--cycles',cycles,'--proof',proof,'--public',public],cwd=tmp,capture_output=True)
                assert p.returncode==expected,(label,p.returncode,p.stderr.decode(errors='replace'))
                native.append({'control':label,'exit_code':p.returncode,'stderr':p.stderr.decode(errors='replace')})
    print(json.dumps({'status':'FIELD_ACCOUNTING_RECHECK_PASS','raw_count_metrics':len(prev),'whole_F256_calls':prev['f256_mul_calls'],
                      'inclusive_K_calls':prev['k_mul_calls'],'marith_calls':prev['arith_mul_calls'],
                      'release_wall_s':wall,'release_CPU_s':cpu,'proof_bytes':len(proofs[0]),
                      'archived_files_verified':len(entries),'native_controls':native,
                      'scope':'checked diagnostic; full selfcheck UNKNOWN at e20 guard; established bits0, target120; required claims OPEN'},indent=2))

if __name__=='__main__':main()
