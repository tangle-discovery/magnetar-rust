#!/usr/bin/env python3
"""Read native receipts as data; report this audit's coverage, never release acceptance."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


def assess(root):
    def read(path):
        return json.loads((root/path).read_text())
    def command(path):
        d=read(path+'.receipt.json')
        for key in ('elapsed_s','cpu_user_s','cpu_system_s','maxrss_kib'):
            value=d[key]
            assert type(value) in (float,int) and math.isfinite(value) and value>=0,(path,key,value)
        for suffix in ('stdout','stderr'):
            actual=hashlib.sha256((root/(path+'.'+suffix)).read_bytes()).hexdigest()
            assert actual==d[suffix+'_sha256'],(path,suffix)
        return d['exit_code']
    for label in ('integration','baseline'):
        assert command(label+'-build')==0
        assert command(label+'-selfcheck')==0
        assert 'PASS=14 FAIL=0 SKIP=0' in (root/(label+'-selfcheck.stdout')).read_text()
        proof=(root/label/'p-4096.bin').read_bytes()
        assert proof==(root/label/'p-1.bin').read_bytes()==(root/label/'p-8.bin').read_bytes()
        assert struct.unpack_from('<I',proof,12)[0]==8
        public=read(label+'/public-4096.json')
        assert public['output']=='2a'
        assert public['input']==(root/label/'seed.bin').read_bytes().hex()
        assert (root/label/'vk.bin').stat().st_size<=4096
        for budget in (4096,1,8):assert command(f'{label}/prove-{budget}')==0
        for budget in (1,7,8,9,1048576,4294967295):assert command(f'{label}/verify-cycles-{budget}')==0
        assert command(label+'/verify-cycles-0')!=0
        assert command(label+'/verify-honest')==0
        err=(root/label/'verify-honest.stderr').read_text()
        assert err.count('LANDLOCK_DENIED_PROGRAM ')==3 and 'ACCEPT' in err
        for name in ('bad-program','bad-input','bad-output','cross-key','cross-key-aligned-identity','flip-middle','truncate','append','retired','trace'):
            assert command(label+'/verify-'+name)!=0
        for name in ('ebreak','exit-nonzero','output-zero','output-nine','store-code','unaligned-load'):
            assert command(label+'/fault-'+name)!=0
            assert not (root/label/(name+'.proof')).exists()
        for name in ('initial-cell-zero','zero-word0-nonzero-word1','store-cell-zero','distinct-ram-alias','ordinary-memory-control'):
            base=f'{label}/edges/{name}'
            assert command(base+'-rvrun')==0
            assert command(base+'-preprocess')==0
            assert command(base+'-prove')==(0 if name=='ordinary-memory-control' else 1)
    params=read('independent-parameters.json')
    assert params['match'] and params['envelope_exact_le_2_neg_120'] and params['envelope_q_minus_one_fails']
    for name in ('mismatch','nan','overdeclare'):assert command('parameter-canary-'+name)!=0
    return {'assessment':'useful independent evidence; release acceptance NOT established',
            'revisions':2,'offline_builds':2,'selfchecks_14_of_14':2,
            'program_denied_honest_accepts':2,'mutations_rejected':20,'fault_controls_rejected':12,
            'budget_counterexamples':2,'ram_completeness_failure_cases':8,'ram_positive_controls':2,
            'required_claims':36,'external_verdict':'UNKNOWN','dispute_c309bb08b9af':'OPEN'}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--evidence',type=Path,default=Path(__file__).resolve().parent/'evidence')
    ap.add_argument('--calibrate',action='store_true')
    args=ap.parse_args()
    try:
        if args.calibrate:
            results=[]
            for case in ('missing-command','nonfinite-cost','omitted-stage'):
                with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
                    dst=Path(tmp)/'evidence'
                    shutil.copytree(args.evidence,dst)
                    if case=='missing-command':
                        (dst/'integration/verify-honest.receipt.json').unlink()
                    elif case=='nonfinite-cost':
                        p=dst/'integration/verify-honest.receipt.json';d=json.loads(p.read_text());d['elapsed_s']=float('nan');p.write_text(json.dumps(d))
                    else:
                        p=dst/'integration-selfcheck.stdout';p.write_text('PASS=13 FAIL=0 SKIP=0\n')
                    r=subprocess.run([sys.executable,__file__,'--evidence',str(dst)],capture_output=True,text=True)
                    assert r.returncode!=0 and 'AUDIT_EVIDENCE_REJECTED' in r.stderr,case
                    results.append({'case':case,'exit_code':r.returncode,'stdout':r.stdout,'stderr':r.stderr})
            print(json.dumps(results,indent=2))
            print('AUDIT_INSTRUMENT_CALIBRATED_3_OF_3')
            raise SystemExit(0)
        print(json.dumps(assess(args.evidence),indent=2))
        print('AUDIT_EVIDENCE_ASSESSED')
    except (AssertionError,ValueError,KeyError,OSError,TypeError) as exc:
        raise SystemExit(f'AUDIT_EVIDENCE_REJECTED: {exc}')
