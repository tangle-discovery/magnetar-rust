#!/usr/bin/env python3
"""Check archived native evidence. Does not retime a prove or certify soundness."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path


def load(p): return json.loads(p.read_bytes())
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()


def check(root):
    r=Path(root).resolve()
    manifest=load(r/'manifest.json')
    for name,item in manifest.items():
        p=r/name
        assert p.stat().st_size==item['bytes'] and sha(p)==item['sha256'], name
    meta=load(r/'native-e20/meta.json'); final=load(r/'native-e20/final.json')
    assert meta['source']=='9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed' and meta['git_status']==''
    assert meta['runner']['sha256']==sha(r/'native-j.py')=='fbf5135f330397e1ee402d19c10b94f125efe3a5ebf46815b11974ed334fcf34'
    assert meta['binary']['sha256']==sha(r/'magnetar-prove.original')=='278fe09798da6bf238727403e30a900ed5fd03529ed8d14b095b492f5e060a0e'
    assert meta['inputs'][0]['sha256']==sha(r/'guest.elf')=='a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66'
    assert meta['inputs'][1]['sha256']==sha(r/'seed.bin')=='5839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272'
    assert meta['env']['RAYON_NUM_THREADS']=='8' and meta['env']['RUSTC_WRAPPER'] is None
    assert meta['argv'][meta['argv'].index('--cycles')+1]=='1048576'
    assert final['complete'] is True and final['exit_code']==0
    assert load(r/'native-verify/final.json')['exit_code']==0
    assert load(r/'native-verify/meta.json')['binary']['sha256']==sha(r/'magnetar-verify.original')
    assert 'PASS=14 FAIL=0 SKIP=0' in (r/'selfcheck.log').read_text()
    trace=json.loads(subprocess.check_output([str(r/'trace-receipt'),str(r/'guest.elf'),str(r/'seed.bin'),str(r/'proof.bin')]))
    assert trace==load(r/'trace.json')
    independent=json.loads(subprocess.check_output([sys.executable,str(r/'independent_trace.py'),str(r/'guest.elf'),str(r/'seed.bin'),str(r/'proof.bin'),str(r/'public.json')]))
    assert independent==load(r/'independent-trace.json')
    assert trace['retired_rv64i']==independent['retired_rv64i']==732652
    assert trace['records']==1048576 and trace['halted_rows']==315924
    calibration=json.loads(subprocess.check_output([sys.executable,str(r/'calibrate_reconcile_j.py')]))
    assert calibration['pass']==18 and calibration['fail']==0
    accounting=json.loads(subprocess.check_output([sys.executable,str(r/'reconcile_j.py'),str(r/'native-e20'),'--trace',str(r/'trace.json')]))
    assert accounting==load(r/'accounting.json')
    assert abs(sum(x['wall_s_arrival'] for x in accounting['stages'])-final['elapsed_s'])<1e-8
    assert abs(sum(x['cpu_s_sampled'] for x in accounting['stages'])-final['cpu_s'])<1e-8
    with tempfile.TemporaryDirectory(prefix='native-j-key-only-',dir=r) as d:
        jail=Path(d)
        for name in ['vk.bin','proof.bin','public.json']:
            (jail/name).write_bytes((r/name).read_bytes())
        result=subprocess.run([str(r/'magnetar-verify.original'),'--vk','vk.bin','--cycles','1048576','--proof','proof.bin','--public','public.json'],cwd=jail,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        assert result.returncode==0,result.stderr.decode()
    print('PROFILE_RECOVERY_J_RECEIPT_PASS source=9d14b0f logT=20 active=732652 padding=315924 native_verify=0 accounting=complete security=UNESTABLISHED')


if __name__=='__main__': check(sys.argv[1] if len(sys.argv)>1 else Path(__file__).parent)
