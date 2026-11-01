#!/usr/bin/env python3
"""One measured legitimate matched proof per source; no paper-rate claim."""
from pathlib import Path
import hashlib,json,os,subprocess,time
R=Path(__file__).resolve().parents[2];A=R/'artifacts/ram-address-d';out=A/'cost-probe';out.mkdir(exist_ok=True)
case=A/'checked-scenarios';guest=case/'top-word-widths.elf';seed=case/'seed.bin'
rows=[]
for label,binary,source in [('before',R.parent/'target-root-bf/release/magnetar-prove','bf01850d'),('after',R/'target/release/magnetar-prove',subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip())]:
    argv=[str(binary),'--program',str(guest),'--input',str(seed),'--cycles','4096','--proof',str(out/(label+'.proof')),'--public',str(out/(label+'.json'))]
    start=time.monotonic()
    with (out/(label+'.log')).open('wb') as log:
        child=os.fork()
        if child==0:
            os.dup2(log.fileno(),1);os.dup2(log.fileno(),2);os.chdir(R);os.execv(argv[0],argv)
        pid,status,usage=os.wait4(child,0)
    elapsed=time.monotonic()-start;exit=os.waitstatus_to_exitcode(status)
    row={'label':label,'source':source,'argv':argv,'exit':exit,'wall_seconds':elapsed,'user_seconds':usage.ru_utime,'sys_seconds':usage.ru_stime,'max_rss_kib':usage.ru_maxrss,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'proof_bytes':(out/(label+'.proof')).stat().st_size,'proof_sha256':hashlib.sha256((out/(label+'.proof')).read_bytes()).hexdigest()}
    assert exit==0;rows.append(row);print(json.dumps(row),flush=True)
assert json.loads((out/'before.json').read_text())==json.loads((out/'after.json').read_text())
receipt={'elf_sha256':hashlib.sha256(guest.read_bytes()).hexdigest(),'seed_sha256':hashlib.sha256(seed.read_bytes()).hexdigest(),'scope':'one small honest proof per source on one host; cost diagnostic, not a speedup or paper-scale comparison','rows':rows}
(out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print('RAM_MATCHED_COST_PASS')
