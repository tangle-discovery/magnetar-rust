#!/usr/bin/env python3
"""Run the real bundle through complete and degraded source-input controls."""
import copy,hashlib,json,re,subprocess,sys,tempfile
from pathlib import Path
from fractions import Fraction
here=Path(__file__).resolve().parent

def read(p):
    if not p.exists():p=Path(str(p)+'.md')
    s=p.read_text()
    if p.suffix=='.md':
        m=re.fullmatch(r'(`{3,})[^\n]*\n(.*)\n\1\s*',s,re.S)
        if not m:raise ValueError('invalid code page')
        s=m[2]
    return s
wrapper="import pathlib,sys; p=pathlib.Path(sys.argv[1]); c=p.read_text(); c=c[c.index('\\n')+1:c.rfind('\\n```')]; sys.argv=sys.argv[1:]; exec(compile(c,str(p),'exec'), {'__name__':'__main__','__file__':str(p)})"
script=here/'security-ledger-d.py'
program=[sys.executable,str(script)] if script.exists() else [sys.executable,'-c',wrapper,str(script)+'.md']
base=json.loads(read(here/'inputs.json'));results=[]

def run(label,args,exit_code,substring):
    argv=program+args;r=subprocess.run(argv,capture_output=True,text=True)
    assert r.returncode==exit_code and substring in r.stdout+r.stderr,(label,r.returncode,r.stderr)
    results.append({'id':label,'argv':argv,'exit':r.returncode,'expected':substring,'stdout_sha256':hashlib.sha256(r.stdout.encode()).hexdigest(),'stderr_sha256':hashlib.sha256(r.stderr.encode()).hexdigest()})
def checked_fresh(result_path):
    if not result_path.is_file(): raise ValueError('producer emitted no fresh receipt')
    produced=json.loads(result_path.read_text())
    if produced['script_sha256']!=hashlib.sha256(read(script).encode()).hexdigest(): raise ValueError('wrong producer hash')
    check_script=here/'check-receipt.py'
    check_program=[sys.executable,str(check_script)] if check_script.exists() else [sys.executable,'-c',wrapper,str(check_script)+'.md']
    check=subprocess.run(check_program+[str(result_path)],capture_output=True,text=True)
    if check.returncode!=0:raise ValueError('independent checker refused fresh receipt: '+check.stderr)
    return produced
with tempfile.TemporaryDirectory(dir=here) as td:
    output=Path(td)/'fresh-receipt.json'
    run('complete-current-bundle',['--bundle',str(here),'--receipt',str(output)],0,'LEDGER_D_AUDIT_PASS; COMPLETE_SYSTEM_UNKNOWN')
    produced=checked_fresh(output)
    # A delivered executable printing the audit's expected line supplies no receipt.
    output.unlink()
    fake=subprocess.run([sys.executable,'-c',"print('LEDGER_D_AUDIT_PASS; COMPLETE_SYSTEM_UNKNOWN')"],capture_output=True,text=True)
    assert fake.returncode==0
    try: checked_fresh(output)
    except ValueError: pass
    else: raise ValueError('print-only fake producer accepted')
    # A valid changed dimension must produce new arithmetic, not a copied report.
    variant=copy.deepcopy(base);variant['geometries'][0]['log_t']=7
    (Path(td)/'inputs.json').write_text(json.dumps(variant))
    run('valid-dimension-variant',['--bundle',td,'--root',str(here/'source'),'--receipt',str(output)],0,'LEDGER_D_AUDIT_PASS; COMPLETE_SYSTEM_UNKNOWN')
    produced=checked_fresh(output);first=produced['geometries'][0]
    assert first['geometry']['log_t']==7 and first['tape_weight_degree']==9*7+3*first['geometry']['log_output']+69

run('require-full',['--bundle',str(here),'--require-full'],1,'COMPLETE_SYSTEM_UNKNOWN')
with tempfile.TemporaryDirectory(dir=here) as td:
    path=Path(td)
    for label,mutate,needle in [
        ('empty-source-bindings',lambda d:d.update(source_hashes={}),'missing source bindings'),
        ('empty-cases',lambda d:d.update(geometries=[]),'missing geometry cases'),
        ('missing-dimension',lambda d:d['geometries'][0].pop('log_t'),'log_t'),
        ('NaN-dimension',lambda d:d['geometries'][0].update(log_t=float('nan')),'invalid integer'),
        ('boolean-dimension',lambda d:d['geometries'][0].update(log_t=True),'invalid integer'),
        ('source-drift',lambda d:d.update(source_hashes={'magnetar.json':'0'*64}),'source drift'),
    ]:
        d=copy.deepcopy(base);mutate(d);(path/'inputs.json').write_text(json.dumps(d))
        run(label,['--bundle',str(path),'--root',str(here/'source')],2,needle)
output={'source_input_controls':results,'fresh_receipt_independently_checked':True,'print_only_fake_producer_rejected':True,'valid_changed_dimension_checked':True,'scope':'current bundle, real input mutations; audit success leaves complete security UNKNOWN','source_commit':base['source_commit'],'protocol_source_442edfa_byte_identity':'terminal-source-continuity.json','native_current_execution':'UNKNOWN; prior8nativecapturesarefrozen','compiler':'not applicable to Python arithmetic audit; cargo/rustc absent in successor','python':sys.version.split()[0]}
(here/'current-controls.json').write_text(json.dumps(output,indent=2)+'\n')
print('CURRENT_CONTROLS_PASS; positive=1; require_full_exit=1; real_input_degraded_rejected=6; fresh_receipt_checked=1; fake_report_rejected=1; valid_variant_checked=1; complete_security=UNKNOWN')
