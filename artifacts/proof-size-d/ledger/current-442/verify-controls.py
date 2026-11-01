#!/usr/bin/env python3
"""Run the real bundle through complete and degraded source-input controls."""
import copy,hashlib,json,re,subprocess,sys,tempfile
from pathlib import Path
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
run('complete-current-bundle',['--bundle',str(here)],0,'LEDGER_D_AUDIT_PASS; COMPLETE_SYSTEM_UNKNOWN')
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
output={'source_input_controls':results,'scope':'current bundle, real input mutations; audit success leaves complete security UNKNOWN','source_commit':base['source_commit'],'protocol_source_442edfa_byte_identity':'terminal-source-continuity.json','native_current_execution':'UNKNOWN; prior8nativecapturesarefrozen','compiler':'not applicable to Python arithmetic audit; cargo/rustc absent in successor','python':sys.version.split()[0]}
(here/'current-controls.json').write_text(json.dumps(output,indent=2)+'\n')
print('CURRENT_CONTROLS_PASS; positive=1; require_full_exit=1; real_input_degraded_rejected=6; complete_security=UNKNOWN')
