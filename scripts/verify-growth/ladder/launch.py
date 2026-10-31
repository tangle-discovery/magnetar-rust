#!/usr/bin/env python3
"""Launch a detached long audit job that survives a harness session restart."""
import datetime,json,os,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[3]; O=R/'benches/verify-growth/ladder'
stage=sys.argv[1];k=int(sys.argv[2]);label=f'detached-{stage}-{k}'
argv=[sys.executable,str(R/'scripts/verify-growth/ladder/audit.py'),stage,str(k)]
env=dict(os.environ,RUSTC_WRAPPER='');env['PATH']='/opt/cache/cargo/bin:'+env['PATH']
with open(O/(label+'.log'),'ab',buffering=0) as log,open(os.devnull,'rb') as stdin:
    proc=subprocess.Popen(argv,cwd=R,env=env,stdin=stdin,stdout=log,stderr=log,start_new_session=True,close_fds=True)
record={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'pid':proc.pid,'argv':argv,'cwd':str(R),'start_new_session':True,'status':'launched, not completed'}
(O/(label+'.json')).write_text(json.dumps(record,indent=2)+'\n');print(json.dumps(record),flush=True)
