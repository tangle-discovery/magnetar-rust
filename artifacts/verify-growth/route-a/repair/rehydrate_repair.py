#!/usr/bin/env python3
"""Run from the fenced Knowledge page (or its decoded script)."""
import pathlib,subprocess,os,sys
page=pathlib.Path(__file__).resolve()
store=pathlib.Path.cwd().resolve()
dest=store/'repo/route-a-repair-rerun'
reuse=dest.exists()
if reuse and '--resume' not in sys.argv:raise SystemExit('Destination already exists; choose a fresh Knowledge working directory or --resume.')
dest.parent.mkdir(parents=True,exist_ok=True)
source=os.environ.get('AUDIT_SOURCE_REPO','https://github.com/tangle-discovery/magnetar-rust')
def run(args,cwd=None):subprocess.run(list(map(str,args)),cwd=cwd,check=True)
if not reuse:
 run(['git','clone','--no-checkout',source,dest])
 run(['git','fetch','origin','+refs/disco/magnetar-rust-sandbox-20261031f/*:refs/disco/magnetar-rust-sandbox-20261031f/*'],dest)
 run(['git','checkout','--detach','3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d'],dest)
else:
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=dest,text=True).strip()=='3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d'
base=dest/'artifacts/verify-growth/route-a/repair'
# Decode every code/data artifact in this packet, retaining paths.
for p in page.parent.rglob('*.md'):
 s=p.read_text();lines=s.splitlines()
 starts=[i for i,l in enumerate(lines)if l.startswith('```')]
 if len(starts)!=2:continue
 body='\n'.join(lines[starts[0]+1:starts[1]])+'\n'
 rel=p.relative_to(page.parent).with_suffix('')
 target=base/rel;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(body)
assert (base/'rerun.sh').exists(),'Missing fenced artifacts'
run(['bash',base/'rerun.sh','--core'],dest)
print('KNOWLEDGE_REPAIR_REHYDRATION_SCOPED_PASS')
