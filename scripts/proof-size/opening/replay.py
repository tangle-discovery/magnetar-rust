#!/usr/bin/env python3
"""Run from Knowledge store root after extracting this page's single code block.

Pass --repo PATH to an existing worker checkout at baseline 9a945f6 plus audit
files. This restores only assigned scripts from the companion Knowledge pages;
the shared field/hash/transcript/PCS implementation stays in the checkout.
"""
import argparse, pathlib, subprocess, sys
p=argparse.ArgumentParser();p.add_argument('--repo',type=pathlib.Path,default=pathlib.Path('repo'));a=p.parse_args()
root=a.repo.resolve();prefix=pathlib.Path('pages/magnetar-rust-sandbox/work/proof-size/opening/scripts')
target=root/'scripts/proof-size/opening';target.mkdir(parents=True,exist_ok=True)
for name in ['audit.rs','run.py','ledger.py']:
    page=prefix/(name+'.md');s=page.read_text();code=s.split('```',1)[1].split('\n',1)[1].rsplit('```',1)[0]
    (target/name).write_text(code)
subprocess.run([sys.executable,str(target/'run.py')],cwd=root,check=True)
subprocess.run([sys.executable,str(target/'ledger.py')],cwd=root,check=True)
print('OPENING_KNOWLEDGE_REPLAY PASS; full security remains UNKNOWN')
