#!/usr/bin/env python3
"""Materialize base + reviewed proposals, then check every source-file digest."""
import argparse,hashlib,json,pathlib,shutil,subprocess
ap=argparse.ArgumentParser();ap.add_argument('directory',type=pathlib.Path);a=ap.parse_args()
packet=pathlib.Path(__file__).resolve().parent
repo=pathlib.Path(subprocess.check_output(['git','rev-parse','--show-toplevel'],cwd=packet,text=True).strip())
m=json.loads((packet/'source-manifest.json').read_text());dest=a.directory.resolve()
assert not dest.exists()
subprocess.run(['git','worktree','add','--detach',str(dest),m['base']],cwd=repo,check=True)
for name,digest in m['patches'].items():
    patch=packet/name;assert hashlib.sha256(patch.read_bytes()).hexdigest()==digest
    subprocess.run(['git','apply',str(patch)],cwd=dest,check=True)
for source in (packet/'proposed').rglob('*'):
    if source.is_file():
        target=dest/source.relative_to(packet/'proposed');target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,target)
for name,meta in m['arms']['after']['source_files'].items():
    if name.startswith('native/'):continue
    f=dest/name;assert f.stat().st_size==meta['bytes'] and hashlib.sha256(f.read_bytes()).hexdigest()==meta['sha256'],name
print('PCS_PATCH_SOURCE_IDENTITY_PASS base='+m['base']+' integrated_SHA=NONE')
