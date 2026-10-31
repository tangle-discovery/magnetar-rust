#!/usr/bin/env python3
"""Reconstruct the exact checked source view without publishing an integration ref."""
import argparse,hashlib,json,pathlib,subprocess
p=argparse.ArgumentParser();p.add_argument('--repo',required=True);p.add_argument('--out',required=True);a=p.parse_args()
repo=pathlib.Path(a.repo).resolve();out=pathlib.Path(a.out).resolve();here=pathlib.Path(__file__).resolve().parent
m=json.loads((here/'validation-source.json').read_text())
assert not out.exists(),str(out)
subprocess.run(['git','worktree','add','--detach',str(out),m['validation_base']],cwd=repo,check=True)
for f in m['router_files']:
 (out/f).write_bytes(subprocess.check_output(['git','show',m['router_source']+':'+f],cwd=repo))
for patch in ['validated-module-registration.patch','validated-c3-adapter.patch']:
 subprocess.run(['git','apply',str(here/patch)],cwd=out,check=True)
files=subprocess.check_output(['git','ls-files','-co','--exclude-standard','--','Cargo.toml','Cargo.lock','.cargo/config.toml','crates'],cwd=out,text=True).splitlines()
actual={f:hashlib.sha256((out/f).read_bytes()).hexdigest() for f in sorted(set(files)) if (out/f).is_file()}
assert actual==m['files'],{f:(m['files'].get(f),actual.get(f)) for f in set(m['files'])|set(actual) if m['files'].get(f)!=actual.get(f)}
h=hashlib.sha256(json.dumps(actual,sort_keys=True,separators=(',',':')).encode()).hexdigest();assert h==m['source_tree_sha256']
print('TWIST_VALIDATION_SOURCE_MATCH '+h)
