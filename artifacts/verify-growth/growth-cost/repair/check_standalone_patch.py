#!/usr/bin/env python3
"""Check the delivered standalone repair diff without applying consumer edits."""
import hashlib,json,pathlib,subprocess
root=pathlib.Path(__file__).resolve().parents[4]
base='209f0e12127fe8fb94a492599e4ec5e05e4b1281'
repair='3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d'
out=root/'artifacts/verify-growth/growth-cost/repair'
patch=out/'absorption-209f0e1-to-3f5e98c.patch'
expected=subprocess.check_output(['git','diff','--full-index','--binary',base,repair],cwd=root)
assert patch.read_bytes()==expected,'patch differs from exact commit delta'
paths=subprocess.check_output(['git','diff','--name-only',base,repair],cwd=root,text=True).splitlines()
assert paths and all(p.startswith(('crates/mspartan/','crates/msumcheck/')) for p in paths),paths
checkout=root/'target/repair-patch-check'
if not (checkout/'.git').exists():subprocess.run(['git','worktree','add','--detach',str(checkout),base],cwd=root,check=True)
assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=checkout,text=True).strip()==base
subprocess.run(['git','apply','--check',str(patch)],cwd=checkout,check=True)
print('STANDALONE_ABSORPTION_PATCH_APPLIES_ONLY_OWNED_CRATES',hashlib.sha256(expected).hexdigest())
