#!/usr/bin/env python3
"""Materialize read copies from immutable git objects; never touch the baseline path."""
import hashlib
import json
from pathlib import Path
import subprocess

COMMIT = '41606eab60bfbb31c15ff53a900c67cce87b2ec5'
PREFIX = 'artifacts/prover-rate/stage-profile/'
HERE = Path(__file__).resolve().parent
expected = {
    'proof.bin': '3e210f21003750893bc6bb5df9352d72c0f76e4ac03544d1bfa8129f3576c138',
    'vk.bin': '7663558fae98652a5c41412264fd4f4f5b9a157b2f073e2039c15738a27a5e0b',
    'seed.bin': '5839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272',
    'frozen-bin/magnetar-verify': '9044ebb81534943d744ea0dd3bf40fff93d6dc3198bf2d4e602b95e4b90a0e37',
}
dest = HERE/'baseline-bundle'
dest.mkdir(exist_ok=True)
for src in ('proof.bin', 'vk.bin', 'seed.bin', 'public.json', 'frozen-bin/magnetar-verify'):
    data = subprocess.check_output(['git', 'show', COMMIT+':'+PREFIX+src])
    digest = hashlib.sha256(data).hexdigest()
    if src in expected and digest != expected[src]:
        raise ValueError(src+': frozen digest mismatch')
    p = dest/Path(src).name
    if p.exists() and p.read_bytes() != data:
        raise ValueError(str(p)+': refusing to overwrite changed evidence')
    p.write_bytes(data)
    print(json.dumps(dict(source=COMMIT+':'+PREFIX+src, dest=str(p), bytes=len(data), sha256=digest)))
(dest/'magnetar-verify').chmod(0o755)
