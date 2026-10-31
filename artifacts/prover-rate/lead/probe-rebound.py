#!/usr/bin/env python3
"""Native key-identity integrity observation, not an honest-KeyGen forgery."""
import argparse
import json
from pathlib import Path
import subprocess

a = argparse.ArgumentParser()
a.add_argument('--verifier', default='artifacts/prover-rate/stage-profile/frozen-bin/magnetar-verify')
args = a.parse_args()
p = Path('artifacts/prover-rate/stage-profile')
out = Path('artifacts/prover-rate/lead')
key = bytearray((p / 'vk.bin').read_bytes())
assert len(key) == 155
key[11] ^= 1
public = json.loads((p / 'public.json').read_text())
public['program'] = bytes(key[11:43]).hex()
(out / 'rebound-vk.bin').write_bytes(key)
(out / 'rebound-public.json').write_text(json.dumps(public) + '\n')
argv = [str(Path(args.verifier).resolve()), '--vk', str((out / 'rebound-vk.bin').resolve()),
        '--cycles', '1048576', '--proof', str((p / 'proof.bin').resolve()),
        '--public', str((out / 'rebound-public.json').resolve())]
r = subprocess.run(argv, capture_output=True, text=True, check=False)
print(json.dumps({'argv': argv, 'exit': r.returncode, 'stderr': r.stderr,
                  'scope': 'identity integrity observation, not a forgery under honest KeyGen'}, indent=2))
