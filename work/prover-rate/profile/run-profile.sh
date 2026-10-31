#!/usr/bin/env bash
# Exact release diagnostic. No timeout, no protocol changes, no thread tuning.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="/opt/cache/cargo/bin:$PATH"
unset RUSTC_WRAPPER
OUT="$PWD/work/prover-rate/profile/artifacts"
python3 work/prover-rate/profile/provenance.py
python3 benches/prover-profile/measure.py --out "$OUT/preprocess" -- "$PWD/target/release/magnetar-preprocess" --program "$PWD/guests/scale/bin/fibonacci-scale.e20.elf" --vk "$OUT/vk.bin"
MAGNETAR_TIMING=1 MAGNETAR_RSS=1 python3 benches/prover-profile/measure.py --out "$OUT/prove" -- "$PWD/target/release/magnetar-prove" --program "$PWD/guests/scale/bin/fibonacci-scale.e20.elf" --input "$OUT/input.bin" --cycles 1048576 --proof "$OUT/proof.bin" --public "$OUT/public.json"
python3 benches/prover-profile/measure.py --out "$OUT/verify" -- "$PWD/target/release/magnetar-verify" --vk "$OUT/vk.bin" --cycles 1048576 --proof "$OUT/proof.bin" --public "$OUT/public.json"
python3 - <<'PY'
from pathlib import Path
import hashlib,json
a=Path('work/prover-rate/profile/artifacts')
seed=(a/'input.bin').read_bytes()
x=int.from_bytes(seed[8:16],'little'); y=int.from_bytes(seed[16:24],'little')
for _ in range(146525): x,y=y,(x+y)%2**64
expected=x.to_bytes(8,'little').hex()
public=json.loads((a/'public.json').read_text())
assert public['output']==expected,(public,expected)
assert json.loads((a/'prove/final.json').read_text())['exit_code']==0
assert json.loads((a/'verify/final.json').read_text())['exit_code']==0
receipt={'expected_output_hex':expected,'fibonacci_iterations':146525,'native_proof_verified':True,
 'files':{str(p.relative_to(a)):{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in a.rglob('*') if p.is_file() and p.name!='completed.json'}}
(a/'completed.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('EXACT_E20_NATIVE_PROOF_VERIFIED')
PY
