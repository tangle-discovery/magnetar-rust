---
kind: evidence
---
# check-identity.py

```python
#!/usr/bin/env python3
"""Compare actual retained/current outputs. This checks byte identity only."""
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[5]
HERE = Path(__file__).resolve().parent
OLD = ROOT / 'artifacts/prover-rate/d/virtual/engine-s6'


def equal(a, b):
    a, b = Path(a).read_bytes(), Path(b).read_bytes()
    assert a == b
    return {'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}


def claims(path):
    data = Path(path).read_bytes()
    offset, count, high = 0, 0, 0
    while offset < len(data):
        code, width = struct.unpack_from('<II', data, offset)
        offset += 8
        assert width > 0
        values = data[offset:offset + 32 * (width + 1)]
        assert len(values) == 32 * (width + 1)
        high += sum(any(values[j + 16:j + 32]) for j in range(0, len(values), 32))
        offset += len(values)
        count += 1
    assert count == 28 and high > 0
    return {'claims': count, 'full_F256_values_with_nonzero_high_half': high}


out = {'retained_step3': {}, 'current_inner': {}}
for name in ['proof.bin', 'vk.bin', 'public.json']:
    out['retained_step3'][name] = equal(OLD / 'native-wide' / name, OLD / 'native-v3' / name)
    out['current_inner'][name] = equal(HERE / 'step3-native' / name, HERE / 'inner-native' / name)
for directory in [OLD / 'matched-v3', HERE / 'matched-inner']:
    for pair in ['warm', 0, 1, 2]:
        for suffix in ['vs.bin', 'claims.bin']:
            equal(directory / f'{pair}-baseline.{suffix}', directory / f'{pair}-candidate.{suffix}')
        out[str(directory.name) + '_' + str(pair)] = claims(directory / f'{pair}-candidate.claims.bin')
report = json.loads((HERE / 'matched-inner/receipt.json').read_text())
assert report['geometry_canary_rejected']
statements = json.loads((HERE / 'inner-native/proof.bin.residual-statements.json').read_text())['statements']
assert len(statements) == 14
for statement in statements:
    assert len(statement['root']) == 64
    assert all(len(x) == 64 for x in statement['point'])
    assert {'segment_code', 'component_index', 'column_log_width', 'column_suffix'} <= statement['label'].keys()
log = (HERE / 'inner-workspace.log').read_text()
rows = [tuple(map(int, m)) for m in re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', log)]
assert len(rows) == 67
counts = tuple(sum(row[i] for row in rows) for i in range(3))
assert counts == (604, 0, 2), counts
out['workspace'] = counts
out['authenticated_residual_statement_count'] = len(statements)
print(json.dumps(out, indent=2))
print('RETAINED_AND_CURRENT_FULL_F256_BYTE_IDENTITY_PASS')
```
