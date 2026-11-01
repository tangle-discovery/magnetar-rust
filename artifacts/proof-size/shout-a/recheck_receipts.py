#!/usr/bin/env python3
"""Recompute byte conservation and native verdicts from frozen output data."""
import copy
import hashlib
import json
from pathlib import Path
import re
import struct


def check_native(folder, receipt=None):
    r = receipt or json.loads((folder / 'receipt.json').read_text())
    data = (folder / 'proof.bin').read_bytes()
    assert r['proof_bytes'] == len(data)
    cursor = 16
    sections = []
    names = ['budget', 'VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic']
    for name in names:
        n, = struct.unpack_from('<I', data, cursor)
        cursor += 4
        assert cursor + n <= len(data)
        sections.append({'name': name, 'offset': cursor, 'bytes': n})
        cursor += n
    assert cursor == len(data) and r['sections'] == sections
    assert r['framing_bytes'] + sum(s['bytes'] for s in sections) == len(data)
    assert r['security_bits'] == 0 and r['parameters'] == {'queries': 149, 'rate': 0.125}
    assert len(r['commands']) == 9
    assert [c['exit'] == 0 for c in r['commands']] == [True, True, True, False, False, False, True, False, False]
    for i, c in enumerate(r['commands']):
        name = Path(c['argv'][0]).name
        for suffix in ['stdout', 'stderr']:
            raw = (folder / f'{i:02d}-{name}.{suffix}').read_bytes()
            assert hashlib.sha256(raw).hexdigest() == c[suffix + '_sha256']
    assert len(r['rejections']) == 5
    for m in r['rejections']:
        if m['name'] == 'shout-high-limb':
            v = bytearray(data)
            v[m['recipe']['xor_byte']] ^= m['recipe']['mask']
            assert hashlib.sha256(v).hexdigest() == m['sha256']
        if m['name'] == 'truncated':
            assert hashlib.sha256(data[:-m['recipe']['truncate']]).hexdigest() == m['sha256']
    return r


def main():
    dest = Path(__file__).resolve().parent
    before = check_native(dest / 'before')
    after = check_native(dest / 'after')
    assert before['proof_bytes'] == after['proof_bytes'] == 457220
    assert before['sections'] == after['sections']
    # Calibrate the ruler on omissions, nonnumeric bytes and absent rejections.
    for mutate in [lambda r: r['sections'].pop(),
                   lambda r: r.update(proof_bytes=float('nan')),
                   lambda r: r['commands'].pop()]:
        bad = copy.deepcopy(after)
        mutate(bad)
        try:
            check_native(dest / 'after', bad)
        except (AssertionError, KeyError, TypeError, ValueError):
            continue
        raise AssertionError('degraded receipt passed')
    for name in ['before-selfcheck.log', 'after-selfcheck.log']:
        assert re.search(r'PASS=14 FAIL=0 SKIP=0', (dest / name).read_text())
    assert 'test result: ok. 5 passed; 0 failed;' in (dest / 'before-focused-repaired.log').read_text()
    assert 'test result: ok. 6 passed; 0 failed;' in (dest / 'after-focused.log').read_text()
    assert 'test result: FAILED. 0 passed; 1 failed;' in (dest / 'terminal-boundary-before.log').read_text()
    composition = (dest / 'canonical-composition-v2.log').read_text()
    assert composition.count('REJECT canonical-PCS-') == 6
    assert 'SHOUT_CANONICAL_COMPOSITION_PASS' in composition
    assert 'evalargs=3' in (dest / 'after-pcs-anatomy-v2.log').read_text()
    ledger = json.loads((dest / 'conditional-ledger.json').read_text())
    assert ledger['established_bits'] == 0 and ledger['true_2_20'] == 'UNKNOWN'
    assert ledger['geometry']['n'] == 7 and ledger['geometry']['a'] == 6
    print('FROZEN_RECEIPTS_PASS native=2 honest+10rejections focused=5->6 selfcheck=14/0/0 twice canonicalPCS=honest+6rejections ruler_canaries=3rejected bytes=457220->457220 PCS=3->3')
    print('CONDITIONAL_ONLY; ROOT_COMPOSITION_AND_NONINTERACTIVE_CERTIFICATE_OPEN')


if __name__ == '__main__':
    main()
