#!/usr/bin/env python3
"""Independent wire accounting and native strict-budget/Shout controls.

No field arithmetic: production verification uses the shared Rust implementation.
Run after measure-native-review.py generated both source-bound receipts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode_shout(data, row):
    start = row['start']
    end = start + row['bytes']
    p = start
    count, = struct.unpack_from('<I', data, p)
    p += 4
    decoded, field_offsets = [], []
    for _ in range(count):
        size, = struct.unpack_from('<I', data, p)
        p += 4
        sc_end = p + size
        rounds, = struct.unpack_from('<I', data, p)
        p += 4
        coeffs = []
        for _ in range(rounds):
            number, = struct.unpack_from('<I', data, p)
            p += 4
            coeffs.append(number)
            field_offsets.extend(range(p, p + 32 * number, 32))
            p += 32 * number
        finals, = struct.unpack_from('<I', data, p)
        p += 4
        field_offsets.extend(range(p, p + 32 * finals, 32))
        p += 32 * finals
        assert p == sc_end
        assert size == 8 + 4 * rounds + 32 * (sum(coeffs) + finals)
        decoded.append({'bytes': size, 'rounds': rounds,
                        'coeffs': coeffs, 'finals': finals})
    assert p == end
    return decoded, field_offsets


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--evidence', type=Path, required=True)
    args = ap.parse_args()
    root, evidence = args.repo.resolve(), args.evidence.resolve()
    before = evidence / 'strict-baseline-native'
    after = evidence / 'isolated-native'
    br, ar = [json.loads((p / 'receipt.json').read_text()) for p in [before, after]]
    for name in ['input_hex', 'guest_sha256', 'requested_cycles', 'budget_frame', 'log2_t', 'retired']:
        assert br[name] == ar[name], name
    assert br['dirty_tracked_files'] == ar['dirty_tracked_files'] == []
    for d, r in [(before, br), (after, ar)]:
        assert sha(d / 'proof.bin') == r['proof_sha256']
        assert (d / 'proof.bin').stat().st_size == r['proof_bytes']
    bs, ass = [{r['name']: r for r in x['sections']} for x in [br, ar]]
    for name in bs.keys() - {'Shout'}:
        assert bs[name]['bytes'] == ass[name]['bytes'], name
    assert br['proof_bytes'] - ar['proof_bytes'] == bs['Shout']['bytes'] - ass['Shout']['bytes'] == 5624
    data = (after / 'proof.bin').read_bytes()
    bd, _ = decode_shout((before / 'proof.bin').read_bytes(), bs['Shout'])
    ad, offsets = decode_shout(data, ass['Shout'])
    n = ar['log2_t']
    # This fixed guest's verified key records a=6 and padded metadata width=256.
    assert len(ad) == 2 and ad[0]['coeffs'] == [5] * n and ad[0]['finals'] == 7
    assert ad[1]['coeffs'] == [3] * (n + 6 + 8) and ad[1]['finals'] == 21
    assert ass['Shout']['bytes'] == 924 + 264 * n + 100 * (6 + 8)
    assert any(any(data[i + 16:i + 32]) for i in offsets)
    # Every rerun gets a new output directory, preserving all prior bytes.
    controls_dir = Path(tempfile.mkdtemp(prefix='shout-controls-', dir=evidence))
    binary = root / 'target/release/magnetar-verify'
    assert sha(binary) == ar['binary_sha256']['magnetar-verify']
    observations = []

    def run(label, binary_name, argv, accepts):
        command = [str(root / 'target/release' / binary_name), *map(str, argv)]
        result = subprocess.run(command, cwd=controls_dir, capture_output=True)
        (controls_dir / (label + '.stdout')).write_bytes(result.stdout)
        (controls_dir / (label + '.stderr')).write_bytes(result.stderr)
        assert (result.returncode == 0) == accepts, (label, result.stderr[-1000:])
        observations.append({'label': label, 'argv': command, 'exit': result.returncode})

    def verify(label, proof, cycles, accepts=False):
        run(label, 'magnetar-verify', ['--vk', after / 'vk.bin', '--proof', proof,
            '--public', after / 'public.json', '--cycles', cycles], accepts)

    verify('honest', after / 'proof.bin', ar['requested_cycles'], True)
    verify('wrong-request-flag', after / 'proof.bin', ar['requested_cycles'] + 1)
    changed = bytearray(data)
    struct.pack_into('<I', changed, 20, ar['requested_cycles'] + 1)
    changed_path = controls_dir / 'changed-request-matching-flag.bin'
    changed_path.write_bytes(changed)
    verify('changed-request-matching-flag', changed_path, ar['requested_cycles'] + 1)
    assert b'RoundSumMismatch' in (controls_dir / 'changed-request-matching-flag.stderr').read_bytes()
    changed = bytearray(data)
    changed[offsets[0] + 16] ^= 1
    path = controls_dir / 'shout-coefficient-high-limb.bin'
    path.write_bytes(changed)
    verify('shout-high-limb', path, ar['requested_cycles'])
    changed = bytearray(data)
    for i in offsets:
        changed[i + 16:i + 32] = bytes(16)
    path = controls_dir / 'shout-projected-high-limbs.bin'
    path.write_bytes(changed)
    verify('shout-projected-high-limbs', path, ar['requested_cycles'])
    run('under-retirement-budget', 'magnetar-prove', ['--program', root / 'guests/fibonacci.elf',
        '--input', after / 'seed.bin', '--cycles', ar['retired'] - 1,
        '--proof', controls_dir / 'under-budget.bin', '--public', controls_dir / 'under-budget.json'], False)
    result = {'before': {'source': br['source_commit'], 'bytes': br['proof_bytes'],
                        'shout_bytes': bs['Shout']['bytes'], 'proof_sha256': br['proof_sha256']},
              'after': {'source': ar['source_commit'], 'bytes': ar['proof_bytes'],
                       'shout_bytes': ass['Shout']['bytes'], 'proof_sha256': ar['proof_sha256']},
              'input_hex': ar['input_hex'], 'guest_sha256': ar['guest_sha256'],
              'format': 'MAGP v1; strict requested-cycles section; 32-byte F256',
              'delta_bytes': -5624, 'n': n, 'a': 6, 'w': 8,
              'legacy_scs': bd, 'repaired_scs': ad, 'native_extra_controls': observations,
              'scope': 'small fixed-input native diagnostics; full-system bound unestablished'}
    (controls_dir / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print('SHOUT_STRICT_REBASE_CHECKED before=462820/9796 after=457196/4172 delta=-5624 controls=6')


if __name__ == '__main__':
    main()
