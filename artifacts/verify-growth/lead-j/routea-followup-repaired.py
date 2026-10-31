#!/usr/bin/env python3
"""Native controls or warm in-process verification of completed paired artifacts."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import statistics

spec = importlib.util.spec_from_file_location('routea_evidence', Path(__file__).with_name('routea-evidence-repaired.py'))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pair', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--phase', choices=['controls', 'warm'], required=True)
    p.add_argument('--rungs', type=int, nargs='+', default=[12, 20])
    args = p.parse_args()
    args.pair = args.pair.resolve()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    exp = driver.Experiment(args.out, args.phase)
    exp.binaries()
    bins = driver.ROOT / 'target/release'
    exp.data['inputs'] = {}
    for k in args.rungs:
        d = args.pair / f'e{k}'
        for name in ['vk.bin', 'public.json', 'proof.bin']:
            exp.data['inputs'][str(d / name)] = driver.sha(d / name)
    if args.phase == 'controls':
        exp.command('cross-preprocess', [bins / 'magnetar-preprocess', '--program', driver.ROOT / 'guests/hot-cell-increment.elf', '--vk', args.out / 'wrong-vk.bin'])
        for k in args.rungs:
            d = args.pair / f'e{k}'
            public = json.loads((d / 'public.json').read_text())
            assert public['output']
            public['output'] = bytes([int(public['output'][:2], 16) ^ 1]).hex() + public['output'][2:]
            wrong = args.out / f'e{k}-wrong-output.json'
            wrong.write_text(json.dumps(public) + '\n')
            proof = bytearray((d / 'proof.bin').read_bytes())
            proof[len(proof) // 2] ^= 1
            changed = args.out / f'e{k}-modified.bin'
            changed.write_bytes(proof)
            for name, vk, proof, pub, expected in [
                    ('honest', d / 'vk.bin', d / 'proof.bin', d / 'public.json', 0),
                    ('modified-proof', d / 'vk.bin', changed, d / 'public.json', 'reject'),
                    ('wrong-output', d / 'vk.bin', d / 'proof.bin', wrong, 'reject'),
                    ('cross-program', args.out / 'wrong-vk.bin', d / 'proof.bin', d / 'public.json', 'reject')]:
                row = exp.command(f'e{k}-{name}', [bins / 'magnetar-verify', '--vk', vk, '--cycles', str(1 << k), '--proof', proof, '--public', pub], cwd=args.out, expected=expected)
                log = (args.out / row['log']).read_text()
                assert ('ACCEPT' if expected == 0 else 'REJECT') in log
            for requested in ((1 << k) - 1, (1 << k) + 1):
                row = exp.command(f'e{k}-changed-budget-{requested}',
                    [bins / 'magnetar-verify', '--vk', d / 'vk.bin', '--cycles', str(requested),
                     '--proof', d / 'proof.bin', '--public', d / 'public.json'],
                    cwd=args.out, expected='reject')
                assert 'proof requested --cycles' in (args.out / row['log']).read_text()
            # A changed request field plus a matching changed flag must reach
            # transcript verification, not fail only integer equality.
            requested = (1 << k) + 1
            changed = bytearray((d / 'proof.bin').read_bytes())
            import struct
            assert struct.unpack_from('<I', changed, 16)[0] == 4
            struct.pack_into('<I', changed, 20, requested)
            request_changed = args.out / f'e{k}-changed-request.bin'
            request_changed.write_bytes(changed)
            row = exp.command(f'e{k}-changed-request-and-flag',
                [bins / 'magnetar-verify', '--vk', d / 'vk.bin', '--cycles', str(requested),
                 '--proof', request_changed, '--public', d / 'public.json'],
                cwd=args.out, expected='reject')
            assert 'RoundSumMismatch' in (args.out / row['log']).read_text()
        exp.data['verdict'] = 'PAIRED_NATIVE_CONTROLS_PASS'
    else:
        measurements = {k: [] for k in args.rungs}
        for i in range(3):
            for k in (args.rungs if i % 2 == 0 else list(reversed(args.rungs))):
                d = args.pair / f'e{k}'
                row = exp.command(f'e{k}-warm-{i}', [bins / 'magnetar-verify', '--vk', d / 'vk.bin', '--cycles', str(1 << k), '--proof', d / 'proof.bin', '--public', d / 'public.json'], cwd=args.out, additions={'MAGNETAR_VERIFY_REPEAT': '8'})
                log = (args.out / row['log']).read_text()
                runs = re.findall(r'\[verify-warm\] run (\d+)/8 ([0-9.]+) ms ACCEPT', log)
                assert len(runs) == 8 and [int(n) for n, ms in runs] == list(range(1, 9))
                measurements[k].extend(float(ms) for n, ms in runs if int(n) > 1)
        medians = {k: statistics.median(values) for k, values in measurements.items()}
        exp.data.update(compute_ms=measurements, median_compute_ms=medians)
        if 12 in medians and 20 in medians:
            ratio = medians[20] / medians[12]
            exp.data.update(compute_growth=ratio, compute_growth_le_8=ratio <= 8)
        exp.data['verdict'] = 'WARM_MEASUREMENTS_COMPLETE'
    exp.finish()


if __name__ == '__main__':
    main()
