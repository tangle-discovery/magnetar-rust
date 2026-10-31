#!/usr/bin/env python3
"""Independent repaired-source receipts; never manufacture a completed pair."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location('receipts', Path(__file__).with_name('native-receipts.py'))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def controls(exp, folder, cycles):
    bins = d.ROOT / 'target/release'
    public = json.loads((folder / 'public.json').read_text())
    assert public['input'] == d.SEED and public['output']
    public['output'] = bytes([int(public['output'][:2], 16) ^ 1]).hex() + public['output'][2:]
    (folder / 'wrong-output.json').write_text(json.dumps(public) + '\n')
    raw = bytearray((folder / 'proof.bin').read_bytes())
    changed = raw.copy()
    changed[len(raw)//2] ^= 1
    (folder / 'modified.bin').write_bytes(changed)
    exp.command(folder.name + '-wrong-key', [bins / 'magnetar-preprocess', '--program', d.ROOT / 'guests/hot-cell-increment.elf', '--vk', folder / 'wrong-vk.bin'])
    for name, vk, proof, pub, n, expected in [
        ('honest', 'vk.bin', 'proof.bin', 'public.json', cycles, 0),
        ('modified', 'vk.bin', 'modified.bin', 'public.json', cycles, 'reject'),
        ('wrong-output', 'vk.bin', 'proof.bin', 'wrong-output.json', cycles, 'reject'),
        ('cross-key', 'wrong-vk.bin', 'proof.bin', 'public.json', cycles, 'reject'),
        ('budget-minus', 'vk.bin', 'proof.bin', 'public.json', cycles-1, 'reject'),
        ('budget-plus', 'vk.bin', 'proof.bin', 'public.json', cycles+1, 'reject')]:
        row = exp.command(folder.name + '-' + name, [bins / 'magnetar-verify', '--vk', folder / vk, '--cycles', str(n), '--proof', folder / proof, '--public', folder / pub], cwd=exp.dest, expected=expected)
        assert ('ACCEPT' if expected == 0 else 'REJECT') in (exp.dest / row['log']).read_text()
    assert struct.unpack_from('<I', raw, 16)[0] == 4
    struct.pack_into('<I', raw, 20, cycles+1)
    (folder / 'changed-request.bin').write_bytes(raw)
    row = exp.command(folder.name + '-changed-request-and-flag', [bins / 'magnetar-verify', '--vk', folder / 'vk.bin', '--cycles', str(cycles+1), '--proof', folder / 'changed-request.bin', '--public', folder / 'public.json'], cwd=exp.dest, expected='reject')
    assert 'RoundSumMismatch' in (exp.dest / row['log']).read_text()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--phase', choices=['bounded', 'pair'], required=True)
    p.add_argument('--pair', type=Path)
    a = p.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    exp = d.Experiment(out, a.phase)
    exp.data['frozen_native_source'] = '464ca04'
    exp.command('source-freeze', ['git', 'diff', '--exit-code', '464ca04', '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo', 'magnetar.json'])
    exp.binaries()
    bins = d.ROOT / 'target/release'
    try:
        if a.phase == 'bounded':
            exp.command('build', ['cargo', 'build', '--release', '--offline', '--locked'])
            exp.command('selfcheck', ['bash', 'scripts/selfcheck.sh'])
            assert 'FAIL=0 SKIP=0' in (out / 'selfcheck.log').read_text()
            exp.command('current-binding', ['python3', 'scripts/check-current-binding.py', '--out', out / 'binding', '--seed', d.SEED])
            controls(exp, out / 'binding', 8192)
            exp.command('budget-table', ['python3', 'artifacts/verify-growth/budget-j/check-budget.py', '--phase', 'after', '--bins', bins, '--out', out / 'budget'])
            exp.data['rungs'] = []
            for k in (12, 14):
                folder = out / f'e{k}'
                folder.mkdir()
                elf = d.ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
                (folder / 'seed.bin').write_bytes(bytes.fromhex(d.SEED))
                exp.data['hashes'][str(elf.relative_to(d.ROOT))] = d.sha(elf)
                exp.command(f'e{k}-preprocess', [bins / 'magnetar-preprocess', '--program', elf, '--vk', folder / 'vk.bin'])
                exp.command(f'e{k}-prove', [bins / 'magnetar-prove', '--program', elf, '--input', folder / 'seed.bin', '--cycles', str(1<<k), '--proof', folder / 'proof.bin', '--public', folder / 'public.json'], additions={'MAGNETAR_TIMING': '1', 'MAGNETAR_RSS': '1'})
                raw = (folder / 'proof.bin').read_bytes()
                magic, version, log_t, retired = struct.unpack_from('<4sIII', raw)
                assert magic == b'MAGP' and log_t == k and (1<<(k-1)) < retired <= (1<<k)
                exp.data['rungs'].append({'k': k, 'requested': 1<<k, 'retired': retired, 'padded_virtual_rows': 1<<log_t, 'proof_bytes': len(raw), 'proof_sha256': d.sha(folder / 'proof.bin')})
                exp.save()
                controls(exp, folder, 1<<k)
            sizes = [x['proof_bytes'] for x in exp.data['rungs']]
            exp.data['proof_growth_4x'] = sizes[1]/sizes[0]
            assert sizes[1] <= 2*sizes[0]
            exp.data['verdict'] = 'REPAIRED_BOUNDED_CONTROLS_PASS'
            exp.data['growth'] = 'Repaired-source 256x growth: UNKNOWN pending completed matched proofs'
        else:
            raise RuntimeError('Matched pair replay requires completed imported receipts; use a distinct follow-up phase')
        exp.finish()
    except Exception as err:
        exp.data.update(status='FAILED', error=str(err))
        exp.save()
        raise


if __name__ == '__main__':
    main()
