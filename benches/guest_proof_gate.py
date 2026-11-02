#!/usr/bin/env python3
"""Native guest proof and statement-binding controls; preserves the strict budget.

This is a correctness control, not a complete soundness certificate. The verifier
runs in a directory containing only its inputs; this does not assert OS isolation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--program', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seed', default='00' * 32)
    ap.add_argument('--cycles', type=int, default=8192)
    ap.add_argument('--reject-cycles', type=int, default=4096)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    program, out = args.program.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    seed = bytes.fromhex(args.seed)
    assert len(seed) == 32
    (out / 'input.bin').write_bytes(seed)
    bins = root / 'target/release'
    rows = []

    def run(label, argv, accept=True, contains=None, cwd=out):
        p = subprocess.run(list(map(str, argv)), cwd=cwd, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=1200)
        (out / (label + '.log')).write_text(p.stdout)
        rows.append(dict(label=label, argv=list(map(str, argv)), exit=p.returncode))
        assert (p.returncode == 0) == accept, rows[-1]
        if contains:
            assert contains in p.stdout, (label, p.stdout[-2000:])

    run('trace', [bins / 'rvrun', program, seed.hex(), '--cycles', args.cycles])
    run('preprocess', [bins / 'magnetar-preprocess', '--program', program,
                       '--vk', out / 'vk.bin'])
    prove = [bins / 'magnetar-prove', '--program', program, '--input', out / 'input.bin']
    run('prove', prove + ['--cycles', args.cycles, '--proof', out / 'proof.bin',
                          '--public', out / 'public.json'])
    verify_dir = out / 'verify-inputs'
    verify_dir.mkdir()
    for name in ['vk.bin', 'proof.bin', 'public.json']:
        (verify_dir / name).write_bytes((out / name).read_bytes())
    verify = [bins / 'magnetar-verify', '--vk', 'vk.bin', '--proof', 'proof.bin',
              '--public', 'public.json', '--cycles']
    run('honest', verify + [args.cycles], contains='ACCEPT', cwd=verify_dir)
    run('changed-request', verify + [args.cycles + 1], False, 'REJECT', verify_dir)
    proof = bytearray((out / 'proof.bin').read_bytes())
    proof[len(proof) // 2] ^= 1
    (verify_dir / 'proof.bin').write_bytes(proof)
    run('modified-proof', verify + [args.cycles], False, 'REJECT', verify_dir)
    (verify_dir / 'proof.bin').write_bytes((out / 'proof.bin').read_bytes())
    public = json.loads((out / 'public.json').read_text())
    changed = bytearray.fromhex(public['output'])
    assert changed
    changed[0] ^= 1
    public['output'] = changed.hex()
    (verify_dir / 'public.json').write_text(json.dumps(public))
    run('changed-output', verify + [args.cycles], False, 'REJECT', verify_dir)
    # Floor regime: a request below the halting count still proves the whole
    # execution, says so on stderr, and stays bound to its own request.
    run('floor-overrun', prove + ['--cycles', args.reject_cycles,
        '--proof', out / 'under.bin', '--public', out / 'under.json'], True,
        '[cycles-floor]')
    for name in ['under.bin', 'under.json']:
        (verify_dir / name).write_bytes((out / name).read_bytes())
    run('floor-overrun-honest', [bins / 'magnetar-verify', '--vk', 'vk.bin', '--proof', 'under.bin',
        '--public', 'under.json', '--cycles', args.reject_cycles], contains='ACCEPT', cwd=verify_dir)
    run('floor-overrun-changed-request', [bins / 'magnetar-verify', '--vk', 'vk.bin', '--proof', 'under.bin',
        '--public', 'under.json', '--cycles', args.cycles], False, 'REJECT', verify_dir)
    paths = [program, out / 'proof.bin', out / 'vk.bin', out / 'public.json']
    paths += [bins / n for n in ['rvrun', 'magnetar-prove', 'magnetar-verify',
                               'magnetar-preprocess']]
    receipt = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'],
        cwd=root, text=True).strip(), seed_hex=seed.hex(), cycles=args.cycles,
        rejected_budget=args.reject_cycles, controls=rows,
        hashes={str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in paths}, proof_bytes=(out / 'proof.bin').stat().st_size,
        scope=__doc__)
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('NATIVE_GUEST_PROOF_GATE_PASS')


if __name__ == '__main__':
    main()
