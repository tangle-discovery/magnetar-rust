#!/usr/bin/env python3
"""Keccak-specific exact-request proof controls, including cross-program key.

Runs the common honest/proof/output/request/strict4096 controls, then checks
an unrelated valid verifying key and the immediate retired-count boundary.
All proof generation uses the unchanged native CLIs. This finite scenario
suite does not establish the proof system's complete soundness.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from keccak_diag import ROOT, VM, elf, host


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--program', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seed', default='00'*32)
    args = ap.parse_args()
    program, out = args.program.resolve(), args.out.resolve()
    _, entry, segs = elf(program)
    vm = VM(segs, entry, max_cycles=8192)
    vm.run(bytes.fromhex(args.seed))
    common = [sys.executable, str(ROOT/'benches/guest_proof_gate.py'),
              '--program', str(program), '--out', str(out), '--seed', args.seed,
              '--cycles', str(vm.cycles), '--reject-cycles', str(min(4096, vm.cycles-1))]
    subprocess.run(common, cwd=ROOT, check=True)
    receipt = json.loads((out/'receipt.json').read_text())
    rows = receipt['controls']

    def run(label, argv, accept, contains):
        argv = list(map(str, argv))
        p = subprocess.run(argv, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=1200)
        (out/(label+'.log')).write_text(p.stdout)
        rows.append(dict(label=label, argv=argv, exit=p.returncode))
        assert (p.returncode == 0) == accept, label
        assert contains in p.stdout, (label, p.stdout[-2000:])

    bins = ROOT/'target/release'
    other = ROOT/'guests/fibonacci.elf'
    if other.read_bytes() == program.read_bytes():
        other = ROOT/'guests/hot-cell-increment.elf'
    run('other-key-preprocess', [bins/'magnetar-preprocess', '--program', other,
        '--vk', out/'other.vk'], True, '')
    run('cross-key', [bins/'magnetar-verify', '--vk', out/'other.vk', '--cycles', vm.cycles,
        '--proof', out/'proof.bin', '--public', out/'public.json'], False, 'REJECT')
    run('retired-minus-one', [bins/'magnetar-prove', '--program', program,
        '--input', out/'input.bin', '--cycles', vm.cycles-1, '--proof', out/'boundary.bin',
        '--public', out/'boundary.json'], False, 'guest did not halt within requested --cycles')
    assert not (out/'boundary.bin').exists() and not (out/'boundary.json').exists()
    if vm.cycles <= 4096:
        run('strict4096-honest-prove', [bins/'magnetar-prove', '--program', program,
            '--input', out/'input.bin', '--cycles', 4096, '--proof', out/'strict.bin',
            '--public', out/'strict.json'], True, '')
        run('strict4096-honest-verify', [bins/'magnetar-verify', '--vk', out/'vk.bin',
            '--cycles', 4096, '--proof', out/'strict.bin', '--public', out/'strict.json'],
            True, 'ACCEPT')
    receipt.update(actual_retired=vm.cycles, host=host(), common_command=common,
                   status='CHECKED_PARTIAL' if vm.cycles > 4096 else 'GUEST_FIT',
                   strict4096fit=vm.cycles <= 4096,
                   all_controls=rows, scope=__doc__)
    receipt['hashes']['benches/keccak_gate.py'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    receipt['hashes']['other.vk'] = hashlib.sha256((out/'other.vk').read_bytes()).hexdigest()
    (out/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print('KECCAK_EXACT_GATE_PASS', 'retired='+str(vm.cycles),
          'strict4096fit='+str(vm.cycles <= 4096).lower())


if __name__ == '__main__':
    main()
