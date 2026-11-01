#!/usr/bin/env python3
"""Rebuild and measure all24 seed-read orders with fixed logical expansion.

This finite construction family pairs the last read's physical a0 home with a
global computation-register permutation and the final SSA output scheduler.
It is not an exhaustive search over Keccak implementations. QEMU and proof
checks belong to the full diagnostic/gate on the selected source.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys

from keccak_diag import ROOT, VM, elf, host, reference, sha
sys.path.insert(0, str(ROOT/'guests/tools'))
from keccak_seed_layout import construct


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    seeds = [bytes(32), bytes([255])*32,
             hashlib.sha256(b'keccak-seed-layout:enumeration:v1').digest()]
    rows = []
    for order in itertools.permutations(range(4)):
        folder = out/''.join(map(str, order))
        folder.mkdir()
        src, stats = construct(order)
        source = folder/'main.rs'
        source.write_text(src)
        commands = []

        def run(argv):
            argv = list(map(str, argv))
            commands.append(argv)
            p = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=True)
            return p

        compiler = run(['rustc', '--edition', '2021', '-C', 'opt-level=3', '-C',
            'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
            '-C', 'panic=abort', '-C', 'code-model=small', '--target',
            'riscv64imac-unknown-none-elf', '-C',
            'link-arg=-T'+str(ROOT/'guests/src/keccak-f1600/link.ld'),
            '-C', 'link-arg=--build-id=none', source, '-o', folder/'raw.elf'])
        (folder/'compile.log').write_text(compiler.stdout+compiler.stderr)
        run([ROOT/'target/release/normalize', folder/'raw.elf', folder/'keccak.elf'])
        _, entry, segs = elf(folder/'keccak.elf')
        cases = []
        for seed in seeds:
            vm = VM(segs, entry, max_cycles=8192)
            got = vm.run(seed)
            native = run([ROOT/'target/release/rvrun', folder/'keccak.elf', seed.hex(), '--cycles', '8192'])
            assert got == reference(seed) == bytes.fromhex(native.stdout.strip()), order
            assert f'cycles: {vm.cycles}' in native.stderr
            cases.append(dict(seed_hex=seed.hex(), input_sha256=sha(seed), retired=vm.cycles,
                requested=8192, output_sha256=sha(got), native_stderr=native.stderr.strip()))
        row = dict(order=order, stats=stats, source_sha256=sha(source.read_bytes()),
            elf_sha256=sha((folder/'keccak.elf').read_bytes()), commands=commands, cases=cases)
        rows.append(row)
        print('KECCAK_SEED_ARM', ''.join(map(str, order)), cases[0]['retired'], flush=True)
    best = min(rows, key=lambda r: (r['cases'][0]['retired'], r['order']))
    report = dict(status='CHECKED_FINITE_FAMILY', arms=24, cases_per_arm=3, host=host(), rows=rows,
        best_order=best['order'], best_retired=best['cases'][0]['retired'],
        benchmark_sha256=sha(Path(__file__).read_bytes()), scope=__doc__)
    (out/'sweep.json').write_text(json.dumps(report, indent=2)+'\n')
    print('KECCAK_SEED_SWEEP_PASS arms=24 best_order='+str(best['order'])+
          ' best_retired='+str(best['cases'][0]['retired']))


if __name__ == '__main__':
    main()
