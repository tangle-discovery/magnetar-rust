#!/usr/bin/env python3
"""Price the remaining layout-only search for the current Keccak construction.

This is a partition of this source/ELF, not a lower bound on Keccak algorithms.
The deliberately generous counterfactual erases every ABI, constant-load and
iota instruction while retaining the current theta/rho/chi operation graph.
It is an accounting diagnostic, never an executable or admissible candidate.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

from keccak_diag import ROOT, RC, attribute, host, reference, sha, trace


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--program', type=Path, default=ROOT/'guests/keccak-f1600.elf')
    ap.add_argument('--source', type=Path, default=ROOT/'guests/src/keccak-f1600/main.rs')
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    program, source = args.program.resolve(), args.source.resolve()
    asm = source.read_text().split('_start:\n', 1)[1].split('.section .rodata', 1)[0]
    lines = [l.strip() for l in asm.splitlines() if l.strip() and not l.startswith('#')]
    assert all(re.match(r'^(li|mv|xor|xori|or|and|slli|srli|ld|ecall)\b', l) for l in lines)
    seeds = [bytes(32), bytes.fromhex('7034e51c098b13751edfcf7d2a7c716214a1f917aef28f8cfc8114024f589f3d')]
    commands, rows = [], []
    for seed in seeds:
        tr, got = trace(program, seed)
        assert got == reference(seed)
        assert len(tr) == len(lines) and len(got) == 200
        assert [r['pc'] for r in tr] == list(range(tr[0]['pc'], tr[0]['pc']+4*len(tr), 4))
        # Every pseudo instruction in this source expands to exactly one ADDI.
        assert [r['op'] for r in tr] == [dict(li='addi', mv='addi', ld='load').get(l.split()[0], l.split()[0]) for l in lines]
        argv = [str(ROOT/'target/release/rvrun'), str(program), seed.hex(), '--cycles', '8192']
        commands.append(argv)
        p = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=True)
        assert bytes.fromhex(p.stdout.strip()) == got
        rows.append(dict(input_sha256=sha(seed), seed_hex=seed.hex(), requested=8192,
                         retired=len(tr), output_sha256=sha(got), native_stderr=p.stderr.strip()))
    classes = ['theta_rho_chi_core']*len(lines)
    iotas = []
    for i, line in enumerate(lines):
        p = line.replace(',', '').split()
        op = p[0]
        if op in ('li', 'mv', 'ecall'):
            classes[i] = 'abi_and_setup'
        elif op == 'ld':
            rd, address = int(p[1][1:]), int(p[2].split('(')[0])
            assert p[2].endswith('(x0)') and 1024 <= address < 1176 and address % 8 == 0
            nxt = lines[i+1].replace(',', '').split()
            assert nxt[0] == 'xor' and p[1] in nxt[2:]
            assert tr[i]['op'] == 'load' and tr[i]['rd'] == rd and tr[i]['address'] == address
            classes[i] = 'public_iota_load'
            classes[i+1] = 'iota_xor'
            iotas.append(dict(instruction=i+1, constant=tr[i]['value']))
        elif op == 'xori' and int(p[3], 0) != -1:
            classes[i] = 'iota_xor'
            iotas.append(dict(instruction=i, constant=int(p[3], 0)))
    assert [r['constant'] for r in iotas] == RC
    ecalls = [r for r in tr if r['op'] == 'ecall']
    assert [r['before'][-1] for r in ecalls] == [2]*4+[3]*25+[93]
    assert [r['before'][0] for r in ecalls[:4]] == [0, 8, 16, 24]
    assert all(r['before'][1] == 8 for r in ecalls[4:29])
    counts = dict(Counter(classes))
    assert sum(counts.values()) == len(tr)
    # Arithmetic constructors may change the core. Recount it from the actual
    # source/ELF trace; retain every ABI/iota invariant and fixed4096 ceiling.
    assert counts['abi_and_setup'] == 41
    assert counts['iota_xor'] == 24 and counts['public_iota_load'] == 21
    assert counts['theta_rho_chi_core'] == len(tr)-86
    phases = attribute(program)
    assert phases['retired'] == len(tr)
    assert phases['phases']['abi_or_setup'] == counts['abi_and_setup']
    assert phases['phases']['iota'] == counts['iota_xor']
    assert phases['phases']['constant_memory'] == counts['public_iota_load']
    erased = len(tr)-counts['theta_rho_chi_core']
    commands.insert(0, [sys.executable, str(Path(__file__).resolve()), '--program', str(program),
                        '--source', str(source), '--out', str(args.out.resolve())])
    report = dict(status='LAYOUT_ONLY_INSUFFICIENT_FOR_THIS_FIXED_CORE',
                  scope='Current source/ELF operation graph only; no universal algorithm or ISA lower bound. Counterfactual deletion is not an admissible execution.',
                  source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  source_sha256=sha(source.read_bytes()), elf_sha256=sha(program.read_bytes()),
                  benchmark_sha256=sha(Path(__file__).read_bytes()), host=host(), commands=commands,
                  partition=counts, instruction_classes=classes, iota_constants=iotas, diagnostics=phases,
                  actual_retired=len(tr), strict_ceiling=4096, required_saving=len(tr)-4096,
                  hypothetical_erase_all_abi_constants_iota=erased,
                  hypothetical_residual=counts['theta_rho_chi_core'],
                  further_core_saving_needed_after_hypothetical_erasure=counts['theta_rho_chi_core']-4096,
                  rows=rows)
    (args.out/'budget.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'KECCAK_LAYOUT_BUDGET_PASS retired={len(tr)} partition={counts} erase={erased} residual={counts["theta_rho_chi_core"]} residual_gap={counts["theta_rho_chi_core"]-4096}')


if __name__ == '__main__':
    main()
