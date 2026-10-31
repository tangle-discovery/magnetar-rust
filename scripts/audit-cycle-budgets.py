#!/usr/bin/env python3
"""Publish explicit macro-cycle/halt evidence from both delivered interpreters.

This diagnoses the checked source. It is not an independent ISA reference and
does not prove that another faithful implementation cannot meet a budget.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve() / 'release'
    instrument = out / 'audit-native-cycles'
    compile_argv = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
                    '-L', 'dependency=' + str(bins / 'deps'), '--extern',
                    'mvm=' + str(bins / 'libmvm.rlib'), '--extern',
                    'normalize=' + str(bins / 'libnormalize.rlib'),
                    str(root / 'scripts/audit-native-cycles.rs'), '-o', str(instrument)]
    subprocess.run(compile_argv, cwd=root, check=True)
    seeds = {'zero': bytes(32), 'ascending': bytes(range(32))}
    for name, data in seeds.items():
        (out / (name + '.bin')).write_bytes(data)
    manifest = json.loads((root / 'magnetar.json').read_text())
    receipt = {'scope': 'finite source-bound execution audit; no impossibility or independent-reference claim',
               'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'compile_argv': compile_argv, 'instrument_source_sha256': sha(root / 'scripts/audit-native-cycles.rs'),
               'instrument_sha256': sha(instrument), 'seeds': {k: v.hex() for k,v in seeds.items()},
               'uname': list(os.uname()), 'affinity': sorted(os.sched_getaffinity(0)),
               'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text(), 'rows': []}
    for guest, filename in manifest['guests'].items():
        program = root / filename
        for seed in seeds:
            for budget in [4096, 1 << 24]:
                argv = [str(instrument), str(program), str(out / (seed + '.bin')), str(budget)]
                result = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=60)
                row = {'guest': guest, 'elf_sha256': sha(program), 'seed': seed, 'budget': budget,
                       'argv': argv, 'exit': result.returncode, 'stderr': result.stderr}
                try:
                    row['execution'] = json.loads(result.stdout)
                except ValueError:
                    row['stdout'] = result.stdout
                receipt['rows'].append(row)
                # Preserve partials before the next guest can fail.
                (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    disagree = [r for r in receipt['rows'] if r['exit'] != 0 or not r.get('execution', {}).get('agrees')]
    incomplete = [r for r in receipt['rows'] if r['budget'] == 4096 and
                  r.get('execution', {}).get('mvm', {}).get('halted') is False]
    receipt['disagreements'] = len(disagree)
    receipt['unhalted_at_4096'] = [{'guest': r['guest'], 'seed': r['seed']} for r in incomplete]
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f"BUDGET_AUDIT rows={len(receipt['rows'])} disagreements={len(disagree)} unhalted_at4096={len(incomplete)}")
    for row in receipt['rows']:
        if row['budget'] == 1 << 24:
            m = row.get('execution', {}).get('mvm', {})
            print(row['guest'], row['seed'], 'retired=' + str(m.get('cycles')), 'halted=' + str(m.get('halted')))
    if disagree:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
