#!/usr/bin/env python3
"""Replay recorded reference cases on the native normalize interpreter.

Checks outputs and retirement, and separately checks the 4096 ceiling.
This does not establish the proof engine's soundness or private acceptance.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def main():
    repo = Path(__file__).resolve().parents[3]
    source = repo / 'artifacts/verify-growth/lead-a/reference/receipt.json'
    expected = json.loads(source.read_text())
    binary = repo / 'target/release/rvrun'
    rows = []
    for reference in expected['rows']:
        row = dict(guest=reference['guest'], seed_hex=reference['seed_hex'],
                   elf_sha256=reference['elf_sha256'], cases=[])
        guest = repo / reference['elf_path']
        assert hashlib.sha256(guest.read_bytes()).hexdigest() == row['elf_sha256']
        for ceiling in [4096, 1 << 22]:
            argv = [str(binary), str(guest), row['seed_hex'], '--cycles', str(ceiling)]
            result = subprocess.run(argv, text=True, capture_output=True, cwd=repo, timeout=30)
            should_halt = reference['retired'] <= ceiling
            observed_count = (int(result.stderr.split('cycles: ')[-1].splitlines()[0])
                              if result.returncode == 0 else None)
            agrees = ((result.returncode == 0) == should_halt)
            if result.returncode == 0:
                agrees &= (result.stdout.strip() == reference['expected_hex']
                           and observed_count == reference['retired'])
            else:
                agrees &= ('guest did not halt within' in result.stderr.lower()
                           and result.stdout == '')
            row['cases'].append(dict(argv=argv, exit=result.returncode,
                                     stdout=result.stdout, stderr=result.stderr,
                                     expected_to_halt=should_halt,
                                     retired=observed_count, match=agrees))
        rows.append(row)
    report = dict(source_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
        rvrun_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        reference_receipt_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        reference_scope=expected['scope'], host=expected['host'],
        scope='Native normalize interpreter outputs, retirement and instruction ceilings; '
              'not QEMU/proof engine/private acceptance evidence.', rows=rows)
    output = repo / 'artifacts/verify-growth/lead-a/native-receipt.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    failures = sum(not case['match'] for row in rows for case in row['cases'])
    print(f'NATIVE_INTERPRETER_BASELINE cases={len(rows) * 2} mismatches={failures}')
    return bool(failures)


if __name__ == '__main__':
    sys.exit(main())
