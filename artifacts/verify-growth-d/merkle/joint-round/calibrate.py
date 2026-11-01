#!/usr/bin/env python3
"""Require correct control, improved candidate and corrupted-candidate rejection."""
from pathlib import Path
import hashlib
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'representation'))
from measure import VM, expected, command, ROOT
from qemu_abi import elf

def execute(path, seed):
    _, entry, segs = elf(path)
    vm = VM(segs, entry, max_cycles=32768)
    output = vm.run(seed).hex()
    native = command([ROOT / 'target/release/rvrun', path, seed.hex(), '--cycles', '32768'])
    assert native['exit'] == 0 and native['stdout'].strip() == output
    return {'output': output, 'retired': vm.cycles, 'native': native}

if __name__ == '__main__':
    truth = []
    for a in range(2):
        for b in range(2):
            for c in range(2):
                old = (a & b) ^ ((a ^ b) & c)
                new = b ^ ((a ^ b) & (b ^ c))
                assert old == new
                truth.append([a, b, c, new])
    report = {'scope':'finite guest calibration; truth table proves bitwise majority identity only', 'majority_truth_table':truth, 'rows':[]}
    for direction in range(4):
        seed = bytes([direction]) + hashlib.sha256(b'merkle-joint-calibration').digest()[1:]
        row = {'seed_hex':seed.hex(), 'expected':expected(seed)}
        for arm, path in [('control',HERE/'production-binding/candidate.elf'), ('candidate',HERE/'cached/candidate.elf'), ('corrupt',HERE/'corrupt/candidate.elf')]:
            row[arm] = execute(path, seed)
        assert row['control']['output'] == row['candidate']['output'] == row['expected']
        assert row['corrupt']['output'] != row['expected']
        assert row['candidate']['retired'] < row['control']['retired']
        report['rows'].append(row)
    report['status'] = 'MERKLE_JOINT_CALIBRATION_PASS'
    (HERE/'calibration.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['status'])
