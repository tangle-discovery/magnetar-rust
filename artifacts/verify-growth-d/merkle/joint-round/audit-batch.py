#!/usr/bin/env python3
"""Validate all 96 direct output bytes and reject a corrupted batch length."""
from pathlib import Path
from collections import Counter
import hashlib
import argparse
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'representation'))
from measure import VM, expected, command, ROOT
from qemu_abi import elf

def audit(seed, path, raw, corrupt):
    symbol = next(line.split() for line in subprocess.check_output(['nm','-n','-S','--defined-only',str(raw)],text=True).splitlines() if line.endswith(' merkle_seed_registers'))
    start, size = int(symbol[0],16), int(symbol[1],16)
    _, entry, segs = elf(path)
    vm = VM(segs, entry, max_cycles=32768)
    vm.input = seed
    output = None
    stores = Counter()
    reads = 0
    while not vm.halted:
        if vm.pc == start:
            assert output is None, 'batch called more than once'
            output = vm.x[10]
        if start <= vm.pc < start + size:
            word = vm.fetch(vm.pc)
            op, rs1, f = word & 127, (word >> 15) & 31, (word >> 12) & 7
            if op in (3,0x23):
                imm = word >> 20 if op == 3 else ((word >> 25) << 5) | ((word >> 7) & 31)
                if imm & 0x800: imm -= 4096
                addr = (vm.x[rs1] + imm) & ((1 << 64)-1)
                if output <= addr < output+96:
                    if op == 3:
                        reads += 1
                        assert all(stores[i] for i in range(addr-output,addr-output+(1 << (f&3))))
                    else:
                        assert f == 2 and (addr-output) % 4 == 0
                        for i in range(4): stores[addr-output+i] += 1
        vm.step()
    assert vm.out.hex() == expected(seed)
    assert len(stores) == 96 and all(stores[i] == 1 for i in range(96))
    native = command([ROOT/'target/release/rvrun', path, seed.hex(), '--cycles', '32768'])
    bad = command([ROOT/'target/release/rvrun', corrupt, seed.hex(), '--cycles', '32768'])
    assert native['exit'] == bad['exit'] == 0
    assert native['stdout'].strip() == expected(seed) != bad['stdout'].strip()
    return {'seed_hex':seed.hex(),'retired':vm.cycles,'written_bytes':len(stores),'writes_per_byte':1,'read_before_write':False,'output_reads_inside_batch':reads,'native':native,'corrupted_length_rejected':True,'corrupt':bad}

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--elf', type=Path, default=HERE/'batch-inline/candidate.elf')
    ap.add_argument('--raw', type=Path, default=HERE/'batch-inline/candidate.raw.elf')
    ap.add_argument('--corrupt', type=Path, default=HERE/'corrupt-batch/candidate.elf')
    ap.add_argument('--out', type=Path, default=HERE/'batch-audit.json')
    args = ap.parse_args()
    seed = hashlib.sha256(b'merkle-joint-batch-heldout').digest()
    report = {'status':'MERKLE_BATCH_AUDIT_PASS','scope':'four finite output/storage checks; separate control-taint audit handles input-dependent paths under its transfer rules','rows':[audit(bytes([(seed[0]&252)|d])+seed[1:], args.elf, args.raw, args.corrupt) for d in range(4)]}
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(report['status'])
