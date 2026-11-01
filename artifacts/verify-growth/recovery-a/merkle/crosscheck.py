#!/usr/bin/env python3
"""Unchanged prior referee interpreter/model cross-check of measured routes.

This is an in-lineage execution of independently authored instruments, not the
recovery lead's independent official QEMU/FIPS validation.
"""
from pathlib import Path
import hashlib
import json
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
REF=ROOT/'artifacts/reference-rv64i'
sys.path[:0]=[str(REF/'corrected'),str(REF/'frozen'),str(REF)]
from qemu_abi import elf
from rvref import VM
from models import MODELS

receipt=json.loads((HERE/'matrix-partial/receipt.json').read_text())
report=dict(instruments={},rows=[],scope='same worker running independently authored Python reference; official recovery-lead QEMU/FIPS pending')
for p in [Path(__file__),REF/'corrected/rvref.py',REF/'frozen/models.py',REF/'frozen/rvasm.py',REF/'qemu_abi.py']:
    report['instruments'][str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
for row in receipt['rows']:
    path=HERE/row['route']/'built.elf'
    _,entry,segs=elf(path)
    vm=VM(segs,entry,max_cycles=1<<20)
    seed=bytes.fromhex(row['seed_hex'])
    expected=MODELS['sha256-merkle-path'](seed)
    observed=vm.run(seed)
    assert observed==expected==bytes.fromhex(row['expected_root']),row
    assert vm.halted and vm.cycles==row['retired'],row
    report['rows'].append(dict(route=row['route'],seed_label=row['seed_label'],seed_hex=row['seed_hex'],
        elf_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),retired=vm.cycles,halted=vm.halted,
        output_hex=observed.hex(),mandatory_model_hex=expected.hex()))
report['pass']=True
(HERE/'crosscheck-receipt.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'MERKLE_REFERENCE_PASS cases={len(report["rows"])} count_and_output_mismatches=0')
