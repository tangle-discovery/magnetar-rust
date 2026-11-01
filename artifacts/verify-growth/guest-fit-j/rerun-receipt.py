#!/usr/bin/env python3
"""Run from the Knowledge store root; independently execute the preserved ELF.

The portable check recomputes ISA outputs/counts and checks QEMU trace receipts.
Native cryptographic re-verification uses the separately documented Git rerun.
"""
import base64
import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import zlib

P=Path('pages/magnetar-rust-sandbox/artifacts/verify-growth/guest-fit-j')
def page(name):
    s=(P/name).read_text();parts=s.split(chr(96)*3);assert len(parts)==3
    return parts[1].split('\n',1)[1].rstrip('\n')+'\n'
def main():
    receipt=json.loads(page('receipt.json.md'));packet=json.loads(page('packet.json.md'))
    assert hashlib.sha256(page('receipt.json.md').encode()).hexdigest()==packet['receipt_sha256']
    with tempfile.TemporaryDirectory(prefix='guest-fit-j-') as tmp:
        t=Path(tmp)
        for name in ['rvref.py','rvasm.py','qemu_abi.py','models.py']:(t/name).write_text(page('code/'+name+'.md'))
        sys.path.insert(0,tmp)
        from rvref import VM
        from qemu_abi import elf
        from models import MODELS
        binary=bytes.fromhex(packet['elf_hex']);path=t/'keccak-f1600.elf';path.write_bytes(binary)
        assert hashlib.sha256(binary).hexdigest()==receipt['hashes']['artifacts/verify-growth/guest-fit-j/variants/final/keccak-f1600.elf']
        _,entry,segs=elf(path)
        for row in receipt['development']:
            seed=bytes.fromhex(row['seed_hex']);vm=VM(segs,entry,max_cycles=100000);vm.input=seed
            while not vm.halted:vm.step()
            assert vm.cycles==row['retired'] and bytes(vm.out).hex()==row['output_hex']
            assert bytes(vm.out)==MODELS['keccak-f1600'](seed)
        for row in receipt['qemu']:
            data=zlib.decompress(base64.b64decode(packet['traces'][row['pc_cost_trace']]))
            assert hashlib.sha256(data).hexdigest()==row['pc_cost_trace_sha256']
            assert row['elf_sha256']==hashlib.sha256(binary).hexdigest()
            assert sum(p['count'] for p in json.loads(data))==row['cycles']==sum(row['opcode_classes'].values())
            assert row['ecall_events'][-1]['cycle']==row['cycles'] and row['ecall_events'][-1]['halt']
            assert row['outputs_match'] and not row['fits_4096']
        assert len(receipt['development'])==37 and len(receipt['qemu'])==4 and len(receipt['native'])==4
        for row in receipt['native']:
            n=row['retired'];assert n>4096
            assert row['rows']['retired']==n and row['rows']['virtual_rows']==n+1 and row['rows']['padded_rows']==8192
            assert [p['requested'] for p in row['proofs']]==[n,n+1]
            assert all(p['vk_bytes']==155 and p['proof_bytes']==1070152 for p in row['proofs'])
        print('GUEST_FIT_RECEIPT_PASS cases=37 qemu=4 native_proof_receipts=8; requested4096 rejects; fit UNKNOWN')
if __name__=='__main__':main()
