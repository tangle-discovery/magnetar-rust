#!/usr/bin/env python3
"""Observe final ELFs with the inherited, independently written RV64I model.

This observer adds an instruction/RAM census without changing model semantics.
The native normalize reference and proof header remain separate comparisons.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"artifacts/reference-rv64i/frozen"))
model_path = ROOT/"artifacts/reference-rv64i/corrected/rvref.py"
spec = importlib.util.spec_from_file_location("rvref_corrected", model_path)
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

class Census(model.VM):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.opcodes = Counter()
        self.lengths = Counter()
        self.reads, self.writes = Counter(), Counter()
        self.x11_changes = 0
    def step(self):
        word = self.fetch(self.pc)
        self.opcodes[word & 127] += 1
        if word == 0x73 and self.x[17] == 3:
            self.lengths[self.x[11]] += 1
        previous = self.x[11]
        super().step()
        self.x11_changes += self.x[11] != previous
    def load(self, addr, n):
        self.reads[addr] += 1
        return super().load(addr, n)
    def store(self, addr, n, value):
        self.writes[addr] += 1
        return super().store(addr, n, value)

def main():
    import hashlib
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cohort", type=Path)
    args = ap.parse_args()
    cohort = args.cohort.resolve()
    rows = json.loads((cohort/"rows.json").read_text())
    report = {"model_path":str(model_path), "model_sha256":hashlib.sha256(model_path.read_bytes()).hexdigest(), "rows":[]}
    for row in rows:
        argv = row["prove"]["argv"]
        path = Path(argv[argv.index("--program")+1])
        elf = path.read_bytes()
        assert hashlib.sha256(elf).hexdigest() == row["guest_sha256"]
        assert elf[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H",elf,18)[0] == 243
        entry, phoff = struct.unpack_from("<QQ", elf, 24)
        size, count = struct.unpack_from("<HH", elf, 54)
        segs=[]
        for i in range(count):
            kind, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ",elf,phoff+i*size)
            if kind == 1:
                segs.append((vaddr,flags,elf[offset:offset+filesz],memsz))
        vm = Census(segs,entry,max_cycles=row["requested"])
        output = vm.run((cohort/f"e{row['exponent']}"/"seed.bin").read_bytes())
        public = json.loads((cohort/f"e{row['exponent']}"/"public.json").read_text())
        assert vm.cycles == row["retired"] and output.hex() == public["output"]
        addresses = set(vm.reads)|set(vm.writes)
        report["rows"].append(dict(exponent=row["exponent"],retired=vm.cycles,
            output_hex=output.hex(),loads=sum(vm.reads.values()),stores=sum(vm.writes.values()),
            branches=vm.opcodes[0x63],ecall3_lengths=dict(vm.lengths),x11_changes=vm.x11_changes,
            distinct_ram_addresses=len(addresses),ram_min=min(addresses) if addresses else None,
            ram_max=max(addresses) if addresses else None,opcodes=dict(vm.opcodes)))
    (cohort/"instruction-census.json").write_text(json.dumps(report,indent=2)+"\n")
    print("FINAL_ELF_CENSUS_PASS "+str(len(rows)))
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
