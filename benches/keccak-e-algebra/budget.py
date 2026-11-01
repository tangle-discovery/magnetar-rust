#!/usr/bin/env python3
"""Exact retained-source pricing before circuit tuning; conditional target only.

The source/ELF pair is frozen at f321bc0. Text is straight-line RV64I with only
small immediates; the independent interpreter must confirm one retired per
instruction. Cut points use the25 nonlinear chi operations and final two XORs,
not a guessed uniform round cost. A generated circuit still needs allocation.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
from rewrite import parse,tokens

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i'))
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/frozen'))
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/corrected'))
from qemu_abi import elf
from rvref import VM


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    here=Path(__file__).resolve().parent;source=here/'peer4659.rs';program=here/'peer4659.elf'
    _,lines,_=parse(source.read_text());lines=[x for x in lines if x and not x.startswith('#')]
    lines=lines[:next(i for i,x in enumerate(lines) if x.startswith('.section'))]
    rotated=set()
    for i in range(len(lines)-2):
        aa,bb,cc=map(tokens,lines[i:i+3])
        if {aa[0],bb[0]}=={'srli','slli'} and cc[0]=='or':rotated.add(i+2)
    nonlinear=[i for i,x in enumerate(lines)if tokens(x)[0]in ('and','or')and i not in rotated]
    assert len(nonlinear)==600 and len(rotated)==695
    boundaries=[nonlinear[25*k+24]+3 for k in range(23)]
    for end in boundaries:assert all(tokens(x)[0]=='xor'for x in lines[end-2:end])
    input_end=[i for i,x in enumerate(lines)if x=='ecall'][3]+1
    sparse=boundaries[0]-input_end
    ordinary=[boundaries[i]-boundaries[i-1]for i in range(1,23)]
    final=len(lines)-boundaries[-1]
    image,entry,segs=elf(program);vm=VM(segs,entry,max_cycles=10000);vm.run(bytes(32))
    assert vm.cycles==len(lines)==4659
    # Exactly the observed decomposition, including iota and every ECALL.
    assert input_end==12 and sparse==155 and ordinary==[194]*7+[193]*2+[194]*13 and final==226
    fixed=vm.cycles-23*(137+55)
    assert fixed==243 and fixed+23*(137+55)==4659
    target=(4096-fixed)//23-55
    report=dict(source_commit='f321bc0c25c93a5aec7839475110450335dc1477',
                source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                elf_sha256=hashlib.sha256(image).hexdigest(),
                input_sha256=hashlib.sha256(bytes(32)).hexdigest(),retired=vm.cycles,
                host=platform.node(),cpu_model=next(x for x in Path('/proc/cpuinfo').read_text().splitlines()if x.startswith('model name')),
                cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                affinity=sorted(os.sched_getaffinity(0)),input_abi=input_end,sparse_round=sparse,
                ordinary_rounds=ordinary,final_round_and_output=final,rotation_count=len(rotated),nonlinear_count=600,
                ordinary_linear=137,ordinary_complemented_chi=55,
                fixed_cost_if_replace23linear_components=fixed,target_linear_max=target,
                total_at112=fixed+23*(112+55),total_at113=fixed+23*(113+55),
                model='retain input12+sparse155+iota42+finaliota2+outputhalt32=243; replace23linear maps only; preserve complemented chi55 and zero extra register/conversion cost',
                caveat='conditional engineering target, no general lower bound; extracted ordinary-lane circuit needs chi75 unless complement propagation checked; new DAG may require extra copies/spills',
                commands=['python3 benches/keccak-e-algebra/budget.py --out benches/keccak-e-algebra/budget.json'])
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'JOINT_BUDGET_PASS retired={vm.cycles} input={input_end} sparse={sparse} fixed={fixed} linear_target={target} at112={report["total_at112"]} at113={report["total_at113"]}')


if __name__=='__main__':main()
