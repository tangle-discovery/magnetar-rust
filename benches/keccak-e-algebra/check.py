#!/usr/bin/env python3
"""Source/ELF identity and independent FIPS/native/Python/QEMU comparisons.

Run from repository root. No generated output ever replaces a production guest.
Native proof controls are optional --proof and always report strict4096 separately.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i'))
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/frozen'))
sys.path.insert(0,str(ROOT/'artifacts/reference-rv64i/corrected'))
from qemu_abi import elf, execute, engine_path, engine_env
from rvref import VM
from algebra import reference


def sha(b): return hashlib.sha256(b).hexdigest()


def run(cmd, env=None):
    p=subprocess.run(list(map(str,cmd)),cwd=ROOT,env=env,capture_output=True,text=True)
    return dict(command=list(map(str,cmd)),exit=p.returncode,stdout=p.stdout,stderr=p.stderr)


def seeds():
    result=[bytes(32),bytes([255])*32,bytes(range(32)),bytes([0x55,0xaa])*16]
    for lane in range(4):
        for value in (1,1<<31,1<<32,1<<63,(1<<64)-1):
            a=[0]*4; a[lane]=value
            result.append(struct.pack('<4Q',*a))
    for i in range(8):
        result.append(hashlib.sha256(b'keccak-algebra-e:2026-11-01:'+bytes([i])).digest())
    for i in range(8):
        result.append(hashlib.sha256(b'keccak-algebra-joint:s3:s5:2026-11-01:'+bytes([i])).digest())
    return list(dict.fromkeys(result))


def build(src,out,linker_script=None):
    raw=out.with_suffix('.raw.elf')
    cmd=['rustc','--edition','2021','-C','opt-level=3','-C',
         'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
         '-C','panic=abort','-C','code-model=small','--target','riscv64imac-unknown-none-elf',
         '-C','link-arg=-T'+str(linker_script or ROOT/'guests/link.ld'),'-C','link-arg=--build-id=none',src,'-o',raw]
    rows=[run(cmd)]
    assert rows[-1]['exit']==0,rows[-1]
    rows.append(run([ROOT/'target/release/normalize',raw,out]))
    assert rows[-1]['exit']==0,rows[-1]
    return rows


def proof_controls(program,seed,retired,out,other_program=None):
    inp=out/'proof-seed.bin';inp.write_bytes(seed)
    vk=out/'key.bin'; proof=out/'proof.bin';public=out/'public.json'
    pre=ROOT/'target/release/magnetar-preprocess'
    prove=ROOT/'target/release/magnetar-prove'
    verify=ROOT/'target/release/magnetar-verify'
    env=os.environ.copy();env.update(MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
    rows=[]
    def call(name,cmd,accept):
        r=run(cmd,env);r.update(name=name,expected_accept=accept)
        assert (r['exit']==0)==accept,r
        rows.append(r)
    call('preprocess',[pre,'--program',program,'--vk',vk],True)
    call('honest_prove',[prove,'--program',program,'--input',inp,'--cycles',retired,
                         '--proof',proof,'--public',public],True)
    base=[verify,'--vk',vk,'--cycles',retired,'--proof',proof,'--public',public]
    call('honest_verify',base,True)
    changed=bytearray(proof.read_bytes());changed[len(changed)//2]^=1
    corrupt=out/'modified-proof.bin';corrupt.write_bytes(changed)
    call('modified_proof',[verify,'--vk',vk,'--cycles',retired,'--proof',corrupt,'--public',public],False)
    d=json.loads(public.read_text());h=bytearray.fromhex(d['output']);h[-1]^=1;d['output']=h.hex()
    wrong=out/'modified-output.json';wrong.write_text(json.dumps(d))
    call('modified_output',[verify,'--vk',vk,'--cycles',retired,'--proof',proof,'--public',wrong],False)
    other=out/'other-key.bin'
    call('other_preprocess',[pre,'--program',other_program or ROOT/'guests/fibonacci.elf','--vk',other],True)
    call('cross_key',[verify,'--vk',other,'--cycles',retired,'--proof',proof,'--public',public],False)
    call('changed_request',[verify,'--vk',vk,'--cycles',retired+1,'--proof',proof,'--public',public],False)
    budget_rows=[]
    for n in sorted(set((retired-1,4096))):
        fp=out/f'budget-{n}.proof';fj=out/f'budget-{n}.json'
        fits=n>=retired
        call('strict_'+str(n),[prove,'--program',program,'--input',inp,'--cycles',n,
                              '--proof',fp,'--public',fj],fits)
        if fits:
            assert fp.exists() and fj.exists()
            call('strict_verify_'+str(n),[verify,'--vk',vk,'--cycles',n,'--proof',fp,'--public',fj],True)
        else:assert not fp.exists() and not fj.exists()
        budget_rows.append(dict(request=n,retired=retired,expected_accept=fits))
    return dict(rows=rows,key_bytes=vk.stat().st_size,proof_bytes=proof.stat().st_size,
                proof_sha256=sha(proof.read_bytes()),public_sha256=sha(public.read_bytes()),
                strict_budgets=budget_rows)


def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--expected-elf',type=Path)
    p.add_argument('--qemu',action='store_true');p.add_argument('--proof',action='store_true')
    p.add_argument('--linker-script',type=Path)
    args=p.parse_args();out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    src=args.source.resolve();program=out/'candidate.elf';commands=build(src,program,args.linker_script)
    # Build under a second path as a source-reproducibility control.
    commands+=build(src,out/'candidate-rebuild.elf',args.linker_script)
    assert program.read_bytes()==(out/'candidate-rebuild.elf').read_bytes()
    if args.expected_elf: assert program.read_bytes()==args.expected_elf.read_bytes()
    image,entry,segs=elf(program)
    vector=json.loads((ROOT/'docs/sources/reference-vectors/fips.json').read_text())['keccak_f1600_zero']
    assert b''.join(v.to_bytes(8,'little') for v in reference([0]*25)).hex()==vector['output_hex']
    # Calibrate the output ruler against an altered first-round iota bit. The
    # delivered code gets only the seed, and the checker computes the verdict.
    bad_source=out/'canary.rs'
    good_text=src.read_text()
    bad_text=re.sub(r'(?m)^xori (x[0-9]+), (x[0-9]+), 1$',r'xori \1, \2, 0',good_text,count=1)
    assert bad_text!=good_text, 'canary mutation did not apply'
    bad_source.write_text(bad_text)
    canary_commands=build(bad_source,out/'canary.elf',args.linker_script)
    canary_native=run([ROOT/'target/release/rvrun',out/'canary.elf',bytes(32).hex(),'--cycles','20000'])
    assert canary_native['exit']==0 and canary_native['stdout'].strip()!=vector['output_hex']
    qver=run([engine_path(),'--version'],engine_env()) if args.qemu else None
    rows=[]
    for i,seed in enumerate(seeds()):
        expected=b''.join(v.to_bytes(8,'little') for v in reference(list(struct.unpack('<4Q',seed))+[0]*21))
        vm=VM(segs,entry,max_cycles=20000);py=vm.run(seed)
        native=run([ROOT/'target/release/rvrun',program,seed.hex(),'--cycles','20000'])
        assert native['exit']==0,native
        count=int(re.search(r'cycles: (\d+)',native['stderr']).group(1))
        q,ecalls=execute(program,seed,out/f'qemu-{i}.jsonl') if args.qemu else (None,None)
        assert expected==py==bytes.fromhex(native['stdout'].strip())
        assert count==vm.cycles
        if args.qemu: assert expected==q
        rows.append(dict(seed_hex=seed.hex(),input_sha256=sha(seed),retired=count,
                         output_sha256=sha(expected),output_hex=expected.hex(),
                         native=native,python_cycles=vm.cycles,qemu_hex=q.hex() if q else None,
                         qemu_ecalls=ecalls,passed=True))
    counts=sorted(set(r['retired'] for r in rows));assert len(counts)==1
    receipt=dict(commit=run(['git','rev-parse','HEAD'])['stdout'].strip(),source=str(src.relative_to(ROOT)),
                 source_sha256=sha(src.read_bytes()),elf_sha256=sha(image),
                 compiler=run(['rustc','-Vv']),host=platform.node(),
                 cpu_model=next(ln for ln in Path('/proc/cpuinfo').read_text().splitlines() if ln.startswith('model name')),
                 affinity=sorted(os.sched_getaffinity(0)),cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                 memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                 commands=commands,qemu_version=qver,rows=rows,retired=counts[0],
                 canary=dict(mutation='first-round iota low bit flipped',rejected_by_output_comparison=True,
                             commands=canary_commands,native=canary_native),
                 strict4096fit=counts[0]<=4096,source_rebuild_identity=True)
    if args.proof:receipt['proof_controls']=proof_controls(program,seeds()[-1],counts[0],out)
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f'ALGEBRA_GUEST_PASS cases={len(rows)} retired={counts} strict4096fit={receipt["strict4096fit"]} '
          f'source_rebuild_identity=True qemu={args.qemu} proof={args.proof}',flush=True)


if __name__=='__main__':main()
