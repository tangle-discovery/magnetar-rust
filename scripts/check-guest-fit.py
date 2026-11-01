#!/usr/bin/env python3
"""Check the delivered full-round RV64I guest, its costs and native budgets."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/'artifacts/verify-growth/guest-fit-j'
s = importlib.util.spec_from_file_location('cost_audit', ROOT/'scripts/audit-guest-costs.py')
audit = importlib.util.module_from_spec(s);s.loader.exec_module(audit)
from models import MODELS, ROT, RC, rol, MASK


def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()


def history(seed):
    a=list(struct.unpack('<4Q', seed))+[0]*21
    for rnd in range(24):
        yield a[:]
        c=[a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
        d=[c[(x-1)%5]^rol(c[(x+1)%5],1) for x in range(5)]
        b=[0]*25
        for x in range(5):
            for y in range(5):b[y+5*((2*x+3*y)%5)]=rol(a[x+5*y]^d[x],ROT[x][y])
        a=[b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]&MASK) for y in range(5) for x in range(5)]
        a[0]^=RC[rnd]


def round_pcs(src):
    pc=0x10000;out={}
    for line in src.read_text().splitlines():
        line=line.strip()
        if not line.startswith('"'):continue
        line=json.loads(line.rstrip(','))
        if line=='.section .rodata':break
        if line.startswith('.Lround'):out[pc]=int(line[7:-1])
        elif line.endswith(':') or line.startswith('.'):continue
        else:pc+=4
    assert len(out)==24
    return out


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--qemu',action='store_true');p.add_argument('--proofs',action='store_true');p.add_argument('--resume',action='store_true')
    args=p.parse_args();out=args.out.resolve();out.mkdir(parents=True,exist_ok=args.resume)
    elf=BASE/'variants/final/keccak-f1600.elf';src=BASE/'variants/final.rs'
    report=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        argv=sys.argv,platform=platform.platform(),cpu=next(l.split(':',1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
        cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
        compiler=subprocess.check_output(['rustc','-vV'],text=True),
        hashes={str(p.relative_to(ROOT)):sha(p) for p in [elf,src,Path(__file__),ROOT/'scripts/gen-keccak-rv64i.py',ROOT/'scripts/audit-guest-costs.py',ROOT/'crates/mprove/src/c3.rs',ROOT/'crates/mprove/src/protocol3.rs',ROOT/'crates/mvm/src/micro.rs',ROOT/'crates/mhash/src/transcript.rs']},
        development=[],qemu=[],native=[],commands=[])
    if args.resume:
        old=json.loads((out/'receipt.json').read_text())
        assert old['hashes'][str(elf.relative_to(ROOT))]==sha(elf)
        report['qemu']=old['qemu'];report['commands']=old['commands']
        report['prior_receipt_sha256']=sha(out/'receipt.json')
        if 'qemu_version' in old:
            report['qemu_version']=old['qemu_version'];report['qemu_sha256']=old['qemu_sha256']
    def save():(out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    def run(cmd,expected=0):
        n=len(report['commands']);r=subprocess.run([str(v) for v in cmd],cwd=out,text=True,capture_output=True)
        log=f'command-{n}.log';(out/log).write_text(r.stdout+r.stderr)
        report['commands'].append(dict(argv=[str(v) for v in cmd],exit=r.returncode,log=log,log_sha256=sha(out/log)))
        save();assert r.returncode==expected,(cmd,r.returncode,r.stderr[-500:])
        return r
    seeds=[bytes(32),bytes(range(32)),(BASE/'fresh.bin').read_bytes()]
    seeds.append(bytes.fromhex(json.loads((BASE/'development.json').read_text())[3]['seed_hex']))
    controls=seeds+[bytes([255])*32]+[hashlib.sha256(b'guest-fit-j-controls:'+bytes([i])).digest() for i in range(16)]
    controls += [bytes([1<<bit])+bytes(31) for bit in range(8)]
    controls += [bytes(31)+bytes([1<<bit]) for bit in range(8)]
    image,entry,segs=audit.elf(elf);pcs=round_pcs(src);schedule=json.loads(src.with_suffix('.schedule.json').read_text())
    for seed in controls:
        vm=audit.VM(segs,entry,max_cycles=1<<20);vm.input=seed;want=list(history(seed));checked=[];hist=Counter()
        while not vm.halted:
            if vm.pc in pcs:
                rnd=pcs[vm.pc];m=schedule[rnd]
                state=[vm.x[r]^(MASK if c else 0) for r,c in zip(m['registers'],m['complement'])]
                assert state==want[rnd],('round state',seed.hex(),rnd)
                checked.append(rnd)
            w=vm.fetch(vm.pc);hist[audit.instruction_class(w)]+=1;vm.step()
        assert checked==list(range(24)) and bytes(vm.out)==MODELS['keccak-f1600'](seed)
        report['development'].append(dict(seed_hex=seed.hex(),retired=vm.cycles,rounds_checked=len(checked),output_hex=bytes(vm.out).hex(),opcode_classes=dict(hist)))
    kat=json.loads((ROOT/'docs/sources/reference-vectors/fips.json').read_text())['keccak_f1600_zero']
    assert report['development'][0]['output_hex']==kat['output_hex']
    report['known_answer']=kat
    save();print('ROUND_OUTPUT_PASS',len(controls),'cases',flush=True)
    if args.qemu:
        report['qemu_version']=subprocess.check_output([str(audit.engine_path()),'--version'],env=audit.engine_env(),text=True).splitlines()[0]
        report['qemu_sha256']=sha(audit.engine_path())
        for i,seed in enumerate(seeds):
            if i < len(report['qemu']):
                row=report['qemu'][i]
                assert row['seed_hex']==seed.hex() and row['elf_sha256']==sha(elf)
                assert row['cycles']==report['development'][i]['retired']
                continue
            row=audit.run_case(elf,seed,out,'qemu-'+str(i));report['qemu'].append(row);save()
            assert row['cycles']==report['development'][i]['retired']
            print('QEMU_STEP_PASS',i,row['cycles'],flush=True)
    for i,seed in enumerate(seeds):
        case=out/str(i);case.mkdir(exist_ok=args.resume);inp=case/'input.bin';inp.write_bytes(seed)
        n=report['development'][i]['retired'];row=report['development'][i].copy();row['seed_sha256']=sha(inp)
        row['rows']=json.loads(run([BASE/'count-rows',elf,inp,n]).stdout)
        assert row['rows']['retired']==n and row['rows']['output_hex']==row['output_hex']
        for budget in [4096,n-1,n,n+1]:
            r=run([ROOT/'target/release/rvrun',elf,seed.hex(),'--cycles',budget],0 if budget>=n else 1)
            assert (r.stdout.strip()==row['output_hex']) if budget>=n else ('did not halt' in r.stderr and not r.stdout)
        if args.proofs:
            vk=case/'vk.bin';run([ROOT/'target/release/magnetar-preprocess','--program',elf,'--vk',vk]);assert vk.stat().st_size<4096
            for budget in [4096,n-1,n,n+1]:
                proof=case/f'proof-{budget}.bin';public=case/f'public-{budget}.json'
                if args.resume and budget>=n and proof.exists() and public.exists():
                    r=None
                else:
                    r=run([ROOT/'target/release/magnetar-prove','--program',elf,'--input',inp,'--cycles',budget,'--proof',proof,'--public',public],0 if budget>=n else 1)
                if budget<n:
                    assert 'did not halt within requested --cycles' in r.stderr
                    assert not proof.exists() and not public.exists()
                    continue
                run([ROOT/'target/release/magnetar-verify','--vk',vk,'--cycles',budget,'--proof',proof,'--public',public])
                assert json.loads(public.read_text())['output']==row['output_hex']
                raw=proof.read_bytes();assert struct.unpack_from('<IIII',raw,8)==(row['rows']['padded_rows'].bit_length()-1,n,4,budget)
                for wrong in [budget-1,budget+1,4096]:
                    run([ROOT/'target/release/magnetar-verify','--vk',vk,'--cycles',wrong,'--proof',proof,'--public',public],1)
                row.setdefault('proofs',[]).append(dict(requested=budget,proof_bytes=proof.stat().st_size,proof_sha256=sha(proof),vk_bytes=vk.stat().st_size,vk_sha256=sha(vk),public_sha256=sha(public)))
        report['native'].append(row);save();print('NATIVE_BOUNDARY_PASS',i,n,flush=True)
    report['assessment']='Checked partial guest cost reduction; requested4096 rejects; universal fit UNKNOWN; full-system soundness gates remain open.'
    save();print('FAITHFUL_GUEST_PARTIAL_PASS; 4096-cycle fit UNKNOWN',flush=True)


if __name__=='__main__':main()
