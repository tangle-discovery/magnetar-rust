#!/usr/bin/env python3
"""Run current real guests against QEMU and the independent byte model.

Uses unchanged commission ABI; retains input, ELF, raw RSP hash and output.
Native proof checks keep the4096 retired-instruction limit. A workload over
that limit remains a named open gate, not a raised bound or a passing proof.
"""
import argparse, hashlib, json, os, struct, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
REF=ROOT/'artifacts/reference-rv64i'
sys.path.insert(0,str(REF/'frozen'));sys.path.insert(0,str(REF))
from rvasm import asm,write_elf
from qemu_abi import execute,elf
sys.path.insert(0,str(REF/'corrected'))
from rvref import VM,Fault

def run(argv,log,cwd):
    t=time.monotonic();r=subprocess.run([str(x) for x in argv],cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    log.write_bytes(r.stdout)
    return {'argv':[str(x) for x in argv],'exit':r.returncode,'seconds':time.monotonic()-t,'log':log.name,'log_sha256':hashlib.sha256(r.stdout).hexdigest()}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);ap.add_argument('--qemu',action='store_true');ap.add_argument('--native',action='store_true');args=ap.parse_args()
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    seed=bytes.fromhex('0123456789abcdef'*8);(out/'seed.bin').write_bytes(seed)
    # Three independent inputs include both extremes and a deterministic
    # mixed value; no expected output comes from the delivered prover.
    seeds=[bytes(32),bytes([255])*32,seed]
    seeds=[x[:32] for x in seeds];(out/'seed.bin').write_bytes(seeds[2])
    bins=ROOT/'target/release';receipt={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'scope':'native/QEMU/model output regressions, not a soundness certificate','rows':[],'faults':[],'requested_cycles':4096,'binary_sha256':{n:hashlib.sha256((bins/n).read_bytes()).hexdigest() for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']}}
    def save(): (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    guests={n:ROOT/p for n,p in json.loads((ROOT/'magnetar.json').read_text())['guests'].items()}
    # A valid high instruction segment exercises the non-wrapping X-range
    # predicate. Data lives at a separate low address; no custom service.
    code=[asm('beq','zero','zero',8),asm('ebreak'),asm('addi','a0','zero',71),asm('addi','a7','zero',3),asm('addi','a1','zero',8),asm('ecall'),asm('addi','a0','zero',0),asm('addi','a7','zero',93),asm('ecall')]
    high=out/'high-code.elf';write_elf(high,[{'vaddr':0xffff_ff00,'flags':5,'data':b''.join(struct.pack('<I',w) for w in code),'memsz':256}],0xffff_ff00);guests['high-code']=high
    for name,path in guests.items():
        raw,entry,segs=elf(path)
        for i,seed in enumerate(seeds):
            vm=VM(segs,entry);want=vm.run(seed)
            row={'guest':name,'seed':seed.hex(),'elf_sha256':hashlib.sha256(raw).hexdigest(),'model_cycles':vm.cycles,'model_output':want.hex()}
            if args.qemu:
                qlog=out/f'{name}.{i}.qemu.jsonl';got,n=execute(path,seed,qlog)
                row.update(qemu_match=got==want,qemu_output=got.hex(),qemu_ecalls=n,qemu_log_sha256=hashlib.sha256(qlog.read_bytes()).hexdigest());assert got==want,(name,i)
            # Native interpreter check for every reference row. It is a
            # reference engine only; it does not implement verification.
            c=run([bins/'rvrun',path,seed.hex(),'--cycles',max(4096,vm.cycles+1)],out/f'{name}.{i}.rvrun.log',out)
            row['native_model']=c
            assert c['exit']==0 and bytes.fromhex((out/c['log']).read_text().splitlines()[0])==want,(name,i,c)
            if args.native and i==2:
                seedfile=out/f'{name}.seed';seedfile.write_bytes(seed)
                cmds=[[bins/'magnetar-preprocess','--program',path,'--vk',out/f'{name}.vk'],[bins/'magnetar-prove','--program',path,'--input',seedfile,'--cycles',4096,'--proof',out/f'{name}.proof','--public',out/f'{name}.json']]
                row['proof_commands']=[run(c,out/f'{name}.proof{j}.log',out) for j,c in enumerate(cmds)]
                if vm.cycles>4096:
                    assert row['proof_commands'][1]['exit']!=0,(name,'budget widened')
                    row['proof_gate']='OPEN: real workload exceeds4096 retired instructions'
                else:
                    assert all(c['exit']==0 for c in row['proof_commands']),(name,row['proof_commands'])
                    pub=json.loads((out/f'{name}.json').read_text());assert pub['output']==want.hex()
                    verify=run([bins/'magnetar-verify','--vk',out/f'{name}.vk','--cycles',4096,'--proof',out/f'{name}.proof','--public',out/f'{name}.json'],out/f'{name}.verify.log',out)
                    row.update(verify=verify,proof_gate='PASS',proof_bytes=(out/f'{name}.proof').stat().st_size,vk_bytes=(out/f'{name}.vk').stat().st_size);assert verify['exit']==0,name
            receipt['rows'].append(row);save();print(json.dumps({k:row[k] for k in ['guest','model_cycles','qemu_match','proof_gate'] if k in row}),flush=True)
    for name,op in [('load',asm('ld','a0',0,'t0')),('store',asm('sd','zero',0,'t0'))]:
        words=[asm('addi','t0','zero',1),asm('slli','t0','t0',32),op,asm('addi','a0','zero',0),asm('addi','a7','zero',93),asm('ecall')]
        guest=out/f'outside32-{name}.elf';write_elf(guest,[{'vaddr':0x10000,'flags':5,'data':b''.join(struct.pack('<I',w) for w in words)}],0x10000)
        _,entry,segs=elf(guest)
        try: VM(segs,entry).run(bytes(32))
        except Fault as e: fault=str(e)
        else: raise AssertionError('independent model must fault outside32')
        native=run([bins/'rvrun',guest,'00'*32,'--cycles',4096],out/f'outside32-{name}.native.log',out)
        proof=run([bins/'magnetar-prove','--program',guest,'--input',out/'seed.bin','--cycles',4096,'--proof',out/f'outside32-{name}.proof','--public',out/f'outside32-{name}.json'],out/f'outside32-{name}.prover.log',out)
        assert native['exit']!=0 and proof['exit']!=0,(name,native,proof)
        receipt['faults'].append({'case':name,'model_fault':fault,'native':native,'prover':proof});save()
    print('RAM_REFERENCE_PASS',flush=True)
    print('REAL_GUEST_PROOF_GATES '+str(sum(r.get('proof_gate')=='PASS' for r in receipt['rows']))+' PASS; '+str(sum(str(r.get('proof_gate','')).startswith('OPEN') for r in receipt['rows']))+' OPEN',flush=True)
if __name__=='__main__':main()
