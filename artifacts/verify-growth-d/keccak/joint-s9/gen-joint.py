#!/usr/bin/env python3
"""Materialize scored boundary graphs as a complete strict-RV64I Rust guest.

Inherited round0 specializes only the mandatory21 zero lanes. Every later
boundary is scored code, allocated to31 registers. All24 rounds are checked
on runtime-word model inputs during generation; independent native/QEMU
output checks remain necessary. No production file is overwritten.
"""
import argparse, hashlib, importlib.util, json, pathlib, random, re, sys
D=pathlib.Path(__file__).resolve().parent
sp=importlib.util.spec_from_file_location('js',D/'joint-search.py')
js=importlib.util.module_from_spec(sp);sp.loader.exec_module(js)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--search',type=pathlib.Path,default=D/'search.json');ap.add_argument('--out',type=pathlib.Path,default=D/'candidate-main.rs');ap.add_argument('--arm',choices=['baseline','best'],default='best');ap.add_argument('--degraded',action='store_true');args=ap.parse_args()
    search=json.loads(args.search.read_text());base=(D.parent/'continuation/gen-final.py').read_text()
    # Load inherited definitions and the input prologue, then execute only
    # round0's specialized linear part. This replaces no reference model.
    prefix=base[:base.index('round0()\ncheck(0, state)')]
    prefix=prefix.replace('    chi(mask)\n    iota(0)\n','')
    ctx={'__file__':str(D/'inherited-generator-context.py')}
    exec(compile(prefix,'inherited-generator-context','exec'),ctx)
    ctx['round0']();ctx['ROT_SCR']=ctx['SCR']
    emit=ctx['emit'];sim=ctx['sim'];state=ctx['state'];counts=[]
    prefix_instructions=len(ctx['lines']);first_locations=[ctx['LOC'][i] for i in range(25)]
    original_apply=sim.apply
    def apply(instr):
        if instr.startswith('lui '):
            _,r,k=instr.replace(',',' ').split();sim.regs[r]=(int(k,0)<<12)&js.MASK;sim.ops+=1
        else:original_apply(instr)
    sim.apply=apply
    net,outs=js.rot.known_network();assert js.rot.cost(net,outs)==137
    template=search['best'] if args.arm=='best' else None
    for rnd in range(23):
        if template:
            g=js.Graph();g.nodes=[tuple(n) for n in template['nodes']];g.cache={n:i for i,n in enumerate(g.nodes)}
            for n,node in enumerate(g.nodes):
                if node[0]=='rc':g.nodes[n]=('rc',node[1],ctx['RC'][rnd])
            roots=template['roots'];schedule=template['schedule']
        else:
            g,roots=js.build(rc=ctx['RC'][rnd]);schedule=search['baseline']['schedule']
        if args.degraded and rnd==0:
            # Wrong inverse/factor control: alter one dependency, preserving
            # a well-formed executable, then require simulation to reject it.
            n=next(i for i,node in enumerate(g.nodes) if node[0]=='xor')
            g.nodes[n]=('xor',0,1)
        input_locations=[ctx['LOC'][i] for i in range(25)]
        arm=js.allocate(g,roots,schedule,input_locations)
        block_start=len(ctx['lines'])
        for instr in arm['code']:emit(instr)
        ctx['LOC']={i:r for i,r in enumerate(arm['outputs'])}
        state=ctx['ref_round'](state,rnd)
        # FIPS theta/rho/pi on the just completed real chi/iota state.
        c=[state[x]^state[x+5]^state[x+10]^state[x+15]^state[x+20] for x in range(5)]
        d=[c[(x+4)%5]^ctx['rot'](c[(x+1)%5],1) for x in range(5)]
        wanted=[None]*25
        for y in range(5):
            for x in range(5):wanted[y+5*((2*x+3*y)%5)]=ctx['rot'](state[x+5*y]^d[x],ctx['R'][x][y])
        got=[v^(js.MASK if i in js.BM else 0) for i,v in enumerate(ctx['lane_state']())]
        assert got==wanted,('boundary',rnd,[i for i in range(25) if got[i]!=wanted[i]])
        counts.append({**{k:arm[k] for k in ('instructions','base_ops','spill_stores','reloads','peak_registers')},'start':block_start,'end':len(ctx['lines']),'input_locations':input_locations,'output_locations':arm['outputs']})
    g,roots=js.build(rc=ctx['RC'][23],linear=False)
    final=js.score(g,roots,random.Random(23),5)
    final=js.allocate(g,roots,final['schedule'],[ctx['LOC'][i] for i in range(25)])
    final_start=len(ctx['lines']);final_inputs=[ctx['LOC'][i] for i in range(25)]
    for instr in final['code']:emit(instr)
    final_end=len(ctx['lines'])
    ctx['LOC']={i:r for i,r in enumerate(final['outputs'])}
    ctx['check'](23,state)
    available=sorted({f'x{i}' for i in range(1,32)}-set(ctx['LOC'].values()),key=lambda r:int(r[1:]))
    ctx['HOMES']=available[:5];ctx['SCR']=available[5]
    # Preserve the inherited complete epilogue, including all25 output ecalls.
    suffix=base[base.index('# ---- epilogue:'):base.index('# ---- emit Rust source')]
    suffix=suffix.replace("['x11','x17']","['x10','x11','x17']")
    ctx['state']=ctx['ref_round'](state,23)
    exec(compile(suffix,'inherited-complete-epilogue','exec'),ctx)
    body='\n'.join(ln.strip().strip(',').strip(chr(34)) for ln in ctx['lines'])
    source='''//! All24 Keccak-f1600 rounds, four runtime words, all200 output bytes.
//! Strict RV64I; no initialized data. Joint boundary graph experiment.
#![no_std]
#![no_main]
use core::arch::global_asm;
global_asm!(r#"
.option norvc
.section .text._start,"ax",@progbits
.globl _start
_start:
BODY
"#);
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
'''.replace('BODY',body)
    args.out.write_text(source)
    report={'source_sha256':hashlib.sha256(source.encode()).hexdigest(),'search_sha256':hashlib.sha256(args.search.read_bytes()).hexdigest(),'arm':args.arm,'boundaries':counts,'prefix_instructions':prefix_instructions,'first_locations':first_locations,'final':{'start':final_start,'end':final_end,'input_locations':final_inputs,'output_locations':final['outputs']},'emitted_steps':sim.ops,'scope':'generation model passed24rounds; not independent ISA/output validation; native assembler retirement authoritative'}
    args.out.with_suffix('.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'JOINT_GUEST_GENERATED arm={args.arm} steps={sim.ops} boundary0={counts[0]["instructions"]} source={args.out}')
if __name__=='__main__':main()
