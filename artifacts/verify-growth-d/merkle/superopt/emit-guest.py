#!/usr/bin/env python3
"""Drop-in sigma proposer with liveness allocation and preserved T1 register.

This instrument does not score itself: compile/normalize the emitted full guest,
then use independent QEMU/native/hashlib and native proofs before promotion.
"""
import argparse,hashlib,json,re,sys
from pathlib import Path
import search
HERE=Path(__file__).resolve().parent;REP=HERE.parent/'representation'

def normalize(program,root):
    needed=set()
    def visit(v):
        if v<2 or v in needed:return
        needed.add(v);op,a,b,_=program[v-2];visit(a)
        if op==6:visit(b)
    visit(root);mapping={0:0,1:1};result=[]
    for i,(op,a,b,sh) in enumerate(program):
        if i+2 in needed:
            mapping[i+2]=len(result)+2
            result.append((op,mapping[a],mapping[b] if op==6 else 1,sh))
    return result,mapping[root]

def emit(program,root,out,src):
    program,root=normalize(program,root)
    if root<2:return [f'addi {out}, {src if root==0 else "x0"}, 0']
    last={}
    for i,(op,a,b,_) in enumerate(program):
        for node in [a]+([b] if op==6 else []):last[node]=i
    last[root]=len(program)
    pool=[out,'x3','x4'];assign={0:src,1:'x0'};live={};lines=[];peak=0
    for i,(op,a,b,sh) in enumerate(program):
        operands=[a]+([b] if op==6 else [])
        reusable=[assign[n] for n in operands if n>=2 and last[n]==i]
        available=[r for r in pool if r not in live or r in reusable]
        dest=out if i==len(program)-1 else next(iter(reusable or available),None)
        if dest not in available:raise ValueError(f'kernel needs spills beyond {pool}: instruction{i}, live={live}')
        ra=assign[a];rb=assign[b]
        lines.append(f'{search.OPS[op]} {dest}, {ra}, '+(rb if op==6 else str(sh)))
        for n in operands:
            if n>=2 and last[n]==i:live.pop(assign[n],None)
        assign[i+2]=dest;live[dest]=i+2;peak=max(peak,len(live))
    assert assign[root]==out and len(lines)==len(program)
    return lines

def parse(data):
    ans={}
    for name,rot in [('sigma0',(2,13,22)),('sigma1',(6,11,25))]:
        row=data[name];program=[(search.OPS.index(v['op']),v['a'],v['b'],v['shift']) for v in row['program']]
        root=row.get('output_node',len(program)+1)
        program,root=normalize(program,root)
        check=search.validate(program,rot,10000)
        assert check['verdict']=='ALL_U32_EQUIVALENT',check
        # Both actual output modes must fit; x1 holds T1 during Sigma0.
        for out in ['x1','x30']:emit(program,root,out,'x22')
        ans[rot]=(program,root)
    return ans

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--kernels',type=Path);ap.add_argument('--out-name',default='synth-calibration');a=ap.parse_args();assert re.fullmatch('[a-z0-9-]+',a.out_name)
    if a.kernels:data=json.loads(a.kernels.read_text())
    else:data={name:{'program':[{'op':search.OPS[o],'a':x,'b':b,'shift':sh} for o,x,b,sh in search.known(rot)],'output_node':8} for name,rot in [('sigma0',(2,13,22)),('sigma1',(6,11,25))]}
    kernels=parse(data)
    source=(REP/'generate-rotated.py').read_text()
    start=source.index('def sigma(');end=source.index("\nemit('.option push",start)
    replacement='''def sigma(out,src,shifts,small=False):
    if small:
        emit(f'srli {out}, {src}, {shifts[0]}\\nsrli x4, {src}, {shifts[1]}\\nxor {out}, {out}, x4')
        emit(f'srliw x4, {src}, {shifts[2]}\\nxor {out}, {out}, x4')
    else:
        program,root=KERNELS[tuple(shifts)]
        emit('\\n'.join(EMIT_KERNEL(program,root,out,src)))
'''
    source=source[:start]+replacement+source[end:]
    source=source.replace("OUT = HERE / 'rotated-dag'",f"OUT = HERE / '{a.out_name}'").replace('for t in range(8,64):','for t in range(9,64):')
    needle="    for i,r in enumerate(S): emit(f'lw {r}, {4*i}(a2)')"
    source=source.replace(needle,needle+"\n    emit(f'addw {S[0]}, {S[0]}, a3\\naddw {S[4]}, {S[4]}, a3')")
    prior_argv=sys.argv;sys.argv=[str(REP/'generate-synthesized.py')]
    try:
        exec(compile(source,str(REP/'generate-synthesized.py'),'exec'),{'__file__':str(REP/'generate-synthesized.py'),'__name__':'__main__','KERNELS':kernels,'EMIT_KERNEL':emit})
    finally:sys.argv=prior_argv
    p=REP/a.out_name/'words.rs';text=p.read_text();old='[a,b,c,d,e,f,g,z]\n}';assert text.count(old)==1
    new='''let shared_t = z.wrapping_add(sigma1(e)).wrapping_add(g ^ (e & (f ^ g))).wrapping_add(unsafe { core::ptr::read_volatile(K.as_ptr().add(8)) });
let shared_u = sigma0(a).wrapping_add((a & b) | (c & (a | b)));
[shared_t.wrapping_add(shared_u),a,b,c,d.wrapping_add(shared_t),e,f,g]
}'''
    p.write_text(text.replace(old,new))
    report={'scope':'compiled-guest kernel injection and three-register scratch allocation, no gain claim','kernels':data,'templates':{str(rot):emit(pr,rt,'OUT','SRC') for rot,(pr,rt) in kernels.items()},'base_generator_sha256':hashlib.sha256((REP/'generate-rotated.py').read_bytes()).hexdigest(),'emitter_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (HERE/(a.out_name+'-emitter.json')).write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
