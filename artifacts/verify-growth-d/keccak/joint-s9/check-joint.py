#!/usr/bin/env python3
"""Independent compositional Boolean certificate of actual assembly source.

Execute every bit of each scored instruction as algebraic normal form (ANF).
Compare to direct chi/iota/theta/rho formulae on all1600 arbitrary input bits
at each boundary. The prefix quantifies all256 seed bits, and the suffix
compares all200 output bytes. This proves source semantics, not ISA decoding,
soundness or a universal lower bound. QEMU/rebuild remain separate controls.
"""
import argparse,hashlib,json,pathlib,time,resource
D=pathlib.Path(__file__).resolve().parent;MASK=(1<<64)-1
COMP={1,2,8,12,17,20}
R=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
RC=[0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
def const(n):return [{0} if n>>i&1 else set() for i in range(64)]
ZERO=const(0);ONES=const(MASK)
def variable(n):return [{1<<(64*n+i)} for i in range(64)]
def xor(a,b):return [u^v for u,v in zip(a,b)]
def inv(a):return xor(a,ONES)
def band(a,b):
    out=[]
    for aa,bb in zip(a,b):
        c=set()
        for u in aa:
            for v in bb:
                t=u|v
                if t in c:c.remove(t)
                else:c.add(t)
        out.append(c)
    return out
def bor(a,b):return xor(xor(a,b),band(a,b))
def rol(a,k):return a[-k:]+a[:-k] if k else a
def number(a):
    assert all(t in (set(),{0}) for t in a),'nonconstant address/ABI value'
    return sum(bool(t)<<i for i,t in enumerate(a))
def linear(a):
    c=[]
    for x in range(5):
        v=ZERO
        for y in range(5):v=xor(v,a[x+5*y])
        c.append(v)
    out=[None]*25
    for x in range(5):
        d=xor(c[(x+4)%5],rol(c[(x+1)%5],1))
        for y in range(5):out[y+5*((2*x+3*y)%5)]=rol(xor(a[x+5*y],d),R[x][y])
    return out
par=[sum(i in COMP for i in range(x,25,5))%2 for x in range(5)]
BM={y+5*((2*x+3*y)%5) for x in range(5) for y in range(5) if (x+5*y in COMP)^bool(par[(x+4)%5])^bool(par[(x+1)%5])}
def chi_iota(encoded,rnd):
    a=[inv(v) if i in BM else v for i,v in enumerate(encoded)];out=[]
    for y in range(5):
        for x in range(5):out.append(xor(a[x+5*y],band(inv(a[(x+1)%5+5*y]),a[(x+2)%5+5*y])))
    out[0]=xor(out[0],const(RC[rnd]));return out
def parse(p):
    s=p.read_text();return [ln.strip() for ln in s[s.index('_start:')+7:s.index('"#);')].splitlines() if ln.strip()]
def execute(code,regs,mem,seed=None,allow_output=False):
    output=[];calls=[];written=set()
    for ins in code:
        p=ins.replace(',',' ').split();op=p[0]
        if op in ('xor','and','or'):regs[p[1]]={'xor':xor,'and':band,'or':bor}[op](regs[p[2]],regs[p[3]])
        elif op=='xori':regs[p[1]]=xor(regs[p[2]],const(int(p[3],0)&MASK))
        elif op=='li':regs[p[1]]=const(int(p[2],0)&MASK)
        elif op=='lui':regs[p[1]]=const((int(p[2],0)<<12)&MASK)
        elif op=='mv':regs[p[1]]=regs[p[2]]
        elif op=='slli':
            k=int(p[3]);regs[p[1]]=[set() for _ in range(k)]+regs[p[2]][:64-k] if k else regs[p[2]]
        elif op=='srli':
            k=int(p[3]);regs[p[1]]=regs[p[2]][k:]+[set() for _ in range(k)] if k else regs[p[2]]
        elif op in ('ld','sd'):
            off,base=p[2].split('(');addr=(number(regs[base[:-1]])+int(off,0))&MASK
            if op=='sd':mem[addr]=regs[p[1]];written.add(addr)
            else:
                if addr>=1104:assert addr in written,'spill reload without a store in this boundary'
                regs[p[1]]=mem.get(addr,ZERO)
        elif op=='ecall':
            service=number(regs['x17']);calls.append(service)
            if service==2:
                off=number(regs['x10']);assert seed is not None and off in (0,8,16,24);regs['x10']=seed[off//8]
            elif service==3:
                assert allow_output and number(regs['x11'])==8;output.append(regs['x10'])
            elif service==93:assert allow_output and number(regs['x10'])==0
            else:raise AssertionError(service)
        else:raise AssertionError(ins)
        assert regs['x0']==ZERO
    return output,calls
def check(source,meta):
    code=parse(source);seed=[variable(i) for i in range(4)];regs={f'x{i}':ZERO for i in range(32)};regs['x2']=const(0xfffff000);mem={}
    _,calls=execute(code[:meta['prefix_instructions']],regs,mem,seed)
    assert calls==[2]*4
    expected=linear(seed+[ZERO]*21)
    assert [regs[r] for r in meta['first_locations']]==[inv(v) if i in BM else v for i,v in enumerate(expected)],'prefix'
    public_mem=mem.copy();previous=meta['first_locations'];end=meta['prefix_instructions']
    for rnd,block in enumerate(meta['boundaries']):
        assert block['start']==end and block['input_locations']==previous
        a=[variable(i) for i in range(25)];regs={f'x{i}':ZERO for i in range(32)}
        for r,v in zip(previous,a):regs[r]=v
        execute(code[block['start']:block['end']],regs,public_mem.copy())
        expected=linear(chi_iota(a,rnd));expected=[inv(v) if i in BM else v for i,v in enumerate(expected)]
        assert [regs[r] for r in block['output_locations']]==expected,('boundary',rnd)
        previous=block['output_locations'];end=block['end']
    f=meta['final'];assert f['start']==end and f['input_locations']==previous
    a=[variable(i) for i in range(25)];regs={f'x{i}':ZERO for i in range(32)}
    for r,v in zip(previous,a):regs[r]=v
    execute(code[f['start']:f['end']],regs,public_mem.copy())
    expected=chi_iota(a,23)
    assert [regs[r] for r in f['output_locations']]==[inv(v) if i in COMP else v for i,v in enumerate(expected)],'last chi'
    output,calls=execute(code[f['end']:],regs,public_mem.copy(),allow_output=True)
    assert output==expected and calls==[3]*25+[93],'full200-byte output'
    return {'prefix_seed_bits':256,'boundary_arbitrary_state_bits':1600,'boundaries':23,'rounds':24,'output_bytes':200,'ecalls':30,'source_steps':len(code),'all_seed_source_equivalence':True}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--source',type=pathlib.Path,default=D/'candidate-main.rs');ap.add_argument('--out',type=pathlib.Path,default=D/'symbolic.json');args=ap.parse_args();start=time.monotonic()
    meta=json.loads(args.source.with_suffix('.json').read_text());result=check(args.source,meta)
    source=args.source.read_text();assert hashlib.sha256(source.encode()).hexdigest()==meta['source_sha256']
    # Two degraded delivered sources must be refused by the same checker.
    controls=[]
    for label,bad in [('wrong-dependency',source.replace('xor x1, x10, x3','xor x1, x10, x12',1)),('wrong-output',source.replace('li x11, 8\nli x17, 3','li x11, 7\nli x17, 3',1))]:
        assert bad!=source,label
        path=args.out.parent/(label+'.rs');path.write_text(bad)
        try:check(path,meta)
        except AssertionError:controls.append(label+' REJECT')
        else:raise AssertionError(label+' accepted')
    u=resource.getrusage(resource.RUSAGE_SELF);result.update(scope='Compositional exact Boolean ANF certificate on actual assembly source. Every arbitrary seed,23arbitrary1600-bit boundaries,last chi and200outputbytes; ISA decode/rebuild/QEMU remain separate; no lower-bound claim.',controls=controls,source_sha256=hashlib.sha256(source.encode()).hexdigest(),checker_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),wall_seconds=time.monotonic()-start,cpu_user_seconds=u.ru_utime,cpu_system_seconds=u.ru_stime,peak_rss_kib=u.ru_maxrss)
    args.out.write_text(json.dumps(result,indent=2)+'\n');print('KECCAK_JOINT_SYMBOLIC_PASS all_seeds=True rounds=24 output_bytes=200 degraded=2REJECT')
if __name__=='__main__':main()
