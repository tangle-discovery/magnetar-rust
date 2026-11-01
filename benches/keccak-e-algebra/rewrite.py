#!/usr/bin/env python3
"""Algebraic CSE in the incumbent's existing register schedule.

Values are exact per-bit Boolean ANF expressions with opaque nonlinear products.
XOR regions cancel; OR(a,b) = a xor b xor AND(a,b). Constants and complements
are normalized; shift/rotate of XOR expressions distributes. No register
scheduling or allocation is performed. A replacement is made only if the exact
value is already available in a physical register and saves an instruction.

This is a finite rewrite arm, not global circuit minimization or impossibility.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

MASK=(1<<64)-1


class Affine:
    def __init__(self):
        self.atoms={}
        self.ids=[]

    def atom(self,key):
        if key not in self.atoms:
            self.atoms[key]=len(self.ids)
            self.ids.append(key)
        return (frozenset((self.atoms[key],)),0)

    @staticmethod
    def const(n):return (frozenset(),n&MASK)

    @staticmethod
    def xor(a,b):return (a[0]^b[0],a[1]^b[1])

    def bitand(self,a,b):
        if a==b:return a
        if a==self.const(0) or b==self.const(0):return self.const(0)
        if a==self.const(MASK):return b
        if b==self.const(MASK):return a
        # Pull full complements out of the nonlinear atom. Exact over GF(2).
        na=a[1]==MASK;nb=b[1]==MASK
        aa=(a[0],0) if na else a;bb=(b[0],0) if nb else b
        if aa==bb:
            core=aa
        else:
            core=self.atom(('and',*sorted((aa,bb),key=lambda x:(tuple(sorted(x[0])),x[1]))))
        if na:core=self.xor(core,bb)
        if nb:core=self.xor(core,aa)
        if na and nb:core=self.xor(core,self.const(MASK))
        return core

    def bitor(self,a,b):
        return self.xor(self.xor(a,b),self.bitand(a,b))

    def shift(self,a,amount,left):
        if not amount:return a
        f=(lambda v:(v<<amount)&MASK) if left else (lambda v:v>>amount)
        terms=set()
        for i in a[0]:
            v=self.atom(('sll' if left else 'srl',i,amount))
            terms.symmetric_difference_update(v[0])
        return frozenset(terms),f(a[1])

    def rot(self,a,amount):
        amount%=64
        if not amount:return a
        terms=set()
        for i in a[0]:
            old=self.ids[i]
            if old[0]=='rot':
                i,n=old[1:];n=(n+amount)%64
            else:n=amount
            v=(frozenset((i,)),0) if n==0 else self.atom(('rot',i,n))
            terms.symmetric_difference_update(v[0])
        return frozenset(terms),((a[1]<<amount)|(a[1]>>(64-amount)))&MASK


def parse(source):
    prefix,rest=source.split('_start:\n',1)
    body,suffix=rest.split('"#);',1)
    lines=[ln.strip() for ln in body.splitlines() if ln.strip()]
    return prefix+'_start:\n',lines,'"#);'+suffix


def tokens(ln):return ln.replace(',',' ').split()


def dead_after(reg,lines,start):
    """Scratch writes may disappear only if no later instruction reads them."""
    for line in lines[start:]:
        p=tokens(line);op=p[0]
        if op=='ecall':reads={'x10','x11','x17'};writes={'x10'}
        elif op=='sd':reads={p[1],p[2].split('(')[1].split(')')[0]};writes=set()
        elif op=='ld':reads={p[2].split('(')[1].split(')')[0]};writes={p[1]}
        else:reads={v for v in p[2:] if re.fullmatch(r'x\d+',v)};writes={p[1]}
        if reg in reads:return False
        if reg in writes:return True
    return True


def transform(source):
    prefix,lines,suffix=parse(source)
    g=Affine();regs={f'x{i}':g.const(0) for i in range(32)}
    regs['x2']=g.const(0xfffff000);mem={};out=[];changes=[];i=0
    scopes=[];max_terms=0
    while i<len(lines):
        p=tokens(lines[i]);op=p[0];width=1
        if op=='srli' and i+2<len(lines):
            q=tokens(lines[i+1]);r=tokens(lines[i+2])
            if q[0]=='slli' and r[0]=='or' and p[2]==q[2] and int(p[3])+int(q[3])==64 \
                    and set(r[2:])=={p[1],q[1]} and p[1]!=p[2]:
                # Both shift sources must read the same old value (the first
                # destination may not clobber it). Baseline triples meet this.
                op='rot';p=['rot',r[1],q[2],q[3]];width=3
        dest=p[1] if len(p)>1 else None
        value=None
        if op=='li':value=g.const(int(p[2],0))
        elif op=='lui':
            imm=int(p[2],0)<<12
            value=g.const(imm if imm<(1<<31) else imm-(1<<32))
        elif op=='mv':value=regs[p[2]]
        elif op=='xor':value=g.xor(regs[p[2]],regs[p[3]])
        elif op=='xori':value=g.xor(regs[p[2]],g.const(int(p[3],0)))
        elif op=='or':value=g.bitor(regs[p[2]],regs[p[3]])
        elif op=='and':value=g.bitand(regs[p[2]],regs[p[3]])
        elif op=='slli':value=g.shift(regs[p[2]],int(p[3]),True)
        elif op=='srli':value=g.shift(regs[p[2]],int(p[3]),False)
        elif op=='rot':value=g.rot(regs[p[2]],int(p[3]))
        elif op in ('ld','sd'):
            m=re.fullmatch(r'(-?\d+)\((x\d+)\)',p[2]);assert m,p
            off,base=int(m[1]),m[2];assert not regs[base][0],p
            address=(regs[base][1]+off)&MASK
            if op=='sd':mem[address]=regs[p[1]]
            else:value=mem.get(address,g.const(0))
        elif op=='ecall':
            service=regs['x17'];assert not service[0]
            if service[1]==2:
                offset=regs['x10'];assert not offset[0]
                regs['x10']=g.atom(('seed',offset[1]))
            elif service[1] not in (3,93):raise ValueError(service)
            scopes.append(dict(line=i+1,service=service[1],atoms=len(g.ids)))
        else:raise ValueError(p)
        replacement=lines[i:i+width]
        if value is not None:
            max_terms=max(max_terms,len(value[0]))
            equivalent=sorted(k for k,v in regs.items() if v==value)
            scratch={tokens(ln)[1] for ln in lines[i:i+width-1]}-{dest} if width==3 else set()
            may_remove=all(dead_after(r,lines,i+width) for r in scratch)
            if dest in equivalent and may_remove:
                replacement=[]
            elif width>1 and equivalent and may_remove:
                replacement=[f'mv {dest}, {equivalent[0]}']
            # Account for internal scratch values even if their source-level
            # expressions are compressed into a rotate node.
            if width==3 and replacement==lines[i:i+width]:
                for ln in lines[i:i+2]:
                    z=tokens(ln)
                    regs[z[1]]=g.shift(regs[z[2]],int(z[3]),z[0]=='slli')
            regs[dest]=value
            regs['x0']=g.const(0)
        if replacement!=lines[i:i+width]:
            changes.append(dict(line=i+1,before=lines[i:i+width],after=replacement,kind=op))
        out.extend(replacement);i+=width
    return prefix+'\n'.join(out)+'\n'+suffix,dict(
        scope='straight-line affine normalization/CSE within existing register homes; no reassociation search',
        changes=changes,input_lines=len(lines),output_lines=len(out),max_affine_terms=max_terms,
        atoms=len(g.ids),ecalls=scopes)


def calibration_check():
    calibration='_start:\nli x17, 2\nli x10, 0\necall\nsrli x2, x10, 63\nslli x3, x10, 1\nor x3, x3, x2\nsrli x4, x10, 63\nslli x5, x10, 1\nor x5, x5, x4\nli x17, 93\nli x10, 0\necall\n"#);'
    _,cal=transform(calibration)
    assert any(c['kind']=='rot' and c['after']==['mv x5, x3'] for c in cal['changes'])
    return 2


def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--report',type=Path,required=True)
    a=p.parse_args();source=a.source.read_text();candidate,report=transform(source)
    calibration_check()
    report['calibration_rotate_saved']=2
    a.out.write_text(candidate)
    report.update(source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  candidate_sha256=hashlib.sha256(candidate.encode()).hexdigest())
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(f'AFFINE_CSE_PASS input_lines={report["input_lines"]} output_lines={report["output_lines"]} '
          f'changes={len(report["changes"])} max_terms={report["max_affine_terms"]}')


if __name__=='__main__':main()
