#!/usr/bin/env python3
"""Emit a bench-only24round guest for the costed10gate-chi mask path.

Generic liveness allocation, explicit stack spills, raw3instruction rotations,
public RC pool and full200byte ABI. Output deliberately uses explicit stores
and loads; this is a source/accounting diagnostic, not production scheduling.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from algebra import DAG,MASK,RHO,RC,reference
from mask_dynamics import chi
from chi_windows import run


def build(path):
    g=DAG();a=[g.node('var',i)for i in range(4)]+[g.zero]*21
    for i in range(25):
        if path[0]['k']>>i&1:a[i]=g.neg(a[i])
    base=run()['extracted'];circuits={}
    for shift in range(5):
        mask=((20<<shift)|(20>>(5-shift)))&31 if shift else 20
        gates=[[(aa+shift)%5 if aa<5 else aa,(bb+shift)%5 if bb<5 else bb,k]for aa,bb,k in base['gates']]
        roots=[0]*5
        for i,r in enumerate(base['roots']):roots[(i+shift)%5]=r
        circuits[mask]=(gates,roots)
    boundaries=[]
    for rnd,r in enumerate(path):
        c=[]
        for x in range(5):
            t=g.zero
            for y in range(5):t=g.xor(t,a[x+5*y])
            c.append(t)
        d=[g.xor(c[(x-1)%5],g.rot(c[(x+1)%5],1))for x in range(5)];b=[0]*25
        for y in range(5):
            for x in range(5):b[y+5*((2*x+3*y)%5)]=g.rot(g.xor(a[x+5*y],d[x]),RHO[x+5*y])
        a=[]
        for y in range(5):
            values=b[5*y:5*y+5]+[g.ones,g.zero];gates,roots=circuits[r['p']>>(5*y)&31]
            for aa,bb,k in gates:
                values.append(g.xor(values[aa],values[bb])if k==0 else g.binary('and'if k==1 else'or',values[aa],values[bb]))
            a.extend(values[i]for i in roots)
        a[0]=g.xor(a[0],g.const(RC[rnd]));nextmask=path[rnd+1]['k']if rnd<23 else r['chi_p'];correction=r['chi_p']^nextmask
        a=[g.neg(v)if correction>>i&1 else v for i,v in enumerate(a)]
        boundaries.append((list(a),nextmask))
    a=[g.neg(v)if path[-1]['chi_p']>>i&1 else v for i,v in enumerate(a)]
    return g,a,boundaries


class Allocator:
    def __init__(self,g,roots):
        self.g=g;self.roots=roots;self.live=g.reachable(roots);self.uses=Counter(roots);self.reg={};self.slot={};self.free=list(range(1,32));self.free.remove(2);self.free_slots=[];self.slot_top=0;self.lines=[];self.stats=Counter();self.checkpoints=[]
        for i in self.live:
            op,*args=g.nodes[i]
            if op in ('xor','and','or'):self.uses.update(args)
            elif op=='rot':self.uses[args[0]]+=1
        self.next_uses={i:[]for i in self.live}
        for i in sorted(self.live):
            op,*args=g.nodes[i]
            for v in args if op in ('xor','and','or')else args[:1]if op=='rot'else[]:self.next_uses[v].append(i)
        for v in roots:self.next_uses[v].append(len(g.nodes)+1)
        self.pool={v:i for i,v in enumerate(sorted({g.nodes[i][1]for i in self.live if g.nodes[i][0]=='const'and g.nodes[i][1]not in (0,MASK)}))}
    def emit(self,line,kind):self.lines.append(line);self.stats[kind]+=1
    def allocate(self,pinned):
        if self.free:return self.free.pop(0)
        candidates=[v for v in self.reg if self.reg[v]not in pinned]
        assert candidates,'all registers pinned'
        victim=max(candidates,key=lambda v:self.next_uses[v][0]if self.next_uses[v]else 10**9)
        r=self.reg.pop(victim)
        if victim not in self.slot:
            slot=self.free_slots.pop()if self.free_slots else self.slot_top
            if slot==self.slot_top:self.slot_top+=1
            self.slot[victim]=slot;assert slot<250
            self.emit(f'sd x{r}, {-8*(slot+1)}(x2)','spill_store')
        return r
    def ensure(self,v,pinned):
        if self.g.nodes[v]==('const',0):return 0
        if v in self.reg:return self.reg[v]
        r=self.allocate(pinned)
        if v in self.slot:self.emit(f'ld x{r}, {-8*(self.slot[v]+1)}(x2)','spill_load')
        else:
            op,value=self.g.nodes[v];assert op=='const',(v,self.g.nodes[v])
            signed=value if value<1<<63 else value-(1<<64)
            if -2048<=signed<2048:self.emit(f'addi x{r}, x0, {signed}','constant')
            else:self.emit(f'ld x{r}, {1024+8*self.pool[value]}(x0)','constant')
        self.reg[v]=r;return r
    def consume(self,v,index):
        self.uses[v]-=1
        if self.next_uses[v]and self.next_uses[v][0]==index:self.next_uses[v].pop(0)
        if self.uses[v]==0:
            if v in self.reg:self.free.append(self.reg.pop(v))
            if v in self.slot:self.free_slots.append(self.slot.pop(v))
    def emit_graph(self):
        variables={node[1]:i for i,node in enumerate(self.g.nodes)if node[0]=='var'}
        # Four reads in the retained ABI order; all remaining registers unchanged.
        self.emit('li x17, 2','input_abi')
        for off,dest in [(8,3),(16,4),(24,5),(0,10)]:
            self.emit(f'li x10, {off}','input_abi');self.emit('ecall','input_abi')
            if dest!=10:self.emit(f'mv x{dest}, x10','input_abi')
            v=variables[off//8];self.reg[v]=dest;self.free.remove(dest)
        for i in sorted(self.live):
            op,*args=self.g.nodes[i]
            if op in ('var','const'):continue
            operands=args if op in ('xor','and','or')else args[:1]
            immediate=None
            if op=='xor':
                for v in operands:
                    if self.g.nodes[v][0]=='const':
                        value=self.g.nodes[v][1];signed=value if value<1<<63 else value-(1<<64)
                        if -2048<=signed<2048:immediate=(v,signed);break
            pin=set();rr={}
            for v in operands:
                if immediate and v==immediate[0]:continue
                rr[v]=self.ensure(v,pin);pin.add(rr[v])
            reusable=next((v for v in operands if v in rr and rr[v]and self.uses[v]==1),None)
            out=self.reg.pop(reusable)if reusable is not None else self.allocate(pin)
            if op=='rot':
                src=rr[operands[0]];scratch=self.allocate(pin|{out});r=args[1]
                if out==src:
                    self.emit(f'slli x{scratch}, x{src}, {r}','rotate');self.emit(f'srli x{out}, x{src}, {64-r}','rotate')
                else:
                    self.emit(f'slli x{out}, x{src}, {r}','rotate');self.emit(f'srli x{scratch}, x{src}, {64-r}','rotate')
                self.emit(f'or x{out}, x{out}, x{scratch}','rotate');self.free.append(scratch)
            elif immediate:
                v=next(v for v in operands if v!=immediate[0]);self.emit(f'xori x{out}, x{rr[v]}, {immediate[1]}','boolean')
            else:self.emit(f'{op} x{out}, x{rr[operands[0]]}, x{rr[operands[1]]}','boolean')
            self.reg[i]=out
            self.checkpoints.append((len(self.lines),i,out))
            for v in operands:self.consume(v,i)
        # Preserve all25results while the three ECALL argument registers change.
        for i,v in enumerate(self.roots):
            r=self.ensure(v,set());self.emit(f'sd x{r}, {-2048+8*i}(x2)','output_store')
        self.emit('li x17, 3','output_abi');self.emit('li x11, 8','output_abi')
        for i in range(25):self.emit(f'ld x10, {-2048+8*i}(x2)','output_abi');self.emit('ecall','output_abi')
        self.emit('li x17, 93','output_abi');self.emit('li x10, 0','output_abi');self.emit('ecall','output_abi')


def main():
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    path=json.loads(a.path.read_text())['path'];g,roots,boundaries=build(path)
    for seed in (bytes(32),bytes([255])*32,bytes(range(32))):
        words=[int.from_bytes(seed[i:i+8],'little')for i in range(0,32,8)]+[0]*21
        for rnd,(state,mask)in enumerate(boundaries):assert [v^(MASK if mask>>i&1 else 0)for i,v in enumerate(g.evaluate(state,words))]==reference(words,rnd+1)
        assert g.evaluate(roots,words)==reference(words)
    alloc=Allocator(g,roots);alloc.emit_graph()
    source='''//! Bench-only10gate-chi mask-path guest; all24rounds, all25lanes, plainRV64I.
#![no_std]
#![no_main]
use core::arch::global_asm;
global_asm!(r#"
.option norvc
.section .text._start,"ax",@progbits
.globl _start
_start:
'''+ '\n'.join(alloc.lines)+'\n.section .rodata.keccak_pool,"a",@progbits\n.balign 8\n'+ '\n'.join(f'.quad {v}'for v in alloc.pool)+'''\n"#);
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
'''
    a.out.write_text(source);a.report.write_text(json.dumps(dict(source_sha256=hashlib.sha256(source.encode()).hexdigest(),operations=dict(alloc.stats),source_instructions=len(alloc.lines),max_spill_slots=alloc.slot_top,dag=g.cost(roots),scope='generic bench allocation, explicit spills and output stores; no production replacement'),indent=2)+'\n')
    print(f'MASK_GUEST_EMITTED instructions={len(alloc.lines)} spills={alloc.stats["spill_store"]}/{alloc.stats["spill_load"]} slots={alloc.slot_top}')


if __name__=='__main__':main()
