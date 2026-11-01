#!/usr/bin/env python3
"""Generate a whole-program base RV64I Keccak guest. No extension opcodes.

Pi is a compile-time register permutation; all 25 lanes stay in registers.
The six spare registers hold column parities and one theta temporary. A sign
branch supplies the rotate-by-one carry without a seventh temporary. Chi uses
three spare registers and optional fixed lane complementation. Constant input
zeros may simplify round zero, but no seed value or final output is known here.
"""
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'artifacts/verify-growth/guest-fit-j/variants/baseline.rs'
RC = [int(v, 16) for v in re.findall(r'0x[0-9a-f]+', SOURCE.read_text().split('const RC:')[1].split('];')[0])]
R = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
assert len(RC) == 24


def generate(complement, specialize=False, mask_value=None, immediate_iota=False):
    lanes = [1,3,4,5] + [x for x in range(1,26) if x not in (1,3,4,5)]
    temps = list(range(26,32))
    lines, marks = [], []
    if mask_value is None:
        mask_value = sum(1 << i for i in {1,2,8,12,17,20}) if complement else 0
    assert 0 <= mask_value < 1 << 25
    mask = [mask_value >> i & 1 for i in range(25)]
    fixed = mask[:]
    def op(s): lines.append(s)
    def label(s): lines.append(s + ':')
    def xor(d,a,b): op(f'xor x{d}, x{a}, x{b}')
    def rot(d,s,n,t):
        if not n:
            if d != s: op(f'addi x{d}, x{s}, 0')
        else:
            op(f'slli x{t}, x{s}, {n}')
            op(f'srli x{d}, x{s}, {64-n}')
            op(f'or x{d}, x{d}, x{t}')
    op('addi x17, x0, 2')
    for k in range(4):
        op(f'addi x10, x0, {8*k}')
        op('ecall')
        op(f'addi x{lanes[k]}, x10, 0')
    # All registers begin zero except sp. a0 and a7 were touched by input IO.
    for r in (2,10,17): op(f'addi x{r}, x0, 0')
    for i,m in enumerate(mask):
        if m: op(f'xori x{lanes[i]}, x{lanes[i]}, -1')
    for rnd,rc in enumerate(RC):
        marks.append(dict(round=rnd, line=len(lines), registers=lanes[:], complement=mask[:]))
        label(f'.Lround{rnd}')
        c,t = temps[:5],temps[5]
        cm = [sum(mask[x::5]) % 2 for x in range(5)]
        for x in range(5):
            if specialize and rnd == 0:
                if x == 4: op(f'addi x{c[x]}, x0, {-cm[x]}')
                elif cm[x] != mask[x]: op(f'xori x{c[x]}, x{lanes[x]}, -1')
                else: op(f'addi x{c[x]}, x{lanes[x]}, 0')
            else:
                xor(c[x],lanes[x],lanes[x+5])
                for y in range(2,5): xor(c[x],c[x],lanes[x+5*y])
        for x in range(5):
            nxt,prv = c[(x+1)%5],c[(x+4)%5]
            if specialize and rnd == 0 and x == 3:
                # C4 is a public all-zero or all-one complement constant.
                op(f'xori x{t}, x{prv}, -1' if cm[4] else f'addi x{t}, x{prv}, 0')
            else:
                op(f'slli x{t}, x{nxt}, 1')
                op(f'bge x{nxt}, x0, .Lcarry{rnd}_{x}')
                op(f'ori x{t}, x{t}, 1')
                label(f'.Lcarry{rnd}_{x}')
                if specialize and rnd == 0 and x == 0:
                    if cm[4]: op(f'xori x{t}, x{t}, -1')
                else: xor(t,t,prv)
            for y in range(5): xor(lanes[x+5*y],lanes[x+5*y],t)
        mask = [mask[x+5*y]^cm[(x+4)%5]^cm[(x+1)%5] for y in range(5) for x in range(5)]
        dest,dmask = [0]*25,[0]*25
        for y in range(5):
            for x in range(5):
                i=x+5*y;j=y+5*((2*x+3*y)%5)
                rot(lanes[i],lanes[i],R[i],temps[0])
                dest[j],dmask[j]=lanes[i],mask[i]
        lanes,mask=dest,dmask
        # Emit a 2-input truth table using AND/OR and at most one NOT.
        def term(d,j,k,outflip):
            want = [((1^((v>>1&1)^mask[j])) & ((v&1)^mask[k])) ^ outflip for v in range(4)]
            choices=[]
            for logic in ('and','or'):
                for nj in (0,1):
                    for nk in (0,1):
                        for no in (0,1):
                            got=[(((v>>1&1)^nj)&((v&1)^nk) if logic=='and' else ((v>>1&1)^nj)|((v&1)^nk))^no for v in range(4)]
                            if got==want: choices.append((nj+nk+no,logic,nj,nk,no))
            cost,logic,nj,nk,no=min(choices)
            assert cost <= 1
            a,b=lanes[j],lanes[k]
            if nj: op(f'xori x{d}, x{a}, -1');a=d
            if nk: op(f'xori x{d}, x{b}, -1');b=d
            op(f'{logic} x{d}, x{a}, x{b}')
            if no: op(f'xori x{d}, x{d}, -1')
        for y in range(5):
            b=lanes[5*y:5*y+5];a,btmp,ctmp=temps[:3]
            def tr(d,x):
                i=5*y+x;j=5*y+(x+1)%5;k=5*y+(x+2)%5
                term(d,j,k,mask[i]^fixed[i])
            tr(a,0);tr(btmp,1);tr(ctmp,2);xor(b[2],b[2],ctmp)
            tr(ctmp,3);xor(b[3],b[3],ctmp)
            tr(ctmp,4);xor(b[0],b[0],a);xor(b[1],b[1],btmp);xor(b[4],b[4],ctmp)
        mask=fixed[:]
        # Load public round constants, never seed-dependent answers.
        if immediate_iota and rc < 2048:
            op(f'xori x{lanes[0]}, x{lanes[0]}, {rc}')
        else:
            op(f'lui x{temps[0]}, %hi(.Lrc+{8*rnd})')
            op(f'ld x{temps[0]}, %lo(.Lrc+{8*rnd})(x{temps[0]})')
            xor(lanes[0],lanes[0],temps[0])
    for i,m in enumerate(mask):
        if m: op(f'xori x{lanes[i]}, x{lanes[i]}, -1')
    # a0/a1/a7 also hold state: save them before using the ECALL registers.
    for r,safe in zip((10,11,17),temps):
        op(f'addi x{safe}, x{r}, 0')
        lanes=[safe if v==r else v for v in lanes]
    op('addi x11, x0, 8');op('addi x17, x0, 3')
    for r in lanes:
        op(f'addi x10, x{r}, 0');op('ecall')
    op('addi x10, x0, 0');op('addi x17, x0, 93');op('ecall')
    src='''//! Generated by scripts/gen-keccak-rv64i.py; full 24-round base RV64I guest.
#![no_std]
#![no_main]
core::arch::global_asm!(
    ".option norvc",
    ".section .text._start,\\\"ax\\\",@progbits",
    ".globl _start",
    "_start:",
'''
    src+=''.join('    '+json.dumps(line)+',\n' for line in lines)
    src+='    ".section .rodata",\n    ".balign 8",\n    ".Lrc:",\n'
    src+=''.join(f'    ".quad {rc}",\n' for rc in RC)
    src+=''' );
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
'''
    return src,marks


def main():
    p=argparse.ArgumentParser();p.add_argument('--complement', action='store_true');p.add_argument('--specialize', action='store_true');p.add_argument('--mask',type=int);p.add_argument('--immediate-iota',action='store_true');p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();src,marks=generate(a.complement,a.specialize,a.mask,a.immediate_iota);a.out.write_text(src)
    a.out.with_suffix('.schedule.json').write_text(json.dumps(marks,indent=2)+'\n')
    print('GENERATED_FULL24_RV64I',a.out)

if __name__=='__main__': main()
