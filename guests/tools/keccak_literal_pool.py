#!/usr/bin/env python3
"""Replace runtime iota-fragment synthesis with a public round-constant pool.

This transforms only constant materialization and its immediate XOR consumers.
Every seed-dependent operation is retained. The initialized ELF data segment
contains full iota constants, not permutation outputs. A Keccak-specific linker
puts the table at1024 so RV64I loads use x0 plus a signed12-bit displacement.
"""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BASE = 'e90fc7f2304ae7eef808385a62c66b715bc8b84d'
SOURCE = 'guests/src/keccak-f1600/main.rs'
MASK = (1 << 64) - 1


def operands(line):
    p = line.replace(',', '').split()
    if not p or p[0].startswith('#'):
        return None
    return p


def rw(line):
    p = operands(line)
    if not p or p[0] == 'ecall':
        return set(), set()
    regs = [int(r) for r in re.findall(r'\bx([0-9]+)\b', line)]
    return (set(regs), set()) if p[0] == 'sd' else (set(regs[1:]), set(regs[:1]))


def no_read_before_write(lines, begin, reg):
    for line in lines[begin:]:
        reads, writes = rw(line)
        assert reg not in reads, (reg, line)
        if reg in writes:
            break


def construct(source):
    head, body = source.split('_start:\n', 1)
    body, foot = body.split('"#);', 1)
    lines = body.splitlines()
    prologue_end = lines.index('li x17, 2')
    # Register values synthesized in the removed prologue must be dead before
    # the first retained use. The only surviving effects may be its constants
    # in memory, whose loads are all replaced below.
    changed = set().union(*(rw(l)[1] for l in lines[:prologue_end]))
    for reg in changed:
        no_read_before_write(lines, prologue_end, reg)
    regs = [0]*32
    regs[2] = 0xfffff000
    defs = [None]*32
    mem = {}
    groups = []
    for i, line in enumerate(lines):
        p = operands(line)
        if not p:
            continue
        op = p[0]
        if op == 'ecall':
            if regs[17] == 2:
                regs[10] = None
                defs[10] = i
            continue
        rd = int(p[1][1:])
        if op == 'sd':
            assert i < prologue_end, 'This transformation does not remove runtime state stores'
            off, base = map(int, re.match(r'(-?\d+)\(x(\d+)\)', p[2]).groups())
            assert regs[base] is not None
            mem[regs[base]+off] = regs[rd]
            continue
        val = None
        if op == 'li':
            val = int(p[2], 0) & MASK
        elif op == 'lui':
            val = (int(p[2], 0) << 12) & 0xffffffff
            if val & (1 << 31):
                val |= MASK ^ 0xffffffff
        elif op == 'ld':
            off, base = map(int, re.match(r'(-?\d+)\(x(\d+)\)', p[2]).groups())
            val = mem.get(regs[base]+off) if regs[base] is not None else None
        elif op == 'mv':
            val = regs[int(p[2][1:])]
        elif op in ('slli', 'srli', 'xori'):
            a = regs[int(p[2][1:])]
            k = int(p[3], 0)
            if a is not None:
                val = ((a << k) & MASK) if op == 'slli' else (a >> k) if op == 'srli' else a ^ (k & MASK)
        elif op in ('and', 'or', 'xor'):
            aa, bb = int(p[2][1:]), int(p[3][1:])
            a, b = regs[aa], regs[bb]
            if a is not None and b is not None:
                val = a ^ b if op == 'xor' else a & b if op == 'and' else a | b
            if op == 'xor' and i > prologue_end and ((a is None) != (b is None)):
                cr, other = (aa, bb) if a is not None else (bb, aa)
                d = defs[cr]
                if d is not None and operands(lines[d])[0] in ('ld', 'lui'):
                    assert d == i-1, (d, i)
                    end, final, constant = i, rd, regs[cr]
                    q = operands(lines[i+1])
                    if q and q[0] == 'xori' and q[2] == f'x{rd}':
                        end, final = i+1, int(q[1][1:])
                        constant ^= int(q[3], 0) & MASK
                    if rd != final:
                        no_read_before_write(lines, end+1, rd)
                    if cr not in (rd, final):
                        no_read_before_write(lines, end+1, cr)
                    groups.append(dict(begin=d, end=end, scratch=cr, base=other,
                                       target=final, constant=constant))
        else:
            raise ValueError(line)
        regs[rd] = val
        defs[rd] = i
    assert len(groups) == 21, len(groups)
    assert {i for i, l in enumerate(lines) if operands(l) and operands(l)[0] == 'ld'} == {
        g['begin'] for g in groups if operands(lines[g['begin']])[0] == 'ld'}
    lfsr, round_constants = 1, []
    for _ in range(24):
        constant = 0
        for j in range(7):
            if lfsr & 1:
                constant ^= 1 << ((1 << j)-1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 128 else 0)) & 255
        round_constants.append(constant)
    assert [g['constant'] for g in groups] == [c for c in round_constants if c > 2047]
    pool = list(dict.fromkeys(g['constant'] for g in groups))
    assert len(pool)*8 + 1024 <= 2048
    edits = {g['begin']: g for g in groups}
    output, i = [], prologue_end
    while i < len(lines):
        if i in edits:
            g = edits[i]
            address = 1024+8*pool.index(g['constant'])
            output += [f'ld x{g["scratch"]}, {address}(x0)',
                       f'xor x{g["target"]}, x{g["base"]}, x{g["scratch"]}']
            i = g['end']+1
        else:
            output.append(lines[i])
            i += 1
    output += ['.section .rodata.keccak_pool,"a",@progbits', '.balign 8',
               '.globl __keccak_round_pool', '__keccak_round_pool:']
    output += [f'.quad 0x{v:016x}' for v in pool]
    result = head + '_start:\n' + '\n'.join(output) + '\n"#);' + foot
    result = result.replace('//! Strict RV64I. Final chi/iota streams its25 SSA outputs through a0.',
                            '//! Strict RV64I. Public iota pool at1024; final outputs stream through a0.')
    result = result.replace('//! Generated by guests/tools/keccak_stream_last.py from b7d202c.',
                            '//! Generated by guests/tools/keccak_literal_pool.py from e90fc7f.')
    return result, dict(groups=groups, unique_constants=len(pool), data_bytes=len(pool)*8,
                        removed_source_instructions=prologue_end+sum(g['end']-g['begin']-1 for g in groups),
                        source_sha256=hashlib.sha256(result.encode()).hexdigest())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    source = subprocess.check_output(['git', 'show', BASE+':'+SOURCE], cwd=ROOT, text=True)
    assert hashlib.sha256(source.encode()).hexdigest() == 'f4612b4558d91d6e814686c8e8d1fb1c07e6547b2153c303d5d8d70c8b869afb'
    result, stats = construct(source)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(result)
    print('KECCAK_LITERAL_POOL_SOURCE', stats)


if __name__ == '__main__':
    main()
