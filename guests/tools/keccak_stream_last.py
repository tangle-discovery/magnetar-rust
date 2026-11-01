#!/usr/bin/env python3
"""Stream the final chi/iota outputs directly through ECALL-3's a0.

The b7d202c computation, including all24 rounds, is preserved. Optionally
defer three final rho rotations whose outputs are unused before chi, then
write them into free registers. Convert the last chi/iota/output suffix to SSA, retain the
25 ordered output roots, and schedule with exact remaining-use counts.
The source SSA expressions of all output roots are preserved. Registers
a1/a7 are reserved only for this suffix. The control moves their live lane
values once; deferred rho writes these values directly to their suffix homes.
No state value is precomputed from a seed and no ISA extension is used.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BASE = 'b7d202cb3be39ad9b749e1339c473fed366a4a2a'
SOURCE = 'guests/src/keccak-f1600/main.rs'


def construct(src, defer_rho=True, seed_order=None):
    start = src.rindex('or x1, x6, x23\n')
    prefix, tail = src[:start], src[start:].split('"#);')[0]
    nodes = [('input', r) for r in range(32)]
    reg = list(range(32))
    outputs = []

    def node(op, args):
        i = len(nodes)
        nodes.append((op, *args))
        return i

    for line in tail.splitlines():
        p = line.replace(',', '').split()
        op = p[0]
        if op == 'ecall':
            # a7 is set to3 before emission and93 before halt in the frozen tail.
            if nodes[reg[17]] == ('li', 3):
                outputs.append(reg[10])
            continue
        rd = int(p[1][1:])
        if op in ('xor', 'and', 'or'):
            reg[rd] = node(op, [reg[int(t[1:])] for t in p[2:]])
        elif op == 'xori':
            reg[rd] = node(op, [reg[int(p[2][1:])], int(p[3], 0)])
        elif op == 'mv':
            reg[rd] = reg[int(p[2][1:])]
        elif op == 'li':
            reg[rd] = node(op, [int(p[2], 0)])
        elif op == 'ld':
            assert p[2].endswith('(x0)')
            reg[rd] = node(op, [int(p[2].split('(')[0])])
        else:
            raise ValueError(line)
    assert len(outputs) == 25

    def args(i):
        op, *a = nodes[i]
        return a if op in ('xor', 'and', 'or') else a[:1] if op == 'xori' else []

    reachable = set()

    def visit(i):
        if i in reachable:
            return
        reachable.add(i)
        for j in args(i):
            visit(j)
    for i in outputs:
        visit(i)
    uses = Counter(outputs)
    for i in reachable:
        uses.update(args(i))
    permutation = {r: r for r in range(32)}
    if seed_order is not None:
        assert sorted(seed_order) == list(range(4))
        last_reg = 10+seed_order[-1]
        permutation[10], permutation[last_reg] = last_reg, 10
        begin = prefix.index('li x17, 2\n')
        end = begin
        for _ in range(4):
            end = prefix.index('ecall\n', end) + len('ecall\n')
        prelude = ['li x17, 2']
        for pos, word in enumerate(seed_order):
            if pos or word:
                prelude.append(f'li x10, {word*8}')
            prelude.append('ecall')
            dst = permutation[10+word]
            if dst != 10:
                prelude.append(f'mv x{dst}, x10')
        # The fixed ABI starts a0 at zero; the discarded prefix does not
        # write it. Rename only computation, never the ECALL ABI itself.
        before_read = prefix[prefix.index('_start:\n')+len('_start:\n'):begin]
        assert 'ecall' not in before_read
        assert not any(re.match(r'^(?!sd\b)\w+\s+x10(?:,|$)', l)
                       for l in before_read.splitlines())
        body = re.sub(r'\bx([0-9]+)\b', lambda m: f'x{permutation[int(m[1])]}', prefix[end:])
        prefix = prefix[:begin] + '\n'.join(prelude) + '\n' + body
    inverse = {v: k for k, v in permutation.items()}
    boundary_map = {i: permutation[i] for i in reachable if nodes[i][0] == 'input'}
    if defer_rho:
        asm_start = prefix.index('_start:\n') + len('_start:\n')
        instructions = prefix[asm_start:].splitlines()
        input_regs = {permutation[i] for i in reachable if nodes[i][0] == 'input' and i != 0}
        available = sorted(set(range(1, 32)) - input_regs - {10, 11, 17})
        destinations, scratch = available[:3], available[3]
        remove, deferred = set(), []

        def rw(line):
            p = line.replace(',', '').split()
            if not p or p[0] == 'ecall':
                return set(), set()
            regs = [int(n) for n in re.findall(r'\bx([0-9]+)\b', line)]
            if p[0] == 'sd':
                return set(regs), set()
            return set(regs[1:]), {regs[0]} if regs else set()

        for old, new in zip((10, 11, 17), destinations):
            end = max(j for j, l in enumerate(instructions) if old in rw(l)[1])
            triple = instructions[end-2:end+1]
            a, b, c = [l.replace(',', '').split() for l in triple]
            assert a[0] == 'srli' and b[0] == 'slli' and c[0] == 'or'
            assert a[2] == b[2] == b[1] == c[1] == c[2] == f'x{old}'
            assert a[1] == c[3]
            temp = int(a[1][1:])
            assert all(old not in rw(l)[0] | rw(l)[1] for l in instructions[end+1:])
            # Removing the old scratch definition must not affect any read.
            for l in instructions[end+1:]:
                reads, writes = rw(l)
                assert temp not in reads
                if temp in writes:
                    break
            remove.update(range(end-2, end+1))
            deferred.extend([f'srli x{scratch}, x{old}, {a[3]}',
                             f'slli x{new}, x{old}, {b[3]}',
                             f'or x{new}, x{new}, x{scratch}'])
            boundary_map[inverse[old]] = new
        prefix = prefix[:asm_start] + '\n'.join(l for j, l in enumerate(instructions) if j not in remove) + '\n'
        prefix += '# Three rho outputs are unused until final chi.\n' + '\n'.join(deferred) + '\n'
    loc = {i: boundary_map.get(i, i) for i in reachable if nodes[i][0] == 'input' and i != 0}
    free = set(range(1, 32)) - set(loc.values()) - {10, 11, 17}
    lines = []
    peak = len(loc)
    for abi in (10, 11, 17):
        live = next((i for i, r in loc.items() if r == abi), None)
        if live is not None:
            r = min(free)
            free.remove(r)
            lines.append(f'mv x{r}, x{abi}')
            loc[live] = r
    lines += ['li x11, 8', 'li x17, 3']

    def release(i):
        uses[i] -= 1
        assert uses[i] >= 0
        if uses[i] == 0 and i in loc:
            r = loc.pop(i)
            if r not in (10, 11, 17):
                free.add(r)

    def compute(i, target=None):
        nonlocal peak
        if i in loc:
            if target is None or loc[i] == target:
                return loc[i]
            lines.append(f'mv x{target}, x{loc[i]}')
            return target
        op, *a = nodes[i]
        assert op != 'input', i
        deps = args(i)
        regs = [compute(j) for j in deps]
        if target is None:
            # Reuse a consumed operand's register when possible.
            dying = [j for j in deps if uses[j] == deps.count(j) and j in loc]
            if dying:
                target = loc[dying[0]]
            elif free:
                target = min(free)
            else:
                raise RuntimeError(f'register pressure at node{i}: {len(loc)} live')
        if op in ('xor', 'and', 'or'):
            line = f'{op} x{target}, x{regs[0]}, x{regs[1]}'
        elif op == 'xori':
            line = f'xori x{target}, x{regs[0]}, {a[1]}'
        elif op == 'ld':
            line = f'ld x{target}, {a[0]}(x0)'
        elif op == 'li':
            line = f'li x{target}, {a[0]}'
        else:
            raise ValueError(op)
        lines.append(line)
        for j in deps:
            release(j)
        free.discard(target)
        loc[i] = target
        peak = max(peak, len(loc))
        return target

    for lane, i in enumerate(outputs):
        lines.append(f'# Emit lane{lane}; same SSA expression as frozen source.')
        compute(i, 10)
        lines.append('ecall')
        release(i)
    lines += ['li x17, 93', 'li x10, 0', 'ecall']
    assert all(uses[i] == 0 for i in reachable)
    out = prefix + '\n'.join(lines) + '\n' + src[src.rindex('"#);'):]
    out = out.replace('//! Strict RV64I; no initialized data. Joint boundary graph experiment.',
                      '//! Strict RV64I. Final chi/iota streams its25 SSA outputs through a0.\n'
                      '//! Generated by guests/tools/keccak_stream_last.py from b7d202c.')
    return out, dict(suffix_before=len(tail.splitlines()),
                     suffix_after=sum(not l.startswith('#') for l in lines),
                     peak_live_ssa=peak, input_moves=sum(l.startswith('mv ') for l in lines),
                     deferred_rho={i: r for i, r in boundary_map.items() if i != r},
                     seed_order=seed_order,
                     scheduled_prefix_sha256=hashlib.sha256(prefix.encode()).hexdigest())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, default=ROOT/SOURCE)
    ap.add_argument('--keep-rho-order', action='store_true', help='reproduce the4695-instruction control')
    args = ap.parse_args()
    src = subprocess.check_output(['git', 'show', BASE+':'+SOURCE], cwd=ROOT, text=True)
    assert hashlib.sha256(src.encode()).hexdigest() == '44ed1944790a7cecab976543c243a4b7634267ac525cd3790a53dac810807215'
    out, stats = construct(src, not args.keep_rho_order)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(out)
    print('KECCAK_STREAM_SOURCE', stats)


if __name__ == '__main__':
    main()
