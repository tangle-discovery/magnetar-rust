#!/usr/bin/env python3
"""Exact source-level experiments; no production guest edits or ISA relaxation.

FIPS202 Algorithms1--7 supply rho offsets/RC instead of importing a guest table.
The expression model counts RV64I word operations (rotate = three instructions),
not a lower bound on arbitrary circuits. All conversions are charged.
"""
import argparse
from collections import Counter
from functools import reduce
import hashlib
import json
from pathlib import Path
import random

MASK = (1 << 64) - 1


def rol(v, n):
    n %= 64
    return ((v << n) | (v >> ((64 - n) % 64))) & MASK


def constants():
    rho = [0] * 25
    x, y = 1, 0
    for t in range(24):
        rho[x + 5*y] = ((t+1)*(t+2)//2) % 64
        x, y = y, (2*x+3*y) % 5
    def rc(t):
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 256:
                r ^= 0x171
        return r & 1
    return rho, [sum(rc(j+7*r) << ((1 << j)-1) for j in range(7)) for r in range(24)]


RHO, RC = constants()


def reference(state, rounds=24):
    a = list(state)
    for rnd in range(rounds):
        c = [reduce(int.__xor__, a[x::5]) for x in range(5)]
        d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for y in range(5):
            for x in range(5):
                b[y + 5*((2*x+3*y) % 5)] = rol(a[x+5*y] ^ d[x], RHO[x+5*y])
        a = [b[x+5*y] ^ ((~b[(x+1) % 5+5*y]) & b[(x+2) % 5+5*y])
             for y in range(5) for x in range(5)]
        a[0] ^= RC[rnd]
    return a


class DAG:
    """Hash-consed, word-wide Boolean DAG, with local exact rewrites.

    XOR is flattened for cancellation, but kept binary in the emitted DAG.
    Rotation of a rotation collapses. Constants and Boolean identities are exact.
    This intentionally modest coverage cannot certify global circuit optimality.
    """
    def __init__(self, rewrite=True):
        self.nodes = []
        self.intern = {}
        self.rewrite = rewrite
        self.hits = Counter()
        self.zero = self.node('const', 0)
        self.ones = self.node('const', MASK)

    def node(self, op, *args):
        key = (op,) + args
        if key in self.intern:
            self.hits['cse_' + op] += 1
            return self.intern[key]
        i = len(self.nodes)
        self.nodes.append(key)
        self.intern[key] = i
        return i

    def const(self, v):
        return self.node('const', v & MASK)

    def xor(self, a, b):
        if a == b:
            self.hits['xor_same'] += 1
            return self.zero
        if a == self.zero:
            return b
        if b == self.zero:
            return a
        if self.nodes[a][0] == self.nodes[b][0] == 'const':
            return self.const(self.nodes[a][1] ^ self.nodes[b][1])
        if self.rewrite:
            # The same mask applied twice, or cancellation of a shared XOR term.
            for v, other in ((a, b), (b, a)):
                if self.nodes[v][0] == 'xor':
                    _, p, q = self.nodes[v]
                    if other in (p, q):
                        self.hits['xor_cancel'] += 1
                        return q if other == p else p
        return self.node('xor', *sorted((a, b)))

    def neg(self, a):
        return self.xor(a, self.ones)

    def binary(self, op, a, b):
        if a == b:
            return a
        if op == 'and':
            if self.zero in (a, b):
                return self.zero
            if a == self.ones:
                return b
            if b == self.ones:
                return a
        else:
            if self.ones in (a, b):
                return self.ones
            if a == self.zero:
                return b
            if b == self.zero:
                return a
        if self.nodes[a][0] == self.nodes[b][0] == 'const':
            return self.const((self.nodes[a][1] & self.nodes[b][1]) if op == 'and'
                              else (self.nodes[a][1] | self.nodes[b][1]))
        return self.node(op, *sorted((a, b)))

    def rot(self, a, n):
        n %= 64
        if not n:
            return a
        if self.nodes[a][0] == 'const':
            return self.const(rol(self.nodes[a][1], n))
        if self.rewrite and self.nodes[a][0] == 'rot':
            self.hits['rot_collapse'] += 1
            return self.rot(self.nodes[a][1], self.nodes[a][2] + n)
        return self.node('rot', a, n)

    def reachable(self, roots):
        live = set()
        def visit(i):
            if i in live:
                return
            live.add(i)
            op, *a = self.nodes[i]
            for j in (a[:2] if op in ('xor', 'and', 'or') else a[:1] if op == 'rot' else []):
                visit(j)
        for root in roots:
            visit(root)
        return live

    def cost(self, roots):
        counts = Counter(self.nodes[i][0] for i in self.reachable(roots))
        # Constants are reported separately; loading arbitrary u64 is not free.
        return dict(ops=dict(counts), arithmetic=sum(counts[k] for k in ('xor','and','or'))
                    + 3*counts['rot'], nontrivial_constants=sum(
                        self.nodes[i][0] == 'const' and self.nodes[i][1] not in (0, MASK)
                        for i in self.reachable(roots)))

    def evaluate(self, roots, words):
        vals = []
        for op, *a in self.nodes:
            if op == 'var': v = words[a[0]]
            elif op == 'const': v = a[0]
            elif op == 'rot': v = rol(vals[a[0]], a[1])
            elif op == 'xor': v = vals[a[0]] ^ vals[a[1]]
            elif op == 'and': v = vals[a[0]] & vals[a[1]]
            elif op == 'or': v = vals[a[0]] | vals[a[1]]
            else: raise ValueError(op)
            vals.append(v)
        return [vals[i] for i in roots]


def make_dag(rounds, sparse=True, rewrite=True):
    g = DAG(rewrite)
    a = [g.node('var', i) if not sparse or i < 4 else g.zero for i in range(25)]
    stages = []
    for rnd in range(rounds):
        c = [reduce(g.xor, a[x::5]) for x in range(5)]
        d = [g.xor(c[(x-1) % 5], g.rot(c[(x+1) % 5], 1)) for x in range(5)]
        b = [0]*25
        for y in range(5):
            for x in range(5):
                b[y+5*((2*x+3*y) % 5)] = g.rot(g.xor(a[x+5*y], d[x]), RHO[x+5*y])
        a = [g.xor(b[x+5*y], g.binary('and',g.neg(b[(x+1) % 5+5*y]),b[(x+2) % 5+5*y]))
             for y in range(5) for x in range(5)]
        a[0] = g.xor(a[0], g.const(RC[rnd]))
        stages.append(g.cost(a))
    return g, a, stages


def cse_experiment():
    rows = []
    rng = random.Random(0x20261101)
    states = [[0]*25, [MASK]*4 + [0]*21] + [[rng.getrandbits(64) for _ in range(4)] + [0]*21 for _ in range(32)]
    for rounds in (1,2,3,4,24):
        g, roots, stages = make_dag(rounds)
        for s in states:
            assert g.evaluate(roots,s) == reference(s,rounds)
        rows.append(dict(rounds=rounds, **g.cost(roots), hits=dict(g.hits), stages=stages))
    return dict(scope='hash-consing, constants, xor(x,x), xor cancellation, nested rotates only; no global optimality',
                states=len(states), rows=rows)


def frame_experiment():
    """Cost a row frame carried across chi and a column frame across theta.

    Chi equivariance forces all5lanes in each row to share an offset. Theta
    parity without correction forces all5lanes in each column to share one.
    Meeting both requires one global offset. This subfamily keeps24rotations.
    General frames are left open and every alignment rotation must be counted.
    """
    rows=[]
    for delta in range(64):
        remaining = [r for r in RHO if (r+delta) % 64]
        rows.append(dict(delta=delta, rho_rotations=len(remaining), rho_cost=3*len(remaining)))
    # Known calibration: all equal offsets would cancel all25 at one delta.
    calibration = min(sum((r+d) % 64 != 0 for r in [7]*25) for d in range(64))
    assert calibration == 0
    assert len(set(RHO)) == 25
    assert min(r['rho_rotations'] for r in rows) == 24
    return dict(scope='global lane-rotation frames only; not a bound for general representations',
                calibration_rotations=calibration, offsets=RHO, rows=rows)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    out=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
             cse=cse_experiment(), frames=frame_experiment())
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(out,indent=2)+'\n')
    print('ALGEBRA_DIAGNOSTIC_PASS states=34 rounds=1,2,3,4,24 global_frame_min_rho=24')
    for row in out['cse']['rows']:
        print('DAG',row['rounds'],row['arithmetic'],row['ops'])


if __name__ == '__main__': main()
