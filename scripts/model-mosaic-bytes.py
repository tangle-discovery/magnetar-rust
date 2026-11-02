#!/usr/bin/env python3
"""Byte model of the Mosaic section's Ligerito structure under encoding options.

Current structure (crates/mpcs/src/evalarg/total.rs + evalarg.rs): top opening of G
(S rows of 2^nu0 K + per-query paths of depth mu0+3), ROM/RAM0 top openings
(measured residual), mu0 joint rounds (3 F256 each), one terminal Ligerito proof
over the folded table of 2^(mu0+1) K (F256 split) with the schedule of
params_for_log_len, whose last level discloses 2^mu_R F256 entries.

Options: multi-proof paths (shared siblings), F128 fold field (no split, 16-byte
messages, 2^mu0 terminal table), free schedule (nu in 2..8, up to 4 levels, bottom
mu <= given). S=149, rate 1/8 fixed. Prints bytes and the leaf-hash count ratio.
"""
import random, itertools, functools, sys
S = 149; E = 3
random.seed(1)

@functools.lru_cache(None)
def multiproof_hashes(s, depth, trials=40):
    """Expected siblings sent for s distinct random leaves of a 2^depth tree, deduplicated."""
    if s >= (1 << depth):
        return 0
    tot = 0
    for _ in range(trials):
        touched = set(random.sample(range(1 << depth), s))
        cnt = 0
        for _lvl in range(depth):
            nxt = set()
            for v in touched:
                if (v ^ 1) not in touched:
                    cnt += 1
                nxt.add(v >> 1)
            touched = nxt
        tot += cnt
    return tot / trials

def level_bytes(i, mu, nu, split, multi):
    s = min(S, 1 << (mu + E))
    cols = (1 << nu) * (2 if (split and i > 0) else 1)
    rows = s * cols * 16
    depth = mu + E
    paths = (multiproof_hashes(s, depth) if multi else s * depth) * 32
    leaves = 1 << depth
    return rows, paths, leaves

def ligerito_bytes(dims, f, multi):
    """One Ligerito opening of a 2^n table with schedule dims; f = bytes per fold-field element."""
    split = (f == 32)
    rows = paths = leaves = 0
    for i, (mu, nu) in enumerate(dims):
        r, p, l = level_bytes(i, mu, nu, split, multi)
        rows += r; paths += p; leaves += l
    mu0 = dims[0][0]
    rounds = mu0 * 3 * f
    terminal = (1 << dims[-1][0]) * f
    roots = 32 * (len(dims) - 1) + f
    return dict(rows=rows, paths=paths, rounds=rounds, terminal=terminal, roots=roots,
                total=rows + paths + rounds + terminal + roots, leaves=leaves)

def schedules(n, nus, bottom, max_levels):
    out = []
    for nu0 in nus:
        if nu0 >= n: continue
        mu0 = n - nu0
        def ext(sched):
            mu = sched[-1][0]
            if mu <= bottom:
                out.append(list(sched)); return
            if len(sched) >= max_levels: return
            for nu in nus:
                if nu < mu:
                    ext(sched + [(mu - nu, nu)])
        ext([(mu0, nu0)])
    return out

def current_schedule(n):
    """params.rs: nu0 in 6..=8, mu0<=12 stops, deeper nu in 3..=5 stopping at mu<=15, <=3 levels; min bytes (dup paths, F256)."""
    best = None
    for nu0 in (6, 7, 8):
        if nu0 > n: continue
        mu0 = n - nu0
        cands = []
        def ext(sched):
            mu = sched[-1][0]
            if mu <= 15 and len(sched) > 1 or (len(sched) == 1 and mu <= 12):
                cands.append(list(sched)); return
            if len(sched) >= 3: return
            for nu in (3, 4, 5):
                ext(sched + [(mu - nu, nu)])
        ext([(mu0, nu0)])
        for d in cands:
            b = ligerito_bytes(d, 32, False)['total']
            if best is None or b < best[1]: best = (d, b)
    return best[0]

def mosaic_total(n, resid, opt):
    """Mosaic = G top opening + residual (ROM/RAM0 tops) + joint rounds + terminal Ligerito."""
    f, multi, free, bottom = opt
    mu0 = n - 6  # G top: nu0 = 6 as today
    top_rows, top_paths, top_leaves = level_bytes(0, mu0, 6, False, multi)
    joint_rounds = mu0 * 3 * f
    nt = mu0 + (1 if f == 32 else 0)  # folded table log length
    if free:
        best = None
        for d in schedules(nt, range(2, 9), bottom, 4):
            b = ligerito_bytes(d, f, multi)
            if best is None or b['total'] < best[1]['total']: best = (d, b)
        d, t = best
    else:
        d = current_schedule(nt); t = ligerito_bytes(d, f, multi)
    total = 40 + top_rows + top_paths + resid + joint_rounds + 32 + t['total']
    return total, d, t, top_rows, top_paths, top_leaves + t['leaves']

cases = [  # (label, n of G table, measured Mosaic, paper whole-proof bytes if known)
    ('hot-cell 2^5 rows', 12, 280336, None), ('fibonacci 2^7 rows', 14, 401872, None),
    ('sha256 2^12 rows', 19, 702288, None), ('keccak 2^13 rows', 20, 776336, None),
    ('fib-scale 2^16', 23, 674192, 389120), ('2^18 (model)', 25, None, 473088),
    ('2^20 (model)', 27, None, 541696), ('2^22 (model)', 29, None, 612352)]
opts = [('A current (dup paths, F256)', (32, False, False, 12)),
        ('B multi-proof', (32, True, False, 12)),
        ('C multi-proof + F128', (16, True, False, 12)),
        ('D C + free schedule bottom<=10', (16, True, True, 10)),
        ('E C + free schedule bottom<=8', (16, True, True, 8))]
for label, n, measured, paper in cases:
    cur = mosaic_total(n, 0, opts[0][1])
    resid = (measured - cur[0]) if measured else None
    print(f'\n## {label}: n={n}, measured Mosaic {measured}, modeled G+terminal {cur[0]} -> ROM/RAM0 residual {resid}; paper whole proof {paper}')
    base_leaves = cur[5]
    for name, opt in opts:
        tot, d, t, tr, tp, leaves = mosaic_total(n, resid or 0, opt)
        print(f'  {name:34s} total {tot:9,}  top rows {tr:7,} paths {tp:7,} | terminal sched {d} rows {t["rows"]:7,} paths {t["paths"]:7,} rounds {t["rounds"]:5,} vector {t["terminal"]:7,} | leaf hashes x{leaves/base_leaves:.2f}')
