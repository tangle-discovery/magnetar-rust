#!/usr/bin/env python3
"""Six-product row covers outside the original chi quadratic space.

Finite constructive upper bounds only. Every scored graph has emitted RV64I
code and an exact rotated Boolean polynomial check. The retained 193 boundary
is the control; the actual retained whole guest still costs 4712 instructions.
"""
import argparse
import collections
import hashlib
import importlib.util
import itertools
import json
import pathlib
import random
import resource
import subprocess
import time

D = pathlib.Path(__file__).resolve().parent
RETAINED = '3a3b3964a1dd11ea4768c8c19d46780cde270091'
PREFIX = 'artifacts/verify-growth-d/keccak/'
DEPENDENCIES = [
    'joint-s9/joint-search.py', 'joint-s9/graph-seed.json',
    'basis-s6/rotated-basis.py', 'basis-s6/joint-boundary.py',
]


def load_retained():
    """Read exact committed dependencies, never a mutable sibling search."""
    base = D / 'retained'
    digests = {}
    for name in DEPENDENCIES:
        data = subprocess.check_output(['git', 'show', RETAINED + ':' + PREFIX + name])
        p = base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists() or p.read_bytes() != data:
            p.write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    s = importlib.util.spec_from_file_location('auxiliary_retained', base / DEPENDENCIES[0])
    js = importlib.util.module_from_spec(s)
    s.loader.exec_module(js)
    return js, digests


js, DEPENDENCY_HASHES = load_retained()
PAIRS = list(itertools.combinations(range(5), 2))
EDGE = [1 << PAIRS.index(tuple(sorted(((x + 1) % 5, (x + 2) % 5)))) for x in range(5)]
WMASK = sum(EDGE)


def product(a, b):
    q = sum((((a >> i & 1) & (b >> j & 1)) ^
             ((a >> j & 1) & (b >> i & 1))) << k for k, (i, j) in enumerate(PAIRS))
    return q, a & b


FACTORS = collections.defaultdict(list)
for _a, _b in itertools.combinations(range(1, 32), 2):
    _q, _l = product(_a, _b)
    FACTORS[_q].append((_a, _b, _l))
assert len(FACTORS) == 155


def solve(basis, targets):
    pivots = {}
    for n, v in enumerate(basis):
        c = 1 << n
        while v:
            k = v.bit_length() - 1
            if k in pivots:
                v ^= pivots[k][0]
                c ^= pivots[k][1]
            else:
                pivots[k] = (v, c)
                break
        if not v:
            return None
    result = []
    for v in targets:
        c = 0
        while v:
            k = v.bit_length() - 1
            if k not in pivots:
                return None
            v ^= pivots[k][0]
            c ^= pivots[k][1]
        result.append(c)
    return tuple(result)


def enumerate_bases():
    groups = collections.defaultdict(set)
    for q in FACTORS:
        groups[q & ~WMASK].add(q)
    bases = []
    ledger = []
    for coset, forms in sorted(groups.items()):
        if not coset:
            continue
        count = 0
        for basis in itertools.combinations(sorted(forms), 6):
            inverse = solve(basis, EDGE)
            if inverse is not None:
                bases.append((basis, inverse))
                count += 1
        ledger.append({'coset': coset, 'rank_two_forms': len(forms),
                       'six_subsets': len(list(itertools.combinations(forms, 6))),
                       'independent_covers': count})
    assert len(bases) == 200
    return bases, ledger


BASES, COSET_LEDGER = enumerate_bases()


class SharingGraph(js.Graph):
    """Flatten/cancel linear forms while keeping product dependencies intact."""
    def __init__(self, sharing):
        super().__init__()
        self.sharing = sharing
        self.forms = {i: frozenset([i]) for i in range(25)}
        self.known = {v: i for i, v in self.forms.items()}

    def form(self, n):
        if n not in self.forms:
            t = self.nodes[n]
            if t[0] == 'xor':
                f = self.form(t[1]) ^ self.form(t[2])
            elif t[0] == 'not':
                f = self.form(t[1]) ^ frozenset([-1])
            elif t[0] == 'zero':
                f = frozenset()
            else:
                f = frozenset([n])
            self.forms[n] = f
        return self.forms[n]

    def xor(self, *args):
        if not self.sharing:
            return super().xor(*args)
        f = frozenset()
        for n in args:
            f ^= self.form(n)
        if f in self.known:
            return self.known[f]
        remaining = set(f)
        negated = -1 in remaining
        remaining.discard(-1)
        terms = []
        # Only already constructed forms can be reused. This cannot introduce
        # cycles or treat an auxiliary product as an independent runtime input.
        while remaining:
            options = [(len(k), -v, k, v) for k, v in self.known.items()
                       if len(k) > 1 and -1 not in k and k.issubset(remaining)]
            if options:
                _, _, sub, n = max(options)
                terms.append(n)
                remaining.difference_update(sub)
            else:
                n = min(remaining)
                remaining.remove(n)
                terms.append(n)
        v = super().xor(*terms)
        if negated:
            v = self.op('not', v)
        self.known[f] = v
        self.forms[v] = f
        return v


def original_row(y):
    """ANF of each complemented chi output, indexed by original row bits."""
    out = []
    for x in range(5):
        i = 5 * y + x
        p, q, lin, const = js.joint.original_g(i)
        assert p // 5 == q // 5 == y
        out.append((EDGE[x], (lin >> (5 * y)) ^ (1 << x), const))
    return out


def factor_options(q):
    for a, b, lin in FACTORS[q]:
        for na, nb, op in itertools.product(range(2), range(2), ('and', 'or')):
            l = lin ^ (b if na else 0) ^ (a if nb else 0)
            c = na & nb
            if op == 'or':
                l ^= a ^ b
                c ^= na ^ nb
            yield a, b, na, nb, op, l, c


def choose_factors(y, basis, inverse, rng, randomized):
    targets = original_row(y)
    selected = [min(factor_options(q), key=lambda f:
                    (f[0].bit_count() + f[1].bit_count() + f[2] + f[3], f)) for q in basis]

    def heuristic(fs):
        forms = set()
        negs = set()
        score = 0
        for a, b, na, nb, op, lin, const in fs:
            forms.update((a, b))
            if na:
                negs.add(a)
            if nb:
                negs.add(b)
        score += sum(max(0, f.bit_count() - 1) for f in forms) + len(negs)
        for x, coeff in enumerate(inverse):
            lin, const = targets[x][1:]
            for n, f in enumerate(fs):
                if coeff >> n & 1:
                    lin ^= f[5]
                    const ^= f[6]
            score += max(0, lin.bit_count() + coeff.bit_count() - 1) + const
        return score

    for _ in range(2):
        indices = list(range(6))
        if randomized:
            rng.shuffle(indices)
        for n in indices:
            options = []
            for option in factor_options(basis[n]):
                fs = selected.copy()
                fs[n] = option
                options.append((heuristic(fs), rng.random() if randomized else option, option))
            selected[n] = min(options)[2]
    return selected


def build(changes, rng, randomized=False, sharing=True):
    g = SharingGraph(sharing)
    chi = []
    factors = {}
    for y in range(5):
        if y not in changes:
            for x in range(5):
                i = 5 * y + x
                op, np, nq, no = js.FORMS[i]
                p = 5 * y + (x + 1) % 5
                q = 5 * y + (x + 2) % 5
                h = g.op(op, g.op('not', p) if np else p, g.op('not', q) if nq else q)
                chi.append(g.xor(g.op('not', i) if no else i, h))
            continue
        basis, inverse = BASES[changes[y]]
        fs = choose_factors(y, basis, inverse, rng, randomized)
        factors[y] = fs
        products = []
        for a, b, na, nb, op, lin, const in fs:
            p = g.xor(*(5 * y + x for x in range(5) if a >> x & 1))
            q = g.xor(*(5 * y + x for x in range(5) if b >> x & 1))
            products.append(g.op(op, g.op('not', p) if na else p, g.op('not', q) if nb else q))
        for x, coeff in enumerate(inverse):
            lin, const = original_row(y)[x][1:]
            terms = []
            for n, f in enumerate(fs):
                if coeff >> n & 1:
                    terms.append(products[n])
                    lin ^= f[5]
                    const ^= f[6]
            terms += [5 * y + k for k in range(5) if lin >> k & 1]
            v = g.xor(*terms)
            chi.append(g.op('not', v) if const else v)
    chi[0] = g.op('rc', chi[0], 1)
    values = list(chi)
    net, outputs = js.rot.known_network()

    def term(t):
        return g.op('rol', values[t[0]], t[1])

    for a, b in net:
        values.append(g.xor(term(a), term(b)))
    return g, [term(t) for t in outputs], factors


def metrics(sc):
    return {k: sc[k] for k in ('instructions', 'base_ops', 'spill_stores', 'reloads', 'peak_registers')}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--samples', type=int, default=256)
    ap.add_argument('--repetitions', type=int, default=1)
    ap.add_argument('--trials', type=int, default=4)
    ap.add_argument('--out', type=pathlib.Path, default=D / 'auxiliary-search.json')
    a = ap.parse_args()
    started = time.monotonic()
    rng = random.Random(0xA06137193)
    net, outs = js.rot.known_network()
    assert js.rot.cost(net, outs) == 137
    seed = json.loads((D / 'retained/joint-s9/graph-seed.json').read_text())['best']
    control = js.Graph()
    control.nodes = [tuple(n) for n in seed['nodes']]
    control.cache = {n: i for i, n in enumerate(control.nodes)}
    target = js.polynomial(control, seed['roots'])
    calibrated = js.allocate(control, seed['roots'], seed['schedule'])
    assert calibrated['instructions'] == 193
    # A changed quadratic is well formed and must be refused by the oracle.
    corrupt = js.Graph()
    corrupt.nodes = control.nodes.copy()
    n = next(i for i, t in enumerate(corrupt.nodes) if t[0] in ('and', 'or'))
    corrupt.nodes[n] = (corrupt.nodes[n][0], 0, 1)
    assert js.polynomial(corrupt, seed['roots']) != target
    plain, pr, _ = build({}, rng, sharing=False)
    assert js.polynomial(plain, pr) == target and plain.cost(pr) == 193
    rows = []
    best = None
    control_best = {'nodes': control.nodes, 'roots': seed['roots'], **calibrated}

    def save(done=False):
        u = resource.getrusage(resource.RUSAGE_SELF)
        report = {
            'scope': 'Finite six-product, nonzero-quotient, five-bit row covers. All200 independent bases at each single row; factor variants are deterministic heuristic or sampled, not exhaustive. Joint-row cases sampled. Rotated linear seed137, exact ANF and emitting31-register allocation. No universal bound.',
            'retained_commit': RETAINED, 'dependencies': DEPENDENCY_HASHES,
            'script_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
            'seed': 0xA06137193, 'done': done, 'linear_control': 137,
            'emitted_control': metrics(calibrated), 'corrupted_quadratic': 'REJECT',
            'coset_ledger': COSET_LEDGER, 'bases': BASES, 'rows': rows, 'cells': len(rows),
            'best_new_family': best, 'control': control_best,
            'incumbent_retired': 4712, 'strict4096fit': 'FAIL',
            'whole_guest_improvement': 'UNMEASURED; generate actual source/ELF on prediction',
            'packing_instructions': 0, 'masking_instructions': 0,
            'layout': '25full64-bitlanes; no representation conversion',
            'whole_guest_runtime_ABI': 'retained4712 includes4runtimewordreads,all24rounds,25outputecalls,halt; boundary costs alone are not wholeguest counts',
            'wall_seconds': time.monotonic() - started,
            'cpu_user_seconds': u.ru_utime, 'cpu_system_seconds': u.ru_stime,
            'peak_rss_kib': u.ru_maxrss, 'universal_feasibility': 'UNKNOWN'}
        a.out.write_text(json.dumps(report, indent=2) + '\n')

    save()
    print('AUXILIARY_CALIBRATION_PASS linear=137 emitted=193 corrupted=REJECT rank2forms=155 new_bases=200', flush=True)
    arms = []
    for repetition in range(a.repetitions):
        for y, b in itertools.product(range(5), range(len(BASES))):
            arms.append(({y: b}, bool(repetition), 'all_single_row_six_covers'))
    for _ in range(a.samples):
        changes = {y: rng.randrange(len(BASES)) for y in rng.sample(range(5), rng.randrange(2, 6))}
        arms.append((changes, True, 'sampled_joint_six_covers'))
    # The untouched 193 arm never enters the candidate competition as a gain.
    for index, (changes, randomized, kind) in enumerate(arms):
        g, roots, factors = build(changes, rng, randomized)
        assert js.polynomial(g, roots) == target, ('bad-auxiliary-cover', changes)
        sc = js.score(g, roots, rng, a.trials)
        row = {**metrics(sc), 'index': index, 'kind': kind, 'changes': changes,
               'factors': factors, 'new_products': 6 * len(changes),
               'products_outside_chi_space': 6 * len(changes),
               'packing': 0, 'masking': 0}
        rows.append(row)
        if best is None or sc['instructions'] < best['instructions']:
            best = {**sc, 'nodes': g.nodes, 'roots': roots, 'cell': index,
                    'changes': changes, 'factors': factors}
            save()
            print('AUXILIARY_BEST ' + json.dumps(metrics(sc)) + ' cell=' + str(index), flush=True)
        if (index + 1) % 100 == 0:
            save()
            print(f'AUXILIARY_PROGRESS cells={index+1} best={best["instructions"]} control=193', flush=True)
    save(True)
    print(f'AUXILIARY_SEARCH_PASS cells={len(rows)} best={best["instructions"]} emitted_control=193 incumbent_retired=4712 universal_feasibility=UNKNOWN', flush=True)


if __name__ == '__main__':
    main()
