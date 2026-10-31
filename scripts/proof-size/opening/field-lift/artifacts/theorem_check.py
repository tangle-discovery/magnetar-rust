#!/usr/bin/env python3
"""Independent symbolic GF(2)[r] check, plus exact conditional error arithmetic.

This checks the Frobenius refinement as a polynomial identity, without calling
any Rust field operation. It does not certify Fiat-Shamir/QROM or PCS binding.
"""
from fractions import Fraction
from itertools import product
import json
from pathlib import Path


def plus(a, b):
    return a ^ b


def times(a, b):
    out = set()
    for x in a:
        for y in b:
            z = tuple(i + j for i, j in zip(x, y))
            if z in out:
                out.remove(z)
            else:
                out.add(z)
    return out


def square(a):
    return {tuple(2 * x for x in e) for e in a}


def eq_basis(w, u):
    out = {(0,) * w}
    for i in range(w):
        unit = tuple(int(j == i) for j in range(w))
        factor = {unit} if (u >> i) & 1 else {(0,) * w, unit}
        out = times(out, factor)
    return out


def rat(x):
    return {"numerator": str(x.numerator), "denominator": str(x.denominator),
            "le_2^-120": x <= Fraction(1, 2**120)}


def check():
    coverage = []
    for w in range(4):
        eqs = [eq_basis(w, u) for u in range(1 << w)]
        cubes = [times(e, square(e)) for e in eqs]
        for mask in range(1 << (1 << w)):
            a, diagonal = set(), set()
            for u, (e, c) in enumerate(zip(eqs, cubes)):
                if (mask >> u) & 1:
                    a = plus(a, e)
                    diagonal = plus(diagonal, c)
            delta = plus(times(a, square(a)), diagonal)
            weight = mask.bit_count()
            assert bool(delta) == (weight > 1), (w, mask)
            assert all(all(x <= 3 for x in e) for e in delta)
            coverage.append({"w": w, "row_mask": mask, "weight": weight,
                             "delta_nonzero": bool(delta), "monomials": len(delta)})
    # A degraded parity-only ruler must fail: weight three is odd but colliding.
    assert next(r for r in coverage if r['w'] == 2 and r['row_mask'] == 7)['delta_nonzero']
    q = 2**256
    w, n = 32, 30  # declared scenario, not inferred active memory dimensions
    conditional_onehot = Fraction(3*w, q - 2*w) + Fraction(5*n, q)
    corner_proximity = 10 * Fraction(9, 16)**149
    # Prior source-bound audit's conservative corner named F256 terms, plus this
    # one component scenario. This is not a full memory-stage field ledger.
    named256 = 245 + 200 + 1663 + 57064030208 + 6948 + 37250
    named_sum = corner_proximity + Fraction(named256, q) + conditional_onehot
    assert named_sum <= Fraction(1, 2**120)
    assert 10 * Fraction(9, 16)**148 > Fraction(1, 2**120)
    assert 10 * Fraction(5, 8)**149 > Fraction(1, 2**120)
    return {"method": "symbolic polynomials over GF(2), exact Fraction arithmetic",
            "coverage": coverage, "rows_checked": len(coverage),
            "scenario": {"component_width_w": w, "log_cycles_n": n,
                         "field_size": str(q), "queries": 149, "rate": "1/8"},
            "one_component_conditioned_collision_and_sc": rat(conditional_onehot),
            "corner_proximity": rat(corner_proximity),
            "conditional_named_sum_only": rat(named_sum),
            "full_error": "UNKNOWN",
            "premises_not_proven_here": ["complete actual reduction ledger after integration",
                 "up-front committed bit-valued component tables",
                 "every dependent message absorbed before a challenge",
                 "Ligerito component/proximity theorem applicability",
                 "adversarial Merkle roots and Fiat-Shamir/QROM conversion"],
            "verdict": "ONEHOT_SYMBOLIC_PASS; CONDITIONAL_NAMED_SUM_PASS; FULL_ERROR_UNKNOWN"}


if __name__ == '__main__':
    result = check()
    path = Path(__file__).with_name('theorem-certificate.json')
    path.write_text(json.dumps(result, indent=2) + '\n')
    print(result['verdict'])
    print('exhaustive_binary_rows=' + str(result['rows_checked']))
